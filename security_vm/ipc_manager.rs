/*
 * Copyright (C) 2025 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! Main event loop for the KeyMint TA running in a VM.

use super::common::KmResult;
use super::commservice::VmCommService;
use super::hmac::VmDeviceHmac;
use super::provisioning::VmProvisioning;
use super::rpc::VmTrustyRpc;
use super::secureclock::VmSecureClock;
use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::sync::Arc;
use android_firmware::AndroidFirmwareInfo;
use core::cell::RefCell;
use core::ffi::CStr;
use fragile::Fragile;
use kmr_common::{crypto, km_err, vec_try};
use kmr_ta::{device, HardwareInfo, KeyMintTa, RpcInfo};
use kmr_wire::keymint::{BootInfo, VerifiedBootState};
use rpcbinder::RpcServer;
use tipc::{service_dispatcher, wrap_service, Manager, PortCfg};
use vmm_obj::get_vmm_obj;
use zerocopy::FromBytes;

const MAX_CONNECTION_COUNT: usize = 3;
const PORT_COUNT: usize = 3;
const COMMSERVICE_PORT: &str = "com.android.trusty.keymint.commservice";
const PROVISIONING_PORT: &str = "android.trusty.provisioning.IProvisioning/security_vm_keymint";
const SECURECLOCK_PORT: &str = "android.hardware.security.secureclock.ISecureClock/default";

fn get_field<'a>(
    res: Result<Option<&'a CStr>, android_firmware::Error>,
    name: &str,
) -> KmResult<&'a CStr> {
    res.map_err(|e| km_err!(SecureHwCommunicationFailed, "Error reading {}: {:?}", name, e))?
        .ok_or_else(|| km_err!(SecureHwCommunicationFailed, "Missing mandatory field: {}", name))
}

fn boot_info_from_dt() -> KmResult<BootInfo> {
    let android_firmware_data = get_vmm_obj(c"android,firmware").map_err(|e| {
        km_err!(SecureHwCommunicationFailed, "Should be able get android firmware data: {:?}", e)
    })?;

    let af = AndroidFirmwareInfo::ref_from_bytes(&android_firmware_data).map_err(|e| {
        km_err!(SecureHwCommunicationFailed, "Failed to create AndroidFirmwareInfo: {:?}", e)
    })?;

    let device_state_cstr = get_field(af.device_state(), "device_state")?;
    let device_boot_locked = match device_state_cstr.to_bytes() {
        b"locked" => true,
        b"unlocked" => false,
        _ => {
            return Err(km_err!(
                SecureHwCommunicationFailed,
                "Unknown device_state value: {:?}",
                device_state_cstr
            ))
        }
    };

    let vb_state_cstr = get_field(af.verified_boot_state(), "verified_boot_state")?;
    let verified_boot_state = match vb_state_cstr.to_bytes() {
        b"green" => VerifiedBootState::Verified,
        b"yellow" => VerifiedBootState::SelfSigned,
        b"orange" => VerifiedBootState::Unverified,
        b"red" => VerifiedBootState::Failed,
        _ => {
            return Err(km_err!(
                SecureHwCommunicationFailed,
                "Unknown verified_boot_state value: {:?}",
                vb_state_cstr
            ))
        }
    };

    let vb_hash_cstr = get_field(af.vbmeta_digest(), "vbmeta_digest")?;
    let verified_boot_hash = parse_hex_cstr(vb_hash_cstr, "vbmeta_digest")?;

    let vb_key_cstr = get_field(af.vbmeta_public_key_digest(), "vbmeta_public_key_digest")?;
    let verified_boot_key = parse_hex_cstr(vb_key_cstr, "vbmeta_public_key_digest")?;

    // Note: The AndroidFirmwareInfo struct provided does NOT expose a patchlevel field.
    // TODO(b/461481417): Investigate and ensure a valid boot_patchlevel is provided to meet
    // Keymint requirements
    let boot_patchlevel = 20201010;

    Ok(BootInfo {
        verified_boot_key,
        device_boot_locked,
        verified_boot_state,
        verified_boot_hash,
        boot_patchlevel,
    })
}

fn parse_hex_cstr(cstr: &CStr, name: &str) -> KmResult<Vec<u8>> {
    let hex_str = cstr
        .to_str()
        .map_err(|e| km_err!(InvalidArgument, "{name}: Hex string is not valid UTF-8: {e}"))?;

    if hex_str.len() % 2 != 0 {
        return Err(km_err!(
            InvalidArgument,
            "{name}: Hex string has odd length: {}",
            hex_str.len()
        ));
    }
    let mut bytes = vec_try![0u8; hex_str.len() / 2]?;
    hex::decode_to_slice(hex_str, &mut bytes)
        .map_err(|e| km_err!(InvalidArgument, "{name} has invalid hex string: {e}"))?;
    Ok(bytes)
}

fn keymint_ta(
    hw_info: HardwareInfo,
    rpc_info: RpcInfo,
    imp: crypto::Implementation,
    dev: device::Implementation,
) -> KmResult<KeyMintTa> {
    let mut ta = KeyMintTa::new(hw_info, rpc_info, imp, dev);
    ta.set_device_hmac(Box::new(VmDeviceHmac::new()?));

    let boot_info = boot_info_from_dt()?;
    ta.set_boot_info(boot_info)?;
    Ok(ta)
}

service_dispatcher! {
    enum KmServiceDispatcher {
        KmCommService,
        KmProvisioningService,
        KmSecureClockService,
    }
}

wrap_service!(KmCommService(RpcServer: UnbufferedService));
wrap_service!(KmProvisioningService(RpcServer: UnbufferedService));
wrap_service!(KmSecureClockService(RpcServer: UnbufferedService));

fn register_service_on_port<T>(
    dispatcher: &mut KmServiceDispatcher<PORT_COUNT>,
    port_name: &str,
    service: Rc<T>,
) -> KmResult<()>
where
    ServiceKind: From<Rc<T>>,
{
    let cfg = PortCfg::new(port_name)
        .map_err(|e| {
            km_err!(UnknownError, "could not create port config for {}: {:?}", port_name, e)
        })?
        .allow_ta_connect()
        .allow_ns_connect();

    dispatcher.add_service(service, cfg).map_err(|e| {
        km_err!(UnknownError, "could not add security vm service to dispatcher: {:?}", e)
    })
}

/// Main event loop for the KeyMint TA running in VM.
pub fn handle_port_connections(
    hw_info: HardwareInfo,
    rpc_info: RpcInfo,
    imp: crypto::Implementation,
    dev: kmr_ta::device::Implementation,
    rpc: Arc<VmTrustyRpc>,
) -> KmResult<()> {
    let ta = keymint_ta(hw_info, rpc_info, imp, dev)?;
    let shared_ta = Fragile::new(Rc::new(RefCell::new(ta)));

    let vm_comm_service = VmCommService::new_binder(shared_ta.clone());
    let comm_service_rpc_server = RpcServer::new(vm_comm_service.as_binder());
    let km_comm_service = KmCommService(comm_service_rpc_server);

    let vm_provisioning = VmProvisioning::new_binder(shared_ta.clone(), rpc);
    let provisioning_rpc_server = RpcServer::new(vm_provisioning.as_binder());
    let km_provisioning = KmProvisioningService(provisioning_rpc_server);

    let vm_secureclock = VmSecureClock::new_binder(shared_ta);
    let secureclock_rpc_server = RpcServer::new(vm_secureclock.as_binder());
    let km_secureclock = KmSecureClockService(secureclock_rpc_server);

    let mut dispatcher = KmServiceDispatcher::<PORT_COUNT>::new()
        .map_err(|e| km_err!(UnknownError, "could not create multi-service dispatcher: {:?}", e))?;

    register_service_on_port::<KmCommService>(
        &mut dispatcher,
        COMMSERVICE_PORT,
        Rc::new(km_comm_service),
    )?;
    register_service_on_port::<KmProvisioningService>(
        &mut dispatcher,
        PROVISIONING_PORT,
        Rc::new(km_provisioning),
    )?;
    register_service_on_port::<KmSecureClockService>(
        &mut dispatcher,
        SECURECLOCK_PORT,
        Rc::new(km_secureclock),
    )?;

    Manager::<_, _, PORT_COUNT, MAX_CONNECTION_COUNT>::new_with_dispatcher(dispatcher, [])
        .map_err(|e| km_err!(UnknownError, "could not create service manager: {:?}", e))?
        .run_event_loop()
        .map_err(|e| km_err!(UnknownError, "service manager received error: {:?}", e))
}
