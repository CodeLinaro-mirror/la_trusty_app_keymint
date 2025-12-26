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
use alloc::boxed::Box;
use alloc::rc::Rc;
use core::cell::RefCell;
use fragile::Fragile;
use kmr_common::{crypto, km_err};
use kmr_ta::{device, HardwareInfo, KeyMintTa, RpcInfo};
use rpcbinder::RpcServer;
use tipc::{service_dispatcher, wrap_service, Manager, PortCfg};

const COMMSERVICE_PORT: &str = "com.android.trusty.keymint.commservice";
const PROVISIONING_PORT: &str = "android.trusty.provisioning.IProvisioning/security_vm_keymint";

fn keymint_ta(
    hw_info: HardwareInfo,
    rpc_info: RpcInfo,
    imp: crypto::Implementation,
    dev: device::Implementation,
) -> KeyMintTa {
    let mut ta = KeyMintTa::new(hw_info, rpc_info, imp, dev);
    ta.set_device_hmac(Box::new(VmDeviceHmac::default()));
    ta
}

service_dispatcher! {
    enum KmServiceDispatcher {
        KmCommService,
        KmProvisioningService,
    }
}

wrap_service!(KmCommService(RpcServer: UnbufferedService));
wrap_service!(KmProvisioningService(RpcServer: UnbufferedService));

/// Main event loop for the KeyMint TA running in VM.
pub fn handle_port_connections(
    hw_info: HardwareInfo,
    rpc_info: RpcInfo,
    imp: crypto::Implementation,
    dev: kmr_ta::device::Implementation,
) -> KmResult<()> {
    let ta = keymint_ta(hw_info, rpc_info, imp, dev);
    let shared_ta = Fragile::new(Rc::new(RefCell::new(ta)));

    let vm_comm_service = VmCommService::new_binder(shared_ta.clone());
    let comm_service_rpc_server = RpcServer::new(vm_comm_service.as_binder());
    let km_comm_service = KmCommService(comm_service_rpc_server);

    let vm_provisioning = VmProvisioning::new_binder(shared_ta);
    let provisioning_rpc_server = RpcServer::new(vm_provisioning.as_binder());
    let km_provisioning = KmProvisioningService(provisioning_rpc_server);

    let mut dispatcher = KmServiceDispatcher::<2>::new()
        .map_err(|e| km_err!(UnknownError, "could not create multi-service dispatcher: {:?}", e))?;

    let cfg = PortCfg::new(COMMSERVICE_PORT)
        .map_err(|e| {
            km_err!(UnknownError, "could not create port config for {}: {:?}", COMMSERVICE_PORT, e)
        })?
        .allow_ta_connect()
        .allow_ns_connect();

    dispatcher.add_service(Rc::new(km_comm_service), cfg).map_err(|e| {
        km_err!(UnknownError, "could not add security vm service to dispatcher: {:?}", e)
    })?;

    let cfg = PortCfg::new(PROVISIONING_PORT)
        .map_err(|e| {
            km_err!(UnknownError, "could not create port config for {}: {:?}", PROVISIONING_PORT, e)
        })?
        .allow_ta_connect()
        .allow_ns_connect();

    dispatcher.add_service(Rc::new(km_provisioning), cfg).map_err(|e| {
        km_err!(UnknownError, "could not add security vm service to dispatcher: {:?}", e)
    })?;

    Manager::<_, _, 2, 2>::new_with_dispatcher(dispatcher, [])
        .map_err(|e| km_err!(UnknownError, "could not create service manager: {:?}", e))?
        .run_event_loop()
        .map_err(|e| km_err!(UnknownError, "service manager received error: {:?}", e))
}
