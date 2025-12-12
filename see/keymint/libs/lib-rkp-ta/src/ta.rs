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

//! Implements the IVmAttestation Binder interface.

use crate::ops::AttestationOps;
use alloc::sync::Arc;
use alloc::vec::Vec;
use android_trusty_vm_attestation::aidl::android::trusty::vm_attestation::IVmAttestation::{
    BnVmAttestation, IVmAttestation, MacedPublicKey::MacedPublicKey,
    RemotelyProvisionedKey::RemotelyProvisionedKey,
};
use android_trusty_vm_attestation::binder::{self, BinderFeatures, Interface, Status, Strong};
use log::trace;

/// Service implementing the IVmAttestation AIDL interface.
pub(crate) struct VmAttestation {
    ops: Arc<dyn AttestationOps>,
}

impl VmAttestation {
    /// Creates a new `IVmAttestation` binder.
    pub fn new_binder(ops: Arc<dyn AttestationOps>) -> Strong<dyn IVmAttestation> {
        BnVmAttestation::new_binder(Self { ops }, BinderFeatures::default())
    }
}

impl Interface for VmAttestation {}

impl IVmAttestation for VmAttestation {
    fn generateEcdsaP256KeyPair(&self) -> binder::Result<RemotelyProvisionedKey> {
        trace!("IVmAttestation: generateEcdsaP256KeyPair called");
        Err(Status::new_service_specific_error_str(
            1,
            Some("generateEcdsaP256KeyPair not implemented"),
        ))
    }

    fn generateCertificateRequest(
        &self,
        _challenge: &[u8],
        _keys_to_sign: &[MacedPublicKey],
    ) -> binder::Result<Vec<u8>> {
        trace!("IVmAttestation: generateCertificateRequest called");
        let _uds_certs = self.ops.uds_certs().map_err(|e| {
            Status::new_service_specific_error_str(
                1,
                Some(format!("fetching uds_certs failed: {e:?}")),
            )
        })?;
        Err(Status::new_service_specific_error_str(
            1,
            Some("generateCertificateRequest not implemented"),
        ))
    }

    fn requestAttestation(
        &self,
        _csr: &[u8],
        _remotely_provisioned_key_blob: &[u8],
        _remotely_provisioned_cert: &[u8],
    ) -> binder::Result<Vec<u8>> {
        trace!("IVmAttestation: requestAttestation called");
        Err(Status::new_service_specific_error_str(1, Some("requestAttestation not implemented")))
    }
}
