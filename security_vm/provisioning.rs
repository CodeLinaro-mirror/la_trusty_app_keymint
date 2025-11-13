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

//! Provides the `IProvisioning` binder implementation for the KeyMint TA.

use super::trusted_hal;
use crate::secure_storage_manager;
use android_trusty_provisioning::aidl::android::trusty::provisioning::IProvisioning::{
    BnProvisioning, IProvisioning,
};
use android_trusty_provisioning::binder;

// Re-export the AttestationIds from the module for other parts of the crate.
pub(crate) use android_trusty_provisioning::aidl::android::trusty::provisioning::IProvisioning::AttestationIds::AttestationIds;

/// Implementation of the `IProvisioning` binder for KeyMint.
#[derive(Debug)]
pub(super) struct VmProvisioning;

impl binder::Interface for VmProvisioning {}

impl VmProvisioning {
    /// Creates a new `IProvisioning` binder service.
    pub(super) fn new_binder() -> binder::Strong<dyn IProvisioning> {
        let service = Self;
        BnProvisioning::new_binder(service, binder::BinderFeatures::default())
    }
}

impl IProvisioning for VmProvisioning {
    fn provisionAttestationIds(&self, attest_ids: &AttestationIds) -> binder::Result<()> {
        let device_state = trusted_hal::new_device_state()?;
        if !device_state.provisioningAllowed()? {
            return Err(binder::Status::new_exception_str(
                binder::ExceptionCode::ILLEGAL_STATE,
                Some("provisioning is not allowed!"),
            ));
        }

        secure_storage_manager::provision_attestation_ids(attest_ids.into()).map_err(|e| {
            binder::Status::new_exception_str(
                binder::ExceptionCode::TRANSACTION_FAILED,
                Some(format!("failed to provision attestation ids: {e:?}")),
            )
        })
    }
}
