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

//! Provides a safe wrapper for the `IHwCryptoKey` AIDL interface.

use crate::security_vm::common::{Context, KmResult};
use android_hardware_security_see_hwcrypto::aidl::android::hardware::security::see::hwcrypto::{
    types::{HmacOperationParameters::HmacOperationParameters, OperationData::OperationData},
    CryptoOperation::CryptoOperation,
    CryptoOperationSet::CryptoOperationSet,
    IHwCryptoKey::{
        ClearKeyPolicy::ClearKeyPolicy, DerivedKey::DerivedKey,
        DerivedKeyParameters::DerivedKeyParameters, DerivedKeyPolicy::DerivedKeyPolicy,
        IHwCryptoKey,
    },
    IOpaqueKey::IOpaqueKey,
    OperationParameters::OperationParameters,
};
use android_hardware_security_see_hwcrypto::binder::Strong;
use kmr_common::km_err;
use log::debug;
use service_manager::wait_for_interface;

// Re-export AIDL types for convenient use by clients of this module.
pub use android_hardware_security_see_hwcrypto::aidl::android::hardware::security::see::hwcrypto::IHwCryptoKey::{
    DeviceKeyId::DeviceKeyId,
    DiceBoundDerivationKey::DiceBoundDerivationKey,
    DiceBoundKeyResult::DiceBoundKeyResult,
    KeySlot::KeySlot,
};

/// A strong reference to an opaque hardware-bound key.
pub type OpaqueKey = Strong<dyn IOpaqueKey>;

const HW_CRYPTO_KEY_SERVICE_NAME: &str =
    "android.hardware.security.see.hwcrypto.IHwCryptoKey/default";

/// A client for the `IHwCryptoKey` Trusted HAL.
///
/// This struct holds a strong reference to the remote binder service, providing
/// high-level methods for key derivation and management operations. An instance of
/// this struct represents an active connection.
#[derive(Debug)]
pub struct HwCryptoKey {
    inner: Strong<dyn IHwCryptoKey>,
}

impl HwCryptoKey {
    /// Establishes a connection to the `IHwCryptoKey` service.
    pub fn new() -> KmResult<Self> {
        let inner = wait_for_interface::<dyn IHwCryptoKey>(HW_CRYPTO_KEY_SERVICE_NAME)
            .with_context(|| format!("connect to interface {HW_CRYPTO_KEY_SERVICE_NAME}"))?;
        debug!("Successfully connected to {HW_CRYPTO_KEY_SERVICE_NAME} service.");
        Ok(Self { inner })
    }

    /// Returns the client current DICE policy.
    /// This policy is encrypted and considered opaque from the client perspective.
    pub fn current_dice_policy(&self) -> KmResult<Vec<u8>> {
        self.inner.getCurrentDicePolicy().context("get current DICE policy")
    }

    /// Derives a key that is bound to the given DICE policy.
    pub fn derive_dice_policy_bound_key(
        &self,
        derivation_key: &DiceBoundDerivationKey,
        dice_policy: &[u8],
    ) -> KmResult<DiceBoundKeyResult> {
        self.inner
            .deriveDicePolicyBoundKey(derivation_key, dice_policy)
            .context("derive DICE policy bound key")
    }

    /// Derives a new key from the given parameters.
    fn derive_key(&self, params: &DerivedKeyParameters) -> KmResult<DerivedKey> {
        self.inner.deriveKey(params).context("derive key")
    }

    /// Derives a clear (plaintext) key of a specified size `N`.
    pub fn derive_clear_key<const N: usize>(
        &self,
        derivation_key: Option<OpaqueKey>,
        context: &[u8],
    ) -> KmResult<[u8; N]> {
        let params = DerivedKeyParameters {
            derivationKey: derivation_key,
            keyPolicy: DerivedKeyPolicy::ClearKeyPolicy(ClearKeyPolicy {
                keySizeBytes: N.try_into()?,
            }),
            context: context.to_vec(),
        };
        let derived_key = self.derive_key(&params)?;

        let DerivedKey::ExplicitKey(raw_key) = derived_key else {
            return Err(km_err!(
                SecureHwCommunicationFailed,
                "derive_key did not return an explicit key as expected"
            ));
        };
        raw_key.try_into().map_err(|v: Vec<u8>| {
            km_err!(
                SecureHwCommunicationFailed,
                "Expected key of size {}, but HAL returned size {}",
                N,
                v.len()
            )
        })
    }

    /// Retrieves the opaque keyslot material from the given key slot.
    pub fn get_keyslot_data(&self, slot: KeySlot) -> KmResult<OpaqueKey> {
        self.inner.getKeyslotData(slot).context("get keyslot data")
    }

    /// Computes an HMAC for the given `context` data using an opaque hardware key.
    ///
    /// This method constructs and processes a command list for the `IHwCryptoOperations` HAL
    /// to perform the HMAC operation entirely within Trusted HAL, without exposing the key
    /// material.
    pub fn hmac(&self, key: OpaqueKey, context: &[u8]) -> KmResult<Vec<u8>> {
        let hw_crypto_op = self.inner.getHwCryptoOperations().context("get hwcrypto operations")?;

        // Build the command list.
        let hmac_parameters = HmacOperationParameters { key: Some(key) };
        let op_parameters = OperationParameters::Hmac(hmac_parameters);
        let operations = vec![
            CryptoOperation::DataOutput(OperationData::DataBuffer(Vec::new())),
            CryptoOperation::SetOperationParameters(op_parameters),
            CryptoOperation::DataInput(OperationData::DataBuffer(context.to_vec())),
            CryptoOperation::Finish(None),
        ];
        let mut crypto_sets = vec![CryptoOperationSet { context: None, operations }];

        // Execute the command list.
        hw_crypto_op.processCommandList(&mut crypto_sets).context("process command list")?;

        // Extract the result.
        let result_set = crypto_sets.into_iter().next().ok_or_else(|| {
            km_err!(SecureHwCommunicationFailed, "hardware returned no operation sets")
        })?;
        let output_op = result_set
            .operations
            .into_iter()
            .next()
            .ok_or_else(|| km_err!(SecureHwCommunicationFailed, "operation set was empty"))?;
        match output_op {
            CryptoOperation::DataOutput(OperationData::DataBuffer(mac)) => Ok(mac),
            _ => Err(km_err!(
                SecureHwCommunicationFailed,
                "first operation was not the expected DataOutput"
            )),
        }
    }
}
