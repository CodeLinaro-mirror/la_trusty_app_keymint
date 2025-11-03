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
use android_hardware_security_see_hwcrypto::aidl::android::hardware::security::see::hwcrypto::types::HalErrorCode::{
    ALLOCATION_ERROR, BAD_PARAMETER, BAD_STATE, GENERIC_ERROR, INVALID_KEY,
    SERIALIZATION_ERROR, UNAUTHORIZED, UNSUPPORTED,
};
use android_hardware_security_see_hwcrypto::binder::{self, Strong};
use core::num::TryFromIntError;
use log::debug;
use service_manager::wait_for_interface;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Binder transaction failed: {status}")]
    Binder { status: binder::Status },

    #[error("Generic error")]
    Generic,

    #[error("Desired operation cannot be performed because of the server current state")]
    BadState,

    #[error("Operation or parameters are not supported by the server")]
    Unsupported,

    #[error("Error encountered when parsing parameters")]
    Serialization,

    #[error("Server ran out of memory when performing operation")]
    Allocation,

    #[error("Provided key is not compatible with the operation")]
    InvalidKey,

    #[error("Bad parameter supplied for the desired operation")]
    BadParameter,

    #[error("Caller is not authorized to make this call")]
    Unauthorized,

    #[error("Expected Vector of size {expected}, but it was {actual}")]
    VecConversion { expected: usize, actual: usize },

    #[error("Unexpected error: {0}")]
    Unexpected(String),

    #[error(transparent)]
    IntConversion(#[from] TryFromIntError),
}

pub type Result<T> = core::result::Result<T, Error>;

impl From<binder::Status> for Error {
    fn from(status: binder::Status) -> Self {
        match status.service_specific_error() {
            GENERIC_ERROR => Error::Generic,
            BAD_STATE => Error::BadState,
            UNSUPPORTED => Error::Unsupported,
            SERIALIZATION_ERROR => Error::Serialization,
            ALLOCATION_ERROR => Error::Allocation,
            INVALID_KEY => Error::InvalidKey,
            BAD_PARAMETER => Error::BadParameter,
            UNAUTHORIZED => Error::Unauthorized,
            _ => Error::Binder { status },
        }
    }
}

impl From<binder::StatusCode> for Error {
    fn from(status_code: binder::StatusCode) -> Self {
        binder::Status::from(status_code).into()
    }
}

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
    pub fn new() -> Result<Self> {
        let inner = wait_for_interface::<dyn IHwCryptoKey>(HW_CRYPTO_KEY_SERVICE_NAME)?;
        debug!("Successfully connected to {HW_CRYPTO_KEY_SERVICE_NAME} service.");
        Ok(Self { inner })
    }

    /// Returns the client current DICE policy.
    /// This policy is encrypted and considered opaque from the client perspective.
    pub fn current_dice_policy(&self) -> Result<Vec<u8>> {
        Ok(self.inner.getCurrentDicePolicy()?)
    }

    /// Derives a key that is bound to the given DICE policy.
    pub fn derive_dice_policy_bound_key(
        &self,
        derivation_key: &DiceBoundDerivationKey,
        dice_policy: &[u8],
    ) -> Result<DiceBoundKeyResult> {
        Ok(self.inner.deriveDicePolicyBoundKey(derivation_key, dice_policy)?)
    }

    /// Derives a new key from the given parameters.
    fn derive_key(&self, params: &DerivedKeyParameters) -> Result<DerivedKey> {
        Ok(self.inner.deriveKey(params)?)
    }

    /// Derives a clear (plaintext) key of a specified size `N`.
    pub fn derive_clear_key<const N: usize>(
        &self,
        derivation_key: Option<OpaqueKey>,
        context: &[u8],
    ) -> Result<[u8; N]> {
        let params = DerivedKeyParameters {
            derivationKey: derivation_key,
            keyPolicy: DerivedKeyPolicy::ClearKeyPolicy(ClearKeyPolicy {
                keySizeBytes: N.try_into()?,
            }),
            context: context.to_vec(),
        };
        let derived_key = self.derive_key(&params)?;

        let DerivedKey::ExplicitKey(raw_key) = derived_key else {
            return Err(Error::Unexpected(
                "derive_key did not return an explicit key as expected".to_string(),
            ));
        };
        raw_key
            .try_into()
            .map_err(|v: Vec<u8>| Error::VecConversion { expected: N, actual: v.len() })
    }

    /// Retrieves the opaque keyslot material from the given key slot.
    pub fn get_keyslot_data(&self, slot: KeySlot) -> Result<OpaqueKey> {
        Ok(self.inner.getKeyslotData(slot)?)
    }

    /// Computes an HMAC for the given `context` data using an opaque hardware key.
    ///
    /// This method constructs and processes a command list for the `IHwCryptoOperations` HAL
    /// to perform the HMAC operation entirely within Trusted HAL, without exposing the key
    /// material.
    pub fn hmac(&self, key: OpaqueKey, context: &[u8]) -> Result<Vec<u8>> {
        let hw_crypto_op = self.inner.getHwCryptoOperations()?;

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
        hw_crypto_op.processCommandList(&mut crypto_sets)?;

        let result_set = crypto_sets
            .into_iter()
            .next()
            .ok_or(Error::Unexpected("Hardware returned no operation sets".to_string()))?;
        let output_op = result_set
            .operations
            .into_iter()
            .next()
            .ok_or(Error::Unexpected("Operation set was empty".to_string()))?;
        match output_op {
            CryptoOperation::DataOutput(OperationData::DataBuffer(mac)) => Ok(mac),
            _ => Err(Error::Unexpected(
                "First operation was not the expected DataOutput".to_string(),
            )),
        }
    }
}
