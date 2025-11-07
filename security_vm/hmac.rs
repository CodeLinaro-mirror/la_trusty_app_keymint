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

//! Implementation of `DeviceHmac` trait for the KeyMint Security VM.

use super::common::KmResult;
use super::trusted_hal::keys::{self, KeySlot, OpaqueKey};
use kmr_common::{crypto, km_err};
use kmr_ta::device::DeviceHmac;
use once_cell::sync::OnceCell;

#[derive(Debug)]
struct CachedKeyData {
    hw_crypto_key: keys::HwCryptoKey,

    /// Holds the AuthToken HMAC key, which supports the Authentication in Android.
    ///
    /// See https://source.android.com/docs/security/features/authentication for more info.
    authtoken_hmac_key: OpaqueKey,
}

/// An implementation of `DeviceHmac` that uses the `HwCryptoKey` service.
///
/// In this implementation, no clear Device HMAC key is returned. The MAC is computed via the
/// `IHwCryptoOperations` HAL.
#[derive(Debug, Default)]
pub struct VmDeviceHmac {
    cache: OnceCell<CachedKeyData>,
}

impl DeviceHmac for VmDeviceHmac {
    fn hmac(&self, _imp: &dyn crypto::Hmac, data: &[u8]) -> KmResult<Vec<u8>> {
        let cached = self.cache.get_or_try_init::<_, kmr_common::Error>(|| {
            let hw_crypto_key = keys::HwCryptoKey::new()
                .map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))?;
            let authtoken_hmac_key = hw_crypto_key
                .get_keyslot_data(KeySlot::KEYMINT_SHARED_HMAC_KEY)
                .map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))?;
            Ok(CachedKeyData { hw_crypto_key, authtoken_hmac_key })
        })?;
        cached
            .hw_crypto_key
            .hmac(cached.authtoken_hmac_key.clone(), data)
            .map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))
    }
}
