// Copyright 2025, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Implementation of HwCryptoHmac for the hwcrypto_thal crate.

use crate::error::{Error, Result};
use crate::{HwCryptoKey, KeySlot, OpaqueKey};
use alloc::vec::Vec;
use once_cell::unsync::OnceCell;

/// An implementation helper that uses the HwCryptoKey struct.
///
/// In this implementation, no clear Device HMAC key is returned.
/// The MAC is computed via the IHwCryptoOperations HAL.
#[derive(Debug)]
pub struct HwCryptoHmac {
    hw_crypto_key: HwCryptoKey,
    authtoken_hmac_key: OnceCell<OpaqueKey>,
}

impl From<HwCryptoKey> for HwCryptoHmac {
    fn from(hw_crypto_key: HwCryptoKey) -> Self {
        Self { hw_crypto_key, authtoken_hmac_key: OnceCell::new() }
    }
}

impl HwCryptoHmac {
    /// Calculates the HMAC over the data using the agreed device HMAC key managed by
    /// the IHwCryptoKey Trusted HAL
    pub fn hmac(&self, data: &[u8]) -> Result<Vec<u8>> {
        let cached = self.authtoken_hmac_key.get_or_try_init::<_, Error>(|| {
            self.hw_crypto_key.get_keyslot_data(KeySlot::KEYMINT_SHARED_HMAC_KEY)
        })?;

        self.hw_crypto_key.hmac(cached.clone(), data)
    }
}
