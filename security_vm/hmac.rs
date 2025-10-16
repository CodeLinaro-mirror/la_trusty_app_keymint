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
use super::trusted_hal::keys::{self, KeySlot};
use kmr_common::crypto;
use kmr_ta::device::DeviceHmac;
use kmr_wire::keymint::Digest;
use log::error;

/// An implementation of `DeviceHmac` that uses the `HwCryptoKey` service.
#[derive(Debug, Default, Clone)]
pub struct VmDeviceHmac;

impl DeviceHmac for VmDeviceHmac {
    fn hmac(&self, imp: &dyn crypto::Hmac, data: &[u8]) -> KmResult<Vec<u8>> {
        let key = hmac_key()?;
        let mut hmac_op = imp.begin(key.into(), Digest::Sha256)?;
        hmac_op.update(data)?;
        hmac_op.finish()
    }

    fn get_hmac_key(&self) -> Option<crypto::hmac::Key> {
        match hmac_key() {
            Ok(key) => Some(key),
            Err(e) => {
                error!("failed to get the shated HMAC Key: {e:?}");
                None
            }
        }
    }
}

fn hmac_key() -> KmResult<crypto::hmac::Key> {
    let hw_crypto_key = keys::HwCryptoKey::new()?;
    let key_slot_data = hw_crypto_key.get_keyslot_data(KeySlot::KEYMINT_SHARED_HMAC_KEY)?;
    // TODO(b/451483585): Return the proper AuthToken HMAC key here.
    let key: [u8; crypto::SHA256_DIGEST_LEN] =
        hw_crypto_key.derive_clear_key(Some(key_slot_data), &[])?;
    Ok(crypto::hmac::Key::new(key.to_vec()))
}
