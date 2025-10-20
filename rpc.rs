/*
 * Copyright (C) 2022 The Android Open Source Project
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
//! Trusty implementation of `RetrieveRpcArtifacts`. Currently, this supports
//! only IRPC V3.

use crate::secure_storage_manager;
use hwbcc::{get_bcc, sign_data, HwBccMode, SigningAlgorithm, HWBCC_MAX_RESP_PAYLOAD_LENGTH};
use kmr_common::{crypto, rpc_err, Error};
use kmr_ta::device::{
    CsrSigningAlgorithm, DiceInfo, PubDiceArtifacts, RetrieveRpcArtifacts, RpcV2Req,
};
use kmr_ta::rkp::serialize_cbor;
use kmr_wire::{cbor::value::Value, rpc};

// SignerName is a string identifier that indicates both the signing authority
// as well as the format of the UdsCertChain
const SIGNER_NAME: &str = "GSMIRkpSecp384r1";

pub struct TrustyRpc {
    /// A randomly generated, ephemeral key for HMAC operations.
    /// When KeyMint is running in a VM, this key is generated once upon instantiation
    /// (usually once per-boot).
    #[cfg_attr(not(feature = "security_vm_km_w_trusted_hal"), allow(dead_code))]
    ephemeral_hmac_key: [u8; 32],
}

impl TrustyRpc {
    pub fn new(rng: &mut dyn crypto::Rng) -> Self {
        let mut ephemeral_hmac_key = [0u8; 32];
        rng.fill_bytes(&mut ephemeral_hmac_key);
        Self { ephemeral_hmac_key }
    }
}

impl RetrieveRpcArtifacts for TrustyRpc {
    #[cfg(not(feature = "security_vm_km_w_trusted_hal"))]
    fn derive_bytes_from_hbk(
        &self,
        hkdf: &dyn crypto::Hkdf,
        context: &[u8],
        output_len: usize,
    ) -> Result<Vec<u8>, Error> {
        use hwkey::{Hwkey, KdfVersion};

        /// This matches the value of kMasterKeyDerivationData in
        /// trusty/user/app/keymaster/trusty_remote_provisioning_context.cpp
        const HBK_KEY_DERIVATION_DATA: &[u8] = b"RemoteKeyProvisioningMasterKey";

        let hwkey_session =
            Hwkey::open().map_err(|e| rpc_err!(Failed, "failed to connect to Hwkey: {:?}", e))?;
        let mut key_buf = kmr_common::vec_try![0u8; output_len]?;
        hwkey_session
            .derive_key_req()
            .unique_key()
            .kdf(KdfVersion::Version(1))
            .derive(HBK_KEY_DERIVATION_DATA, key_buf.as_mut_slice())
            .map_err(|e| rpc_err!(Failed, "failed to derive hardware backed key: {:?}", e))?;
        hkdf.hkdf(&[], &key_buf, context, output_len)
    }

    #[cfg(feature = "security_vm_km_w_trusted_hal")]
    fn derive_bytes_from_hbk(
        &self,
        _hkdf: &dyn crypto::Hkdf,
        _context: &[u8],
        _output_len: usize,
    ) -> Result<Vec<u8>, Error> {
        Err(rpc_err!(
            Failed,
            "HBK is not needed when KeyMint runs in VM; \
        See b/450507881 for more details."
        ))
    }

    #[cfg(feature = "security_vm_km_w_trusted_hal")]
    fn compute_hmac_sha256(
        &self,
        hmac: &dyn crypto::Hmac,
        _hkdf: &dyn crypto::Hkdf,
        input: &[u8],
    ) -> Result<Vec<u8>, Error> {
        crypto::hmac_sha256(hmac, &self.ephemeral_hmac_key, input)
    }

    fn get_dice_info<'a>(&self, _test_mode: rpc::TestMode) -> Result<DiceInfo, Error> {
        let mut bcc_buf = [0u8; HWBCC_MAX_RESP_PAYLOAD_LENGTH];
        // Note: Test mode is ignored as this currently supports only IRPC V3.
        let bcc = get_bcc(HwBccMode::Release, &mut bcc_buf)
            .map_err(|e| rpc_err!(Failed, "failed to get DICE Info: {:?}", e))?;
        // Construct `UdsCerts` as an empty CBOR map if not exist
        let uds_certs_data = match secure_storage_manager::read_uds_cert() {
            Ok(uds_certs) => {
                let encoded_certs = uds_certs
                    .into_iter()
                    .map(|cert| Value::Bytes(cert.encoded_certificate))
                    .collect::<Vec<_>>();
                serialize_cbor(&Value::Map(vec![(
                    Value::Text(SIGNER_NAME.to_string()),
                    Value::Array(encoded_certs),
                )]))
            }
            Err(err) => {
                log::warn!("Failed to read UDS certificates: {err:?}");
                serialize_cbor(&Value::Map(Vec::new()))
            }
        }?;
        let pub_dice_artifacts =
            PubDiceArtifacts { uds_certs: uds_certs_data, dice_cert_chain: bcc.to_vec() };
        let dice_info = DiceInfo {
            pub_dice_artifacts,
            signing_algorithm: CsrSigningAlgorithm::EdDSA,
            rpc_v2_test_cdi_priv: None,
        };
        Ok(dice_info)
    }

    fn sign_data(
        &self,
        _ec: &dyn crypto::Ec,
        _data: &[u8],
        _rpc_v2: Option<RpcV2Req>,
    ) -> Result<Vec<u8>, Error> {
        // This is marked unimplemented because we override `sign_data_in_cose_sign1` below.
        Err(rpc_err!(Failed, "unimplemented"))
    }

    fn sign_data_in_cose_sign1(
        &self,
        _ec: &dyn crypto::Ec,
        signing_algorithm: &CsrSigningAlgorithm,
        payload: &[u8],
        aad: &[u8],
        _rpc_v2: Option<RpcV2Req>,
    ) -> Result<Vec<u8>, Error> {
        match signing_algorithm {
            CsrSigningAlgorithm::EdDSA => {}
            _ => {
                return Err(rpc_err!(
                    Failed,
                    "requested signing algorithm: {:?}, but only ED25519 is supported.",
                    signing_algorithm
                ));
            }
        }

        let mut cose_sign1_buf = [0u8; HWBCC_MAX_RESP_PAYLOAD_LENGTH];
        // Note: Test mode is ignored as this currently supports only IRPC V3.
        let cose_sign1 = sign_data(
            HwBccMode::Release,
            SigningAlgorithm::ED25519,
            payload,
            aad,
            &mut cose_sign1_buf,
        )
        .map_err(|e| rpc_err!(Failed, "failed to get signed data: {:?}", e))?;
        Ok(cose_sign1.to_vec())
    }
}
