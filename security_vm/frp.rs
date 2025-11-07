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

//! Implements Factory Reset Protection (FRP) storage traits using the secure storage HAL.
//!
//! This module provides implementations for `FrpSecretStorage` and `FrpDataStorage`
//! for the KeyMint VM environment, backed by the `ISecureStorage` Trusted HAL.

use super::common::KmResult;
use super::trusted_hal::new_tamper_proof_early_persistent_fs_session;
use crate::consts::frp::{frp_data_file_name, FRP_DATA_FILE_PREFIX, FRP_SECRET_FILE_NAME};
use kmr_common::frp_err;
use log::info;
use secure_storage_aidl_wrapper::{
    error::Error,
    file::{OPEN_EXISTING_FOR_READ_ONLY, OPEN_READ_WRITE},
};

/// An implementation of `FrpSecretStorage` for the KeyMint in VM that uses the `ISecureStorage`
/// Trusted HAL.
pub struct VmFrpSecretStorage;

impl kmr_ta::device::FrpSecretStorage for VmFrpSecretStorage {
    fn store_secret(&mut self, secret: [u8; 32]) -> KmResult<()> {
        info!("Storing FRP secret...");
        let session = new_tamper_proof_early_persistent_fs_session()
            .map_err(|e| frp_err!(Failed, "new_tamper_proof_early_persistent_fs_session: {e:?}"))?;
        let file = session.open_file(FRP_SECRET_FILE_NAME, &OPEN_READ_WRITE).map_err(|e| {
            frp_err!(Failed, "open file '{FRP_SECRET_FILE_NAME}' for writing: {e:?}")
        })?;
        file.write_all_at(0, &secret).map_err(|e| frp_err!(Failed, "write_all_at: {e:?}"))?;
        session.close().map_err(|e| frp_err!(Failed, "close: {e:?}"))
    }

    fn retrieve_secret(&self) -> KmResult<[u8; 32]> {
        info!("Retrieving FRP secret...");
        let session = new_tamper_proof_early_persistent_fs_session()
            .map_err(|e| frp_err!(Failed, "new_tamper_proof_early_persistent_fs_session: {e:?}"))?;
        let file = match session.open_file(FRP_SECRET_FILE_NAME, &OPEN_EXISTING_FOR_READ_ONLY) {
            Ok(file) => file,
            // Per the IFactoryResetProtection spec: "If the `setFrpSecret()` method has never
            // been called, the FRP secret must default to all zeros."
            // A `FileNotFound` error indicates the secret has never been set, so we must return
            // the default all-zeros value.
            Err(Error::FileNotFound(_)) => return Ok([0u8; 32]),
            Err(e) => {
                return Err(frp_err!(
                    Failed,
                    "open file '{FRP_SECRET_FILE_NAME}' for reading: {e:?}"
                ))
            }
        };
        file.read_array_at(0).map_err(|e| frp_err!(Failed, "read_array_at: {e:?}"))
    }
}

/// An implementation of `FrpDataStorage` for the KeyMint in VM that uses the `ISecureStorage`
/// Trusted HAL.
pub struct VmFrpDataStorage;

impl kmr_ta::device::FrpDataStorage for VmFrpDataStorage {
    fn store_data(&mut self, key: &str, data: &[u8]) -> KmResult<()> {
        let file_name = frp_data_file_name(key);
        let session = new_tamper_proof_early_persistent_fs_session()
            .map_err(|e| frp_err!(Failed, "new_tamper_proof_early_persistent_fs_session: {e:?}"))?;
        let file = session
            .open_file(&file_name, &OPEN_READ_WRITE)
            .map_err(|e| frp_err!(Failed, "open_file: data (write): {e:?}"))?;
        file.write_all_at(0, data).map_err(|e| frp_err!(Failed, "write_all_at: {e:?}"))?;
        session.close().map_err(|e| frp_err!(Failed, "close: {e:?}"))
    }

    fn retrieve_data(&self, key: &str) -> KmResult<Option<Vec<u8>>> {
        let session = new_tamper_proof_early_persistent_fs_session()
            .map_err(|e| frp_err!(Failed, "new_tamper_proof_early_persistent_fs_session: {e:?}"))?;
        let file_name = frp_data_file_name(key);
        let file = match session.open_file(&file_name, &OPEN_EXISTING_FOR_READ_ONLY) {
            Ok(file) => file,
            Err(Error::FileNotFound(_)) => return Ok(None),
            Err(e) => return Err(frp_err!(Failed, "open_file: data (read): {e:?}")),
        };
        file.read_all().map(Some).map_err(|e| frp_err!(Failed, "read_all: {e:?}"))
    }

    fn delete_data(&mut self, key: &str) -> KmResult<()> {
        let file_name = frp_data_file_name(key);
        let session = new_tamper_proof_early_persistent_fs_session()
            .map_err(|e| frp_err!(Failed, "new_tamper_proof_early_persistent_fs_session: {e:?}"))?;
        session.delete_file(&file_name).map_err(|e| frp_err!(Failed, "delete_file: {e:?}"))?;
        session.close().map_err(|e| frp_err!(Failed, "close: delete_data: {e:?}"))
    }

    fn clear(&mut self) -> KmResult<()> {
        let session = new_tamper_proof_early_persistent_fs_session()
            .map_err(|e| frp_err!(Failed, "new_tamper_proof_early_persistent_fs_session: {e:?}"))?;
        let file_names = session
            .list_files_in_dir(".")
            .map_err(|e| frp_err!(Failed, "list_files_in_dir: {e:?}"))?;
        for file_name in file_names {
            if file_name.starts_with(FRP_DATA_FILE_PREFIX) {
                session
                    .delete_file(&file_name)
                    .map_err(|e| frp_err!(Failed, "delete_file: clear loop: {e:?}"))?;
            }
        }
        session.close().map_err(|e| frp_err!(Failed, "close: clear: {e:?}"))
    }
}
