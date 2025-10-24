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
use super::trusted_hal::storage::{self, new_tamper_proof_fs_session, Error};
use crate::consts::frp::{frp_data_file_name, FRP_DATA_FILE_PREFIX, FRP_SECRET_FILE_NAME};

/// An implementation of `FrpSecretStorage` for the KeyMint in VM that uses the `ISecureStorage`
/// Trusted HAL.
pub struct VmFrpSecretStorage;

impl kmr_ta::device::FrpSecretStorage for VmFrpSecretStorage {
    fn store_secret(&mut self, secret: [u8; 32]) -> KmResult<()> {
        let session = new_tamper_proof_fs_session()?;
        let file = session.open_file(FRP_SECRET_FILE_NAME, &storage::OPEN_READ_WRITE)?;
        file.write_all_at(0, &secret)?;
        session.commit()?;
        Ok(())
    }

    fn retrieve_secret(&self) -> KmResult<[u8; 32]> {
        let session = new_tamper_proof_fs_session()?;
        let file = session.open_file(FRP_SECRET_FILE_NAME, &storage::OPEN_READ_ONLY)?;
        Ok(file.read_array_at(0)?)
    }
}

/// An implementation of `FrpDataStorage` for the KeyMint in VM that uses the `ISecureStorage`
/// Trusted HAL.
pub struct VmFrpDataStorage;

impl kmr_ta::device::FrpDataStorage for VmFrpDataStorage {
    fn store_data(&mut self, key: &str, data: &[u8]) -> KmResult<()> {
        let file_name = frp_data_file_name(key);
        let session = new_tamper_proof_fs_session()?;
        let file = session.open_file(&file_name, &storage::OPEN_READ_WRITE)?;
        file.write_all_at(0, data)?;
        session.commit()?;
        Ok(())
    }

    fn retrieve_data(&self, key: &str) -> KmResult<Option<Vec<u8>>> {
        let session = new_tamper_proof_fs_session()?;
        let file_name = frp_data_file_name(key);
        let file = match session.open_file(&file_name, &storage::OPEN_READ_ONLY) {
            Ok(file) => file,
            Err(Error::FileNotFound(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(file.read_all().map(Some)?)
    }

    fn delete_data(&mut self, key: &str) -> KmResult<()> {
        let file_name = frp_data_file_name(key);
        let session = new_tamper_proof_fs_session()?;
        session.delete_file(&file_name)?;
        session.commit()?;
        Ok(())
    }

    fn clear(&mut self) -> KmResult<()> {
        let session = new_tamper_proof_fs_session()?;
        let file_names = session.list_files_in_dir(".")?;
        for file_name in file_names {
            if file_name.starts_with(FRP_DATA_FILE_PREFIX) {
                session.delete_file(&file_name)?;
            }
        }
        session.commit_if_dirty()?;
        Ok(())
    }
}
