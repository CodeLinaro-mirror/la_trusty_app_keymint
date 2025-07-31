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

use kmr_common::frp_err;
use storage::Port;
use storage::{FileState, OpenMode, Session};

/// FRP secret storage requires secrecy, tamper detection and persistence across device wipes.
const SECRET_PORT: Port = Port::TamperDetectPersist;
const FRP_SECRET_FILE_NAME: &str = "frp_secret_v0";

// FRP data storage requires persistence across device wipes.  We don't need the secrecy and
// tamper detection provided by [`Port::TamperDetectPersist`].
const DATA_PORT: Port = Port::TamperDetectPersist;
const FRP_DATA_FILE_PREFIX: &str = "frp_data_v0_";

pub struct TrustyFrpSecretStorage;

impl kmr_ta::device::FrpSecretStorage for TrustyFrpSecretStorage {
    fn store_secret(&mut self, secret: [u8; 32]) -> Result<(), kmr_common::Error> {
        Session::new(SECRET_PORT, /* wait_for_port */ true)
            .map_err(|e| frp_err!(Failed, "Couldn't connect to storage: {:?}", e))?
            .write(FRP_SECRET_FILE_NAME, &secret)
            .map_err(|e| frp_err!(Failed, "Couldn't write secret to storage: {:?}", e))
    }

    fn retrieve_secret(&self) -> Result<[u8; 32], kmr_common::Error> {
        let mut result = [0_u8; 32];
        match Session::new(SECRET_PORT, /* wait_for_port */ true)
            .map_err(|e| frp_err!(Failed, "Couldn't connect to storage: {:?}", e))?
            .read(FRP_SECRET_FILE_NAME, &mut result)
        {
            Ok(_) | Err(storage::Error::Code(trusty_sys::Error::NotFound)) => Ok(result),
            Err(e) => Err(frp_err!(Failed, "Couldn't read secret from storage: {:?}", e)),
        }
    }
}

pub struct TrustyFrpDataStorage;

impl kmr_ta::device::FrpDataStorage for TrustyFrpDataStorage {
    fn store_data(&mut self, key: &str, data: &[u8]) -> Result<(), kmr_common::Error> {
        let file_name = format!("{FRP_DATA_FILE_PREFIX}{key}");
        Session::new(DATA_PORT, /* wait_for_port */ true)
            .map_err(|e| frp_err!(Failed, "Couldn't connect to storage: {:?}", e))?
            .write(&file_name, data)
            .map_err(|e| frp_err!(Failed, "Couldn't write data to storage: {:?}", e))
    }

    fn retrieve_data(&self, key: &str) -> Result<Option<Vec<u8>>, kmr_common::Error> {
        let file_name = format!("{FRP_DATA_FILE_PREFIX}{key}");
        let mut session = Session::new(DATA_PORT, /* wait_for_port */ true)
            .map_err(|e| frp_err!(Failed, "Couldn't connect to storage: {:?}", e))?;

        let file = match session.open_file(&file_name, OpenMode::Open) {
            Ok(file) => file,
            Err(storage::Error::Code(trusty_sys::Error::NotFound)) => return Ok(None),
            Err(e) => return Err(frp_err!(Failed, "Couldn't open file: {:?}", e)),
        };

        let file_size = session
            .get_size(&file)
            .map_err(|e| frp_err!(Failed, "Couldn't get size of file: {:?}", e))?;
        let mut result = Vec::new();
        result
            .try_reserve(file_size as usize)
            .map_err(|e| frp_err!(Failed, "Couldn't reserve memory for file: {e:?}"))?;
        let mut buf = [0_u8; 512];
        while result.len() < file_size as usize {
            let data = session
                .read_at(&file, result.len(), &mut buf)
                .map_err(|e| frp_err!(Failed, "Couldn't read file: {:?}", e))?;
            result.extend_from_slice(data);
        }

        Ok(Some(result))
    }

    fn delete_data(&mut self, key: &str) -> Result<(), kmr_common::Error> {
        let file_name = format!("{FRP_DATA_FILE_PREFIX}{key}");
        Session::new(DATA_PORT, /* wait_for_port */ true)
            .map_err(|e| frp_err!(Failed, "Couldn't connect to storage: {:?}", e))?
            .remove(&file_name)
            .map_err(|e| frp_err!(Failed, "Couldn't delete data from storage: {:?}", e))
    }

    fn clear(&mut self) -> Result<(), kmr_common::Error> {
        let mut session = Session::new(DATA_PORT, /* wait_for_port */ true)
            .map_err(|e| frp_err!(Failed, "Couldn't connect to storage: {:?}", e))?;
        let mut first_err = None;
        for entry in
            session.list_files().map_err(|e| frp_err!(Failed, "Couldn't list files: {:?}", e))?
        {
            let result = match entry {
                Ok((file_name, state)) => remove_frp_file(&mut session, &file_name, state),
                Err(e) => Err(frp_err!(Failed, "Error listing file: {:?}", e)),
            };

            if let Err(e) = result {
                first_err.get_or_insert(e);
            }
        }

        match first_err {
            Some(err) => Err(err),
            _ => Ok(()),
        }
    }
}

fn remove_frp_file(
    session: &mut Session,
    file_name: &str,
    state: FileState,
) -> Result<(), kmr_common::Error> {
    if !file_name.starts_with(FRP_DATA_FILE_PREFIX) {
        return Ok(());
    }

    if state != FileState::Committed {
        Err(frp_err!(Failed, "Tried to delete uncommitted file {}.", file_name))
    } else {
        session
            .remove(file_name)
            .map_err(|e| frp_err!(Failed, "Couldn't delete data from storage: {:?}", e))
    }
}
