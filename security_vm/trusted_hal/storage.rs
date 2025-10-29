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

//! Provides a safe, transactional wrapper around the Secure Storage AIDL interfaces.
//!
//! This module simplifies interactions with the underlying HAL by providing:
//!
//! - A RAII-based `Session` that automatically handles transaction cleanup.
//! - A `File` type with safe, lifetime-bound operations.

use android_hardware_security_see_storage::aidl::android::hardware::security::see::storage::{
    Availability::Availability,
    CreationMode::CreationMode,
    FileMode::FileMode,
    Filesystem::Filesystem,
    IFile::IFile,
    ISecureStorage::{
        ISecureStorage, ERR_AB_UPDATE_IN_PROGRESS, ERR_ALREADY_EXISTS, ERR_BAD_TRANSACTION,
        ERR_FS_TAMPERED, ERR_NOT_FOUND, ERR_UNSUPPORTED_PROPERTIES,
    },
    IStorageSession::IStorageSession,
    Integrity::Integrity,
    OpenOptions::OpenOptions,
};
use android_hardware_security_see_storage::binder::{self, Strong};
use core::num::TryFromIntError;
use core::sync::atomic::{AtomicBool, Ordering};
use log::{debug, trace, warn};
use service_manager::wait_for_interface;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("File not found: {0}")]
    FileNotFound(String),

    #[error("File already exists: {0}")]
    FileAlreadyExists(String),

    #[error("FS tampered")]
    FsTampered,

    #[error("Unsupported properties")]
    UnsupportedProperties,

    #[error("A/B update in progress")]
    AbUpdateInProgress,

    #[error("Bad transaction")]
    BadTransaction,

    #[error("Binder transaction failed: {status}")]
    Binder { status: binder::Status },

    #[error("Read returned unexpected size: expected {expected}, got {actual}")]
    ReadSizeMismatch { expected: usize, actual: usize },

    #[error("Failed to write all bytes: expected {expected}, wrote {actual}")]
    WriteSizeMismatch { expected: usize, actual: usize },

    #[error(transparent)]
    IntConversion(#[from] TryFromIntError),
}

/// A specialized `Result` type for storage operations.
pub type Result<T> = core::result::Result<T, Error>;

impl From<Error> for kmr_common::Error {
    fn from(e: Error) -> Self {
        kmr_common::km_err!(SecureHwCommunicationFailed, "{e:?}")
    }
}

/// Converts a `binder::Status` from a file operation (like open or delete) into a `storage::Error`.
fn file_op_error_to_storage_error(status: binder::Status, path: &str) -> Error {
    match status.service_specific_error() {
        ERR_NOT_FOUND => Error::FileNotFound(path.to_string()),
        ERR_ALREADY_EXISTS => Error::FileAlreadyExists(path.to_string()),
        _ => status.into(),
    }
}

impl From<binder::Status> for Error {
    fn from(status: binder::Status) -> Self {
        match status.service_specific_error() {
            ERR_FS_TAMPERED => Error::FsTampered,
            ERR_UNSUPPORTED_PROPERTIES => Error::UnsupportedProperties,
            ERR_AB_UPDATE_IN_PROGRESS => Error::AbUpdateInProgress,
            ERR_BAD_TRANSACTION => Error::BadTransaction,
            _ => Error::Binder { status },
        }
    }
}

impl From<binder::StatusCode> for Error {
    fn from(status_code: binder::StatusCode) -> Self {
        binder::Status::from(status_code).into()
    }
}

/// A tamper-proof filesystem.
pub const TAMPER_PROOF_FS: Filesystem = Filesystem {
    integrity: Integrity::TAMPER_PROOF_AT_REST,
    availability: Availability::BEFORE_USERDATA,
    persistent: true,
};

/// Options for opening a file for writing and reading, creating it if needed.
pub const OPEN_READ_WRITE: OpenOptions = OpenOptions {
    createMode: CreationMode::CREATE,
    accessMode: FileMode::READ_WRITE,
    truncateOnOpen: false,
};

/// Options for opening a file for reading only.
pub const OPEN_READ_ONLY: OpenOptions = OpenOptions {
    createMode: CreationMode::NO_CREATE,
    accessMode: FileMode::READ_ONLY,
    truncateOnOpen: false,
};

const SECURE_STORAGE_SERVICE_NAME: &str =
    "android.hardware.security.see.storage.ISecureStorage/default";

/// A connection to the secure storage service.
pub struct SecureStorage {
    inner: Strong<dyn ISecureStorage>,
}

impl SecureStorage {
    /// Connects to the secure storage service.
    pub fn connect() -> Result<Self> {
        trace!("Connecting to secure storage service...");
        let inner = wait_for_interface::<dyn ISecureStorage>(SECURE_STORAGE_SERVICE_NAME)?;
        debug!("Successfully connected to secure storage service.");
        Ok(Self { inner })
    }

    /// Starts a new transactional session.
    pub fn start_session(&self, file_system: &Filesystem) -> Result<Session> {
        let inner = self.inner.startSession(file_system)?;
        debug!("Successfully started a new secure storage session.");
        Ok(Session { inner, is_dirty: AtomicBool::new(false) })
    }
}

/// Creates a new transactional session for the tamper-proof filesystem.
///
/// This is a convenience function that connects to the `ISecureStorage` service
/// and starts a session with predefined tamper-proof properties.
pub fn new_tamper_proof_fs_session() -> Result<Session> {
    let storage = SecureStorage::connect()?;
    storage.start_session(&TAMPER_PROOF_FS)
}

/// A transactional session for secure storage operations.
///
/// This struct uses the RAII pattern as a safety guardrail. If a session with pending
/// changes is dropped without being committed, the transaction is aborted and a warning is
/// logged. To persist changes, you must explicitly call `.commit()` or `.commit_if_dirty()`
#[derive(Debug)]
#[must_use = "session changes are aborted if not explicitly committed"]
pub struct Session {
    inner: Strong<dyn IStorageSession>,
    /// Tracks if any write operations (e.g., `write`, `set_size`, `delete_file`)
    /// have been performed during this session. This is thread-safe.
    is_dirty: AtomicBool,
}

impl Session {
    /// Opens a file with the given path and options.
    ///
    /// The returned `File` is tied to the lifetime of this session, ensuring it
    /// cannot outlive the transaction it belongs to.
    pub fn open_file<'a>(&'a self, path: &str, options: &OpenOptions) -> Result<File<'a>> {
        let file = self
            .inner
            .openFile(path, options)
            .map_err(|status| file_op_error_to_storage_error(status, path))?;
        Ok(File { inner: file, session: self })
    }

    /// Deletes a file as part of the transaction.
    ///
    /// The deletion is staged and will only be persisted when the session is committed.
    pub fn delete_file(&self, path: &str) -> Result<()> {
        self.is_dirty.store(true, Ordering::Relaxed);
        self.inner.deleteFile(path).map_err(|status| file_op_error_to_storage_error(status, path))
    }

    /// Lists all filenames in the given directory path.
    ///
    /// This method handles the pagination of the underlying `IDir` interface,
    /// returning a complete list of all files in the directory.
    pub fn list_files_in_dir(&self, path: &str) -> Result<Vec<String>> {
        trace!("Listing files in directory: {path}");
        let dir = self
            .inner
            .openDir(path)
            .map_err(|status| file_op_error_to_storage_error(status, path))?;

        let mut all_filenames = Vec::new();
        loop {
            // A maxCount of 0 signifies no limit.
            let filenames = dir.readNextFilenames(0)?;
            if filenames.is_empty() {
                break;
            }
            all_filenames.extend(filenames);
        }

        debug!("Found {path} files in directory '{}'", all_filenames.len());
        Ok(all_filenames)
    }

    /// Commits all pending changes in the session unconditionally.
    ///
    /// This method consumes the session to prevent further operations.
    ///
    /// TODO(b/433726493): Investigate using `stageChangesForCommitOnAbUpdateComplete` for commit.
    /// The API allows staging changes during an A/B update, which is safer than a direct commit.
    pub fn commit(self) -> Result<()> {
        debug!("Committing all changes in the current session.");
        self.inner.commitChanges()?;
        self.is_dirty.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// Commits the transaction only if changes have been made.
    ///
    /// This method consumes the session to prevent further operations.
    pub fn commit_if_dirty(self) -> Result<()> {
        if self.is_dirty.load(Ordering::Relaxed) {
            debug!("Session is dirty, committing changes.");
            self.commit()
        } else {
            debug!("Session is clean, commit skipped.");
            Ok(())
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Warn if the session is still marked as dirty when dropped.
        if self.is_dirty.load(Ordering::Relaxed) {
            warn!("storage session dropped with uncommitted changes");
        }
    }
}

/// A safe wrapper around the `IFile` AIDL interface.
///
/// A `File` holds an immutable reference to its parent `Session`, ensuring
/// that the session always outlives any file handles associated with it. Any write
/// operations on a file will mark its parent session as dirty.
pub struct File<'a> {
    inner: Strong<dyn IFile>,
    session: &'a Session,
}

impl File<'_> {
    /// Gets the size of the file in bytes.
    pub fn get_size(&self) -> Result<usize> {
        Ok(self.inner.getSize()?.try_into()?)
    }

    /// Checks if the file is empty.
    pub fn is_empty(&self) -> Result<bool> {
        self.get_size().map(|size| size == 0)
    }

    /// Sets the size of the file. This may truncate or expand the file.
    pub fn set_size(&self, new_size: usize) -> Result<()> {
        self.session.is_dirty.store(true, Ordering::Relaxed);
        self.inner.setSize(new_size.try_into()?)?;
        Ok(())
    }

    /// Reads the entire content of the file.
    pub fn read_all(&self) -> Result<Vec<u8>> {
        let size = self.get_size()?;
        self.read_all_at(0, size)
    }

    /// Reads `size` bytes from the file starting at a specific `offset`.
    ///
    /// Returns an error if the number of bytes read does not match the requested size.
    pub fn read_all_at(&self, offset: usize, size: usize) -> Result<Vec<u8>> {
        let data = self.inner.read(size.try_into()?, offset.try_into()?)?;
        if data.len() == size {
            Ok(data)
        } else {
            Err(Error::ReadSizeMismatch { expected: size, actual: data.len() })
        }
    }

    /// Reads an array of `N` bytes from a specific offset.
    pub fn read_array_at<const N: usize>(&self, offset: usize) -> Result<[u8; N]> {
        let data_vec = self.read_all_at(offset, N)?;
        // TODO(b//451483572): Use slice_as_array to avoid redundant copy for the vector to array
        // conversion below.
        data_vec
            .try_into()
            .map_err(|vec: Vec<_>| Error::ReadSizeMismatch { expected: N, actual: vec.len() })
    }

    /// Writes a buffer to the file at a given `offset`.
    ///
    /// Returns the number of bytes written. This change is staged and requires
    /// the session to be committed.
    fn write_at(&self, offset: usize, buffer: &[u8]) -> Result<usize> {
        self.session.is_dirty.store(true, Ordering::Relaxed);
        Ok(self.inner.write(offset.try_into()?, buffer)?.try_into()?)
    }

    /// Writes the entire buffer to the file at a given `offset`.
    ///
    /// This method ensures that all bytes from the buffer are written. It returns an
    /// error if the number of bytes written does not match the buffer's length.
    ///
    /// This change is staged and requires the session to be committed.
    pub fn write_all_at(&self, offset: usize, buffer: &[u8]) -> Result<()> {
        let size_written = self.write_at(offset, buffer)?;

        if size_written == buffer.len() {
            Ok(())
        } else {
            Err(Error::WriteSizeMismatch { expected: buffer.len(), actual: size_written })
        }
    }
}
