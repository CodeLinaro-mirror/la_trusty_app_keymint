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

//! Provides common utility functions for error handling and type conversion.

use android_hardware_security_see_storage::binder::{self, ExceptionCode};
use core::array::TryFromSliceError;
use core::debug_assert;
use core::fmt::{Debug, Display};
use kmr_common::{km_err, km_verr, Error, ErrorKind};
use kmr_wire::keymint::ErrorCode;
use log::warn;

/// A convenient type alias for `Result<T, kmr_common::Error>`.
pub(crate) type KmResult<T> = Result<T, Error>;

/// A helper trait to add contextual information to an error, reducing boilerplate.
pub(super) trait Context<T> {
    /// Prepends context to a `Result`'s error, converting the error type if necessary.
    ///
    /// The context is evaluated lazily.
    fn with_context<C, F>(self, context: F) -> KmResult<T>
    where
        C: Display,
        F: FnOnce() -> C;

    /// Prepends static context to a `Result`'s error.
    fn context<C>(self, context: C) -> KmResult<T>
    where
        C: Display,
        Self: Sized, // Required to call another method on the same trait.
    {
        self.with_context(|| context)
    }
}

/// Implementation to convert `TryFromSliceError` errors.
impl<T> Context<T> for Result<T, TryFromSliceError> {
    fn with_context<C, F>(self, context: F) -> KmResult<T>
    where
        C: Display,
        F: FnOnce() -> C,
    {
        self.map_err(|e| {
            km_err!(InvalidArgument, "{}: failed to convert slice to array: {}", context(), e)
        })
    }
}

/// Implementation to convert `binder::Status` errors.
impl<T> Context<T> for Result<T, binder::Status> {
    fn with_context<C, F>(self, context: F) -> KmResult<T>
    where
        C: Display,
        F: FnOnce() -> C,
    {
        self.map_err(|e| {
            let error_code = match e.exception_code() {
                ExceptionCode::ILLEGAL_ARGUMENT => ErrorCode::InvalidArgument,
                _ => ErrorCode::SecureHwCommunicationFailed,
            };
            km_verr!(error_code, "{}: {:?}", context(), e)
        })
    }
}

/// Implementation to convert `binder::StatusCode` errors.
impl<T> Context<T> for Result<T, binder::StatusCode> {
    fn with_context<C, F>(self, context: F) -> KmResult<T>
    where
        C: Display,
        F: FnOnce() -> C,
    {
        self.map_err(|e| km_err!(SecureHwCommunicationFailed, "{}: {:?}", context(), e))
    }
}

/// Implementation to add more context to an existing `kmr_common::Error` if possible.
///
/// Note: Context can only be prepended to error variants that already contain a
/// message string, such as `Error::Hal` and `Error::Rpc`. For other variants,
/// this is a no-op.
impl<T> Context<T> for KmResult<T> {
    fn with_context<C, F>(self, context: F) -> KmResult<T>
    where
        C: Display,
        F: FnOnce() -> C,
    {
        self.map_err(|e| {
            let kind = match e.kind() {
                // Only variants with a `String` can be easily updated.
                ErrorKind::Hal(code, s) => ErrorKind::Hal(*code, format!("{}: {}", context(), s)),
                ErrorKind::Rpc(code, s) => ErrorKind::Rpc(*code, format!("{}: {}", context(), s)),
                // Other variants do not store a message, so context cannot be added.
                _ => return e,
            };
            match e.location() {
                Some(l) => Error::new_at(l, kind),
                None => Error::from(kind),
            }
        })
    }
}

/// Retries a fallible operation up to a definite number of times.
pub(crate) fn retry_definite<F, T, E>(
    total_attempts: usize,
    mut operation: F,
    context: &str,
) -> Result<T, E>
where
    F: FnMut() -> Result<T, E>,
    E: Debug,
{
    debug_assert!(
        total_attempts > 0,
        "retry_definite must be called with at least one attempt: {}",
        total_attempts
    );
    for i in 1..total_attempts {
        match operation() {
            Ok(result) => return Ok(result),
            Err(e) => {
                warn!("Attempt {i}/{total_attempts} to '{context}' failed: {e:?}. Retrying...");
            }
        }
    }
    operation()
}

/// Retries a fallible operation indefinitely until it succeeds.
pub(crate) fn retry_indefinite<F, T, E>(mut operation: F, context: &str) -> Result<T, E>
where
    F: FnMut() -> Result<T, E>,
    E: Debug,
{
    loop {
        match operation() {
            Ok(result) => return Ok(result),
            Err(e) => warn!("Attempt to '{context}' failed: {e:?}. Retrying indefinitely..."),
        }
    }
}
