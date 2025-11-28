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

//! Defines the abstract operations for VM Attestation and Key Provisioning.

use alloc::vec::Vec;
use anyhow::Result;

/// Placeholder for DiceCert if not defined externally.
pub struct DiceCert(pub Vec<u8>);

/// Placeholder for VmPayloadDetail if not defined externally.
pub struct VmPayloadDetail(pub Vec<u8>);

/// Defines platform-specific logic for attestation and key derivation.
pub trait AttestationOps: Send + Sync {
    /// Derives a Key Encryption Key (KEK) from the hardware-backed secret.
    ///
    /// # Arguments
    /// * `context` - Contextual information (often called "info" in KDFs) used to
    ///               cryptographically bind the derived key to a specific usage.
    ///               This ensures that the "real" root key remains hidden and
    ///               callers receive a purpose-specific key.
    ///
    /// Default impl derives from the Sealing CDI (legacy RKP VM behavior).
    fn derive_kek(&self, context: &[u8]) -> Result<Vec<u8>>;

    /// Validates the DICE chain of the client VM requesting attestation.
    ///
    /// The Portable RKP TA library validates the vendor DICE chain up to the pvmfw
    /// certificate. However, since the library is generic, it cannot know which
    /// specific client workloads (e.g., Microdroid, Trusty Client TA) are
    /// authorized to run on a given platform.
    ///
    /// # Implementation Note
    /// This method acts as a policy hook. The Platform integrator must implement
    /// this method to inspect the vm_dice_certs and verify that the client VM
    /// is authorized to receive an attestation certificate on this device.
    ///
    /// # Returns
    /// * Ok(VmPayloadDetail) - The Client VM is authorized. Returns the payload hashes
    ///   to be included in the leaf attestation certificate.
    /// * Err - The Client VM is not recognized or authorized.
    fn validate_vm(&self, vm_dice_certs: &[DiceCert]) -> Result<VmPayloadDetail>;

    /// Returns the UDS certificates.
    ///
    /// # Returns
    /// A Vec<u8> containing the CBOR-encoded UdsCerts map, as defined in the
    /// IRemotelyProvisionedComponent HAL CDDL:
    ///
    /// ```text
    /// UdsCerts = {
    ///     * SignerName => UdsCertChain
    /// }
    /// ```
    fn uds_certs(&self) -> Result<Vec<u8>>;
}

/// A default, no-op implementation of `AttestationOps`.
///
/// This struct is useful for boilerplate, testing, or initial integration where
/// platform-specific logic is not yet available. All methods return an error.
#[derive(Default)]
pub struct DefaultAttestationOps;

impl AttestationOps for DefaultAttestationOps {
    fn derive_kek(&self, _context: &[u8]) -> Result<Vec<u8>> {
        anyhow::bail!("derive_kek not implemented in DefaultAttestationOps")
    }

    fn validate_vm(&self, _vm_dice_certs: &[DiceCert]) -> Result<VmPayloadDetail> {
        anyhow::bail!("validate_vm not implemented in DefaultAttestationOps")
    }

    fn uds_certs(&self) -> Result<Vec<u8>> {
        anyhow::bail!("uds_certs not implemented in DefaultAttestationOps")
    }
}
