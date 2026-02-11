/*
 * Copyright (C) 2026 The Android Open Source Project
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

//! Provides the `ISecureClock` binder implementation for the KeyMint TA.

use alloc::rc::Rc;
use android_hardware_security_secureclock::aidl::android::hardware::security::secureclock::ISecureClock::{
    BnSecureClock, ISecureClock
};
use android_hardware_security_secureclock::aidl::android::hardware::security::secureclock::{Timestamp, TimeStampToken};
use android_hardware_security_secureclock::binder::{self, Status};
use core::cell::RefCell;
use fragile::Fragile;
use kmr_ta::KeyMintTa;
use kmr_wire::AsCborValue;
use kmr_wire::types::{GenerateTimeStampRequest, PerformOpReq, PerformOpResponse, PerformOpRsp};

/// Implementation of the `ISecureClock` binder for KeyMint.
pub(super) struct VmSecureClock {
    km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
}

impl binder::Interface for VmSecureClock {}

impl VmSecureClock {
    /// Creates a new `ISecureClock` binder service.
    pub(super) fn new_binder(
        km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
    ) -> binder::Strong<dyn ISecureClock> {
        let service = Self { km_ta };
        BnSecureClock::new_binder(service, binder::BinderFeatures::default())
    }

    fn execute_req(&self, req: PerformOpReq) -> binder::Result<PerformOpResponse> {
        let mut ta = self
            .km_ta
            .get()
            .try_borrow_mut()
            .expect("KeyMintTa TA is already borrowed; re-entrant call detected!");

        let req_data = req
            .into_vec()
            .map_err(|_| Status::new_exception(binder::ExceptionCode::BAD_PARCELABLE, None))?;

        let rsp_data = ta.process(&req_data);
        PerformOpResponse::from_slice(&rsp_data)
            .map_err(|_| Status::new_exception(binder::ExceptionCode::BAD_PARCELABLE, None))
    }
}

impl ISecureClock for VmSecureClock {
    fn generateTimeStamp(&self, challenge: i64) -> binder::Result<TimeStampToken::TimeStampToken> {
        let req =
            PerformOpReq::SecureClockGenerateTimeStamp(GenerateTimeStampRequest { challenge });
        let response = self.execute_req(req)?;

        // TODO(b/478144293): remove serialization code and use kmr_ta::generate_timestamp directly
        // once it is made public
        if response.error_code == 0 {
            match response.rsp {
                Some(PerformOpRsp::SecureClockGenerateTimeStamp(result)) => {
                    Ok(TimeStampToken::TimeStampToken {
                        challenge: result.ret.challenge,
                        timestamp: Timestamp::Timestamp {
                            milliSeconds: result.ret.timestamp.milliseconds,
                        },
                        mac: result.ret.mac,
                    })
                }
                _ => Err(Status::new_exception(binder::ExceptionCode::ILLEGAL_STATE, None)),
            }
        } else {
            Err(Status::new_service_specific_error(response.error_code, None))
        }
    }
}
