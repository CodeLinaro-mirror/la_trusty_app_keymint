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

//! This module groups the ICommService binder, exposed within the KeyMint VM,
//! which serves as the communication channel between the KeyMint VM and the
//! host.

use android_keymint_trusty_commservice::aidl::android::keymint::trusty::commservice::ICommService::{
    BnCommService, ICommService,
};
use android_keymint_trusty_commservice::binder;
use alloc::vec::Vec;
use alloc::rc::Rc;
use log::info;
use tipc::{service_dispatcher, wrap_service, Manager, PortCfg, TipcError};
use rpcbinder::RpcServer;

const KEYMINT_COMMSERVICE_PORT: &str = "com.android.trusty.keymint.commservice";

/// KeyMint ICommService binder.
pub struct KeymintTrustyComm;

impl binder::Interface for KeymintTrustyComm {}

impl KeymintTrustyComm {
    /// Creates a new KeymintTrustyComm binder.
    pub fn new_binder() -> binder::Strong<dyn ICommService> {
        let keymint_comm = KeymintTrustyComm;
        BnCommService::new_binder(keymint_comm, binder::BinderFeatures::default())
    }
}

impl ICommService for KeymintTrustyComm {
    fn execute_transact(&self, _req_data: &[u8]) -> binder::Result<Vec<u8>> {
        // TODO(b/376340041): Connect to the KeyMint TA for request processing.
        Ok(Vec::new())
    }
}

wrap_service!(CommService(RpcServer: UnbufferedService));

service_dispatcher! {
    enum KmCommServices {
        CommService,
    }
}

pub fn main_loop() -> Result<(), TipcError> {
    info!("Hello from KeyMint CommService TA!");
    let service = KeymintTrustyComm::new_binder();
    let direct_rpc_server = RpcServer::new(service.as_binder());
    let direct = CommService(direct_rpc_server);

    let cfg = PortCfg::new(KEYMINT_COMMSERVICE_PORT)
        .expect("failed to create port config")
        .allow_ta_connect()
        .allow_ns_connect();

    let mut dispatcher = KmCommServices::<1>::new().expect("dispatcher creation failed");
    dispatcher
        .add_service(Rc::new(direct), cfg)
        .expect("failed to add direct KeymintCommService to dispatcher");
    Manager::<_, _, 1, 1>::new_with_dispatcher(dispatcher, [])
        .expect("Manager could not be created")
        .run_event_loop()
}
