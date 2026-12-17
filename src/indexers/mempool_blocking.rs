// RGB ops library for working with smart contracts on Bitcoin & Lightning
//
// SPDX-License-Identifier: Apache-2.0
//
// Written in 2019-2023 by
//     Dr Maxim Orlovsky <orlovsky@lnp-bp.org>
//
// Copyright (C) 2019-2023 LNP/BP Standards Association. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::num::NonZeroU32;

use esplora_client::BlockingClient;
use rgb::bitcoin::block::Header;
use rgb::bitcoin::Txid;
use rgbcore::validation::{ResolveWitness, SpvProof, WitnessResolverError, WitnessStatus};
use rgbcore::ChainNet;

use crate::indexers::esplora_blocking::esplora_client::Builder;
use crate::indexers::esplora_blocking::EsploraClient;
use crate::indexers::ResolveSpvProof;

/// Wrapper of an esplora client, necessary to implement the foreign `ResolveWitness` trait.
/// It assumes that mempool.space exposes the same APIs as esplora.
// Currently, this client is wrapping an `crate::indexers::esplora_blocking::EsploraClient`
// instance. If the mempool service changes in the future and is not compatible with
// esplora::BlockingClient, only the internal implementation needs to be modified.
pub struct MemPoolClient {
    inner: EsploraClient,
}

impl MemPoolClient {
    /// Creates a new `MemPoolClient` instance.
    ///
    /// # Arguments
    ///
    /// * `builder` - The builder for the mempool client.
    ///
    /// # Returns
    ///
    /// Returns the `MemPoolClient` instance.
    #[allow(clippy::result_large_err)]
    pub fn new(builder: Builder) -> Self {
        let inner = EsploraClient {
            inner: BlockingClient::from_builder(builder),
        };
        MemPoolClient { inner }
    }
}

impl ResolveWitness for MemPoolClient {
    fn check_chain_net(&self, chain_net: ChainNet) -> Result<(), WitnessResolverError> {
        self.inner.check_chain_net(chain_net)
    }

    fn resolve_witness(&self, txid: Txid) -> Result<WitnessStatus, WitnessResolverError> {
        self.inner.resolve_witness(txid)
    }

    fn get_block_header(&self, height: NonZeroU32) -> Result<Header, WitnessResolverError> {
        self.inner.get_block_header(height)
    }
}

impl ResolveSpvProof for MemPoolClient {
    fn resolve_spv_proof(&self, txid: Txid) -> Result<SpvProof, WitnessResolverError> {
        self.inner.resolve_spv_proof(txid)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod test {
    use rgbcore::vm::{WitnessOrd, WitnessPos};

    use super::*;
    use crate::indexers::esplora_blocking::tests::{dumb_tx, dumb_tx_info, mock_server};

    fn mock_client(path: &str, body: String) -> (MemPoolClient, std::thread::JoinHandle<String>) {
        let (url, request) = mock_server("200 OK", body);
        let client = MemPoolClient::new(Builder::new(&format!("{url}{path}")).timeout(5));
        (client, request)
    }

    fn assert_request(request: std::thread::JoinHandle<String>, path: &str) {
        let request = request.join().expect("join mock mempool server");
        assert!(
            request.starts_with(&format!("GET {path} HTTP/1.1")),
            "unexpected request {request}"
        );
    }

    #[test]
    fn checks_chain_net_under_the_base_path() {
        for (path, chain_net, genesis_hash) in [
            (
                "/api",
                ChainNet::BitcoinMainnet,
                "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
            ),
            (
                "/testnet/api",
                ChainNet::BitcoinTestnet3,
                "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
            ),
            (
                "/testnet4/api",
                ChainNet::BitcoinTestnet4,
                "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
            ),
        ] {
            let (client, request) = mock_client(path, genesis_hash.to_owned());

            client
                .check_chain_net(chain_net)
                .expect("matching chain net");

            assert_request(request, &format!("{path}/block-height/0"));
        }
    }

    #[test]
    fn rejects_wrong_chain_net() {
        let mainnet_genesis = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
        let (client, request) = mock_client("/testnet4/api", mainnet_genesis.to_owned());

        let error = client
            .check_chain_net(ChainNet::BitcoinTestnet4)
            .expect_err("reject wrong chain net");

        assert_eq!(error, WitnessResolverError::WrongChainNet);
        assert_request(request, "/testnet4/api/block-height/0");
    }

    #[test]
    fn resolves_witness_under_the_base_path() {
        let tx = dumb_tx(2);
        let txid = tx.compute_txid();
        let status = r#"{"confirmed":true,"block_height":1,"block_hash":"0000000000000000000000000000000000000000000000000000000000000000","block_time":1714777860}"#;
        let (client, request) = mock_client("/testnet4/api", dumb_tx_info(txid, 2, status));

        let resolved = client.resolve_witness(txid).expect("resolve witness");

        let position = WitnessPos::bitcoin(NonZeroU32::new(1).unwrap(), 1714777860).unwrap();
        assert_eq!(resolved, WitnessStatus::Resolved(tx, WitnessOrd::Mined(position)));
        assert_request(request, &format!("/testnet4/api/tx/{txid}"));
    }
}
