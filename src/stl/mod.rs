// RGB ops library for working with smart contracts on Bitcoin & Lightning
//
// SPDX-License-Identifier: Apache-2.0
//
// Written in 2019-2024 by
//     Dr Maxim Orlovsky <orlovsky@lnp-bp.org>
//
// Copyright (C) 2019-2024 LNP/BP Standards Association. All rights reserved.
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

mod specs;
#[allow(clippy::module_inception)]
mod stl;
mod error;
mod mime;
mod chain;

pub use chain::ProofOfReserves;
use error::Error;
pub use invoice::LIB_NAME_RGB_CONTRACT;
pub use mime::{MediaRegName, MediaType};
pub use specs::{
    Article, AssetSpec, Attachment, AttachmentName, AttachmentType, BlockNumber, BridgeLocation,
    BurnMeta, BurnReason, ContractSpec, ContractTerms, Details, EmbeddedMedia, EvmAddress,
    EvmContract, IssueMeta, Name, RejectListLocation, RejectListUrl, RicardianContract, Ticker,
    TickerChar, TokenData, UnicodeTicker, UnicodeTickerError,
};
pub use stl::{
    aluvm_stl, bitcoin_stl, commit_verify_stl, rgb_bridge_stl, rgb_burn_stl, rgb_commit_stl,
    rgb_contract_stl, rgb_logic_stl, rgb_ops_stl, rgb_unicode_ticker_stl, StandardTypes,
    LIB_ID_RGB_BRIDGE, LIB_ID_RGB_BURN, LIB_ID_RGB_COMMIT, LIB_ID_RGB_CONTRACT, LIB_ID_RGB_LOGIC,
    LIB_ID_RGB_OPS, LIB_ID_RGB_UNICODE_TICKER,
};

/// Library name for the strict-type library carrying the [`UnicodeTicker`].
pub const LIB_NAME_RGB_UNICODE_TICKER: &str = "RGBUnicodeTicker";

/// Library name for the strict-type library carrying the BFA bridge types.
pub const LIB_NAME_RGB_BRIDGE: &str = "RGBBridge";

/// Library name for the strict-type library carrying the burn types.
pub const LIB_NAME_RGB_BURN: &str = "RGBBurn";

pub const LIB_NAME_RGB_OPS: &str = "RGBStd";
pub const LIB_NAME_RGB_STORAGE: &str = "RGBStorage";
