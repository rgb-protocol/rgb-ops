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

mod any;
#[cfg(feature = "esplora_blocking")]
pub mod esplora_blocking;
#[cfg(feature = "electrum_blocking")]
pub mod electrum_blocking;

#[cfg(feature = "mempool_blocking")]
pub mod mempool_blocking;

#[cfg(feature = "bitcoind_blocking")]
pub mod bitcoind_blocking;

pub use any::AnyResolver;
use rgb::bitcoin::Txid;
use rgb::validation::{ResolveWitness, SpvProof, WitnessResolverError};

/// Trait to retrieve the SPV inclusion proof of a mined TX.
///
/// This is the counterpart of the verification performed during validation via
/// [`ResolveWitness::get_block_header`]: it lets a wallet obtain, from its own indexer,
/// the proofs it then hands to its counterparties inside a consignment.
pub trait ResolveSpvProof {
    /// Return the [`SpvProof`] for the TX with the given `txid`.
    ///
    /// Fails if the TX is unknown to the indexer or is not mined yet.
    ///
    /// Returns `Err(NotSupported)` by default, so that an indexer whose backend cannot
    /// produce inclusion proofs opts out with an empty `impl` instead of a stub. Such an
    /// indexer stays fully usable: it simply never attaches proofs to the consignments it
    /// produces, and the ones it receives are verified by retrieving the witness TX.
    fn resolve_spv_proof(&self, _txid: Txid) -> Result<SpvProof, WitnessResolverError> {
        Err(WitnessResolverError::NotSupported)
    }
}

/// An indexer which [`AnyResolver`] can wrap.
///
/// Blanket-implemented; it exists only so that [`AnyResolver`] can hold a single boxed
/// value offering both capabilities. Producing SPV proofs is optional, see
/// [`ResolveSpvProof::resolve_spv_proof`].
pub trait Indexer: ResolveWitness + ResolveSpvProof {}

impl<T: ResolveWitness + ResolveSpvProof> Indexer for T {}

/// The error for a failed lookup of the block at `height`.
///
/// `answered` tells whether the backend replied to the lookup with an error, rather than failing to
/// reply: only then can the height be beyond the tip, which is checked against the height of the
/// best chain returned by `tip` (`None` if fetching it failed too). A failure to reply is reported
/// as it is, without asking the backend again, which would only repeat its retries.
///
/// A height beyond the tip has no block, which [`WitnessResolverError::NoBlockAtHeight`] reports
/// as such: it is a fact about the height and not about the indexer, unlike any other failure.
/// Checking the tip instead of reading the error of the lookup keeps this independent of how a
/// given backend words its errors.
#[cfg(any(
    feature = "esplora_blocking",
    feature = "electrum_blocking",
    feature = "bitcoind_blocking"
))]
fn block_lookup_error(
    height: std::num::NonZeroU32,
    answered: bool,
    tip: impl FnOnce() -> Option<u64>,
    err: impl ToString,
) -> WitnessResolverError {
    if answered && tip().is_some_and(|tip| u64::from(height.get()) > tip) {
        WitnessResolverError::NoBlockAtHeight(height)
    } else {
        WitnessResolverError::ResolverIssue(None, err.to_string())
    }
}

#[cfg(test)]
#[cfg(any(
    feature = "esplora_blocking",
    feature = "electrum_blocking",
    feature = "bitcoind_blocking"
))]
mod test {
    use std::num::NonZeroU32;

    use super::*;

    const HEIGHT: NonZeroU32 = NonZeroU32::new(100).unwrap();

    fn issue() -> WitnessResolverError { WitnessResolverError::ResolverIssue(None, s!("failed")) }

    #[test]
    fn block_lookup_error_beyond_tip() {
        assert_eq!(
            block_lookup_error(HEIGHT, true, || Some(99), "failed"),
            WitnessResolverError::NoBlockAtHeight(HEIGHT)
        );
    }

    #[test]
    fn block_lookup_error_within_tip() {
        assert_eq!(block_lookup_error(HEIGHT, true, || Some(100), "failed"), issue());
        assert_eq!(block_lookup_error(HEIGHT, true, || Some(101), "failed"), issue());
    }

    #[test]
    fn block_lookup_error_without_tip() {
        assert_eq!(block_lookup_error(HEIGHT, true, || None, "failed"), issue());
    }

    #[test]
    fn block_lookup_error_unanswered_skips_tip() {
        assert_eq!(
            block_lookup_error(HEIGHT, false, || unreachable!("tip fetched"), "failed"),
            issue()
        );
    }
}
