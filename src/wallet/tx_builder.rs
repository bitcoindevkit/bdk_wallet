// Bitcoin Dev Kit
// Written in 2020 by Alekos Filini <alekos.filini@gmail.com>
//
// Copyright (c) 2020-2021 Bitcoin Dev Kit Developers
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Transaction builder
//!
//! ## Example
//!
//! ```
//! # use std::str::FromStr;
//! # use bitcoin::*;
//! # use bdk_wallet::*;
//! # use bdk_wallet::ChangeSet;
//! # use bdk_wallet::error::CreateTxError;
//! # use anyhow::Error;
//! # let to_address = Address::from_str("2N4eQYCbKUHCCTUjBJeHcJp9ok6J2GZsTDt").unwrap().assume_checked();
//! # let mut wallet = doctest_wallet!();
//! // create a TxBuilder from a wallet
//! let mut tx_builder = wallet.build_tx();
//!
//! tx_builder
//!     // Create a transaction with one output to `to_address` of 50_000 satoshi
//!     .add_recipient(to_address.script_pubkey(), Amount::from_sat(50_000))
//!     // With a custom fee rate of 5.0 satoshi/vbyte
//!     .fee_rate(FeeRate::from_sat_per_vb(5).expect("valid feerate"))
//!     // Only spend non-change outputs
//!     .do_not_spend_change();
//! let psbt = tx_builder.finish()?;
//! # Ok::<(), anyhow::Error>(())
//! ```

use alloc::{boxed::Box, vec::Vec};
use core::fmt;

use alloc::sync::Arc;

use bitcoin::psbt::{self, Psbt};
use bitcoin::script::PushBytes;
use bitcoin::{
    Amount, FeeRate, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Weight,
    absolute, transaction::Version,
};
use miniscript::{DescriptorPublicKey, policy::semantic};
use rand_core::RngCore;
use serde::Serialize;

use super::coin_selection::CoinSelectionAlgorithm;
use super::utils::shuffle_slice;
use super::{CreateTxError, Wallet};
use crate::collections::{HashMap, HashSet};
use crate::psbt::validated_non_witness_prevout;
use crate::{KeychainKind, LocalOutput, Utxo, WeightedUtxo};

/// An extra condition that must be satisfied but that is out of control of the user
/// TODO: use `bitcoin::LockTime` and `bitcoin::Sequence`
#[derive(Hash, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Default, Serialize)]
pub struct Condition {
    /// Optional CheckSequenceVerify condition
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csv: Option<Sequence>,
    /// Optional timelock condition
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timelock: Option<absolute::LockTime>,
}

/// Cannot merge block-based and time-based requirements for the same timelock type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MixedTimelockUnits;

impl fmt::Display for MixedTimelockUnits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "Cannot merge block-based and time-based requirements for the same timelock type",
        )
    }
}

impl core::error::Error for MixedTimelockUnits {}

impl Condition {
    fn merge_nlocktime(
        a: absolute::LockTime,
        b: absolute::LockTime,
    ) -> Result<absolute::LockTime, MixedTimelockUnits> {
        if !a.is_same_unit(b) {
            Err(MixedTimelockUnits)
        } else if a > b {
            Ok(a)
        } else {
            Ok(b)
        }
    }

    fn merge_nsequence(a: Sequence, b: Sequence) -> Result<Sequence, MixedTimelockUnits> {
        // Compare the values as BIP-68 decodes them: only the type flag and the lower 16 bits
        // count. A value with the disable flag set makes OP_CSV a no-op, so it requires nothing.
        match (a.to_relative_lock_time(), b.to_relative_lock_time()) {
            (Some(lock_a), Some(lock_b)) if !lock_a.is_same_unit(lock_b) => Err(MixedTimelockUnits),
            (Some(lock_a), Some(lock_b)) if lock_b.is_implied_by(lock_a) => Ok(a),
            (Some(_), None) => Ok(a),
            _ => Ok(b),
        }
    }

    /// Merge two [`Condition`]s into the strictest combined CSV / CLTV requirements.
    ///
    /// Useful when combining external and internal keychain requirements into one `Condition`
    /// before passing it to the transaction builder.
    pub fn merge(mut self, other: &Condition) -> Result<Self, MixedTimelockUnits> {
        match (self.csv, other.csv) {
            (Some(a), Some(b)) => self.csv = Some(Self::merge_nsequence(a, b)?),
            (None, any) => self.csv = any,
            _ => {}
        }

        match (self.timelock, other.timelock) {
            (Some(a), Some(b)) => self.timelock = Some(Self::merge_nlocktime(a, b)?),
            (None, any) => self.timelock = any,
            _ => {}
        }

        Ok(self)
    }

    /// Returns `true` if there are no extra conditions to verify
    pub fn is_null(&self) -> bool {
        self.csv.is_none() && self.timelock.is_none()
    }
}

/// Derives a condition using the default spending-policy rule. Returns `None` if timelocks
/// require explicit path selection or conditions cannot be merged.
pub(crate) fn timelock_condition(
    policy: &semantic::Policy<DescriptorPublicKey>,
) -> Option<Condition> {
    match policy {
        semantic::Policy::Older(t) => Some(Condition {
            csv: Some((*t).into()),
            timelock: None,
        }),
        semantic::Policy::After(t) => Some(Condition {
            csv: None,
            timelock: Some((*t).into()),
        }),
        semantic::Policy::Thresh(thresh) => {
            let mut conditions = thresh.iter().map(|sub| timelock_condition(sub));
            if thresh.is_and() {
                conditions.try_fold(Condition::default(), |requirements, condition| {
                    let condition = condition?;
                    requirements.merge(&condition).ok()
                })
            } else if conditions
                .all(|condition| condition.is_some_and(|condition| condition.is_null()))
            {
                Some(Condition::default())
            } else {
                None
            }
        }
        semantic::Policy::Unsatisfiable
        | semantic::Policy::Trivial
        | semantic::Policy::Key(_)
        | semantic::Policy::Sha256(_)
        | semantic::Policy::Hash256(_)
        | semantic::Policy::Ripemd160(_)
        | semantic::Policy::Hash160(_) => Some(Condition::default()),
    }
}

/// Returns the OP_CLTV lock time that every way of satisfying `policy` requires, if any.
pub(crate) fn required_timelock(
    policy: &semantic::Policy<DescriptorPublicKey>,
) -> Option<absolute::LockTime> {
    match policy {
        semantic::Policy::After(t) => Some((*t).into()),
        semantic::Policy::Thresh(thresh) => {
            let required: Vec<_> = thresh
                .iter()
                .filter_map(|sub| required_timelock(sub))
                .collect();
            // A satisfaction can avoid OP_CLTV if `k` of the sub-policies don't need it.
            if thresh.n() - required.len() >= thresh.k() {
                None
            } else if thresh.is_and() {
                required.into_iter().max_by_key(|t| t.to_consensus_u32())
            } else {
                required.into_iter().min_by_key(|t| t.to_consensus_u32())
            }
        }
        _ => None,
    }
}

/// A transaction builder
///
/// A `TxBuilder` is created by calling [`build_tx`] or [`build_fee_bump`] on a wallet. After
/// assigning it, you set options on it until finally calling [`finish`] to consume the builder and
/// generate the transaction.
///
/// Each option setting method on `TxBuilder` takes and returns `&mut self` so you can chain calls
/// as in the following example:
///
/// ```
/// # use bdk_wallet::*;
/// # use bdk_wallet::tx_builder::*;
/// # use bitcoin::*;
/// # use core::str::FromStr;
/// # use bdk_wallet::ChangeSet;
/// # use bdk_wallet::error::CreateTxError;
/// # use anyhow::Error;
/// # let mut wallet = doctest_wallet!();
/// # let addr1 = Address::from_str("2N4eQYCbKUHCCTUjBJeHcJp9ok6J2GZsTDt").unwrap().assume_checked();
/// # let addr2 = addr1.clone();
/// // chaining
/// let psbt1 = {
///     let mut builder = wallet.build_tx();
///     builder
///         .ordering(TxOrdering::Untouched)
///         .add_recipient(addr1.script_pubkey(), Amount::from_sat(50_000))
///         .add_recipient(addr2.script_pubkey(), Amount::from_sat(50_000));
///     builder.finish()?
/// };
///
/// // non-chaining
/// let psbt2 = {
///     let mut builder = wallet.build_tx();
///     builder.ordering(TxOrdering::Untouched);
///     for addr in &[addr1, addr2] {
///         builder.add_recipient(addr.script_pubkey(), Amount::from_sat(50_000));
///     }
///     builder.finish()?
/// };
///
/// assert_eq!(psbt1.unsigned_tx.output[..2], psbt2.unsigned_tx.output[..2]);
/// # Ok::<(), anyhow::Error>(())
/// ```
///
/// At the moment [`coin_selection`] is an exception to the rule as it consumes `self`.
/// This means it is usually best to call [`coin_selection`] on the return value of `build_tx`
/// before assigning it.
///
/// If [`coin_selection`] is not called, the builder returned by [`build_tx`] or
/// [`build_fee_bump`] uses [`DefaultCoinSelectionAlgorithm`], which is
/// [`BranchAndBoundCoinSelection`] with [`SingleRandomDraw`] as its fallback. Branch and bound
/// searches for a set of inputs that avoids creating a change output; if it cannot find one,
/// [`SingleRandomDraw`] selects UTXOs at random until the target is met.
///
/// For further examples see [this module](super::tx_builder)'s documentation;
///
/// [`build_tx`]: Wallet::build_tx
/// [`build_fee_bump`]: Wallet::build_fee_bump
/// [`finish`]: Self::finish
/// [`coin_selection`]: Self::coin_selection
/// [`DefaultCoinSelectionAlgorithm`]: super::coin_selection::DefaultCoinSelectionAlgorithm
/// [`BranchAndBoundCoinSelection`]: super::coin_selection::BranchAndBoundCoinSelection
/// [`SingleRandomDraw`]: super::coin_selection::SingleRandomDraw
#[derive(Debug)]
pub struct TxBuilder<'a, Cs> {
    pub(crate) wallet: &'a mut Wallet,
    pub(crate) params: TxParams,
    pub(crate) coin_selection: Cs,
}

/// The parameters for transaction creation sans coin selection algorithm.
//TODO: TxParams should eventually be exposed publicly.
#[derive(Default, Debug, Clone)]
pub(crate) struct TxParams {
    pub(crate) recipients: Vec<(ScriptBuf, Amount)>,
    pub(crate) drain_wallet: bool,
    pub(crate) drain_to: Option<ScriptBuf>,
    pub(crate) fee_policy: Option<FeePolicy>,
    pub(crate) condition: Option<Condition>,
    pub(crate) utxos: Vec<WeightedUtxo>,
    pub(crate) unspendable: HashSet<OutPoint>,
    pub(crate) manually_selected_only: bool,
    pub(crate) sighash: Option<psbt::PsbtSighashType>,
    pub(crate) ordering: TxOrdering,
    pub(crate) locktime: Option<absolute::LockTime>,
    pub(crate) sequence: Option<Sequence>,
    pub(crate) version: Option<Version>,
    pub(crate) change_policy: ChangeSpendPolicy,
    pub(crate) only_witness_utxo: bool,
    pub(crate) add_global_xpubs: bool,
    pub(crate) bumping_fee: Option<PreviousFee>,
    pub(crate) current_height: Option<absolute::LockTime>,
    pub(crate) allow_dust: bool,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct PreviousFee {
    pub absolute: Amount,
    pub rate: FeeRate,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum FeePolicy {
    FeeRate(FeeRate),
    FeeAmount(Amount),
}

impl Default for FeePolicy {
    fn default() -> Self {
        FeePolicy::FeeRate(FeeRate::BROADCAST_MIN)
    }
}

// Methods supported for any CoinSelectionAlgorithm.
impl<'a, Cs> TxBuilder<'a, Cs> {
    /// Set a custom fee rate.
    ///
    /// This method sets the mining fee paid by the transaction as a rate on its size.
    /// This means that the total fee paid is equal to `fee_rate` times the size
    /// of the transaction. Default is 1 sat/vB in accordance with Bitcoin Core's default
    /// relay policy.
    ///
    /// Note that this is really a minimum feerate -- it's possible to
    /// overshoot it slightly since adding a change output to drain the remaining
    /// excess might not be viable.
    pub fn fee_rate(&mut self, fee_rate: FeeRate) -> &mut Self {
        self.params.fee_policy = Some(FeePolicy::FeeRate(fee_rate));
        self
    }

    /// Set an absolute fee
    /// The fee_absolute method refers to the absolute transaction fee in [`Amount`].
    /// If anyone sets both the `fee_absolute` method and the `fee_rate` method,
    /// the `FeePolicy` enum will be set by whichever method was called last,
    /// as the [`FeeRate`] and `FeeAmount` are mutually exclusive.
    ///
    /// Note that this is really a minimum absolute fee -- it's possible to
    /// overshoot it slightly since adding a change output to drain the remaining
    /// excess might not be viable.
    pub fn fee_absolute(&mut self, fee_amount: Amount) -> &mut Self {
        self.params.fee_policy = Some(FeePolicy::FeeAmount(fee_amount));
        self
    }

    /// Set the CSV / CLTV requirements for the intended spending path.
    ///
    /// Derive the [`Condition`] before building the transaction, using caller-owned policy
    /// information.
    ///
    /// It is needed when different ways of satisfying the descriptor imply different `nSequence` /
    /// `nLockTime` values. An example is the following descriptor:
    /// `wsh(thresh(2,pk(A),sj:and_v(v:pk(B),n:older(6)),snj:and_v(v:pk(C),after(630000))))`,
    /// derived from the miniscript policy
    /// `thresh(2,pk(A),and(pk(B),older(6)),and(pk(C),after(630000)))`. It declares three
    /// descriptor fragments, and at the top level it uses `thresh()` to ensure that at least
    /// two of them are satisfied. The individual fragments are:
    ///
    /// 1. `pk(A)`
    /// 2. `and(pk(B),older(6))`
    /// 3. `and(pk(C),after(630000))`
    ///
    /// When those conditions are combined in pairs, the transaction must be built differently
    /// depending on which pair the user intends to satisfy afterwards:
    ///
    /// * If fragments `1` and `2` are used, the transaction needs a specific `nSequence` for the
    ///   `OP_CSV` branch.
    /// * If fragments `1` and `3` are used, the transaction needs a specific `nLockTime` for the
    ///   `OP_CLTV` branch.
    /// * If fragments `2` and `3` are used, the transaction needs both.
    ///
    /// Without an explicit condition, building a transaction for such a descriptor fails with
    /// [`CreateTxError::SpendingPolicyRequired`].
    ///
    /// Construct a [`Condition`] with the CSV and CLTV requirements of the spending path you intend
    /// to satisfy.
    ///
    /// For wallets with separate external and internal descriptors, merge the conditions for every
    /// keychain from which inputs may be selected using [`Condition::merge`].
    ///
    /// ## Example
    ///
    /// ```
    /// # use bdk_wallet::*;
    /// # use bitcoin::{Network, Sequence};
    /// # let descriptor = concat!(
    /// #     "wsh(thresh(2,",
    /// #     "pk(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW),",
    /// #     "sj:and_v(v:pk(cRjo6jqfVNP33HhSS76UhXETZsGTZYx8FMFvR9kpbtCSV1PmdZdu),",
    /// #     "n:older(6)),",
    /// #     "snj:and_v(v:pk(cMnkdebixpXMPfkcNEjjGin7s94hiehAH4mLbYkZoh9KSiNNmqC8),",
    /// #     "after(630000))))",
    /// # );
    /// # let mut wallet = Wallet::create_single(descriptor)
    /// #     .network(Network::Regtest)
    /// #     .create_wallet_no_persist()?;
    /// // Choose pk(A) + and(pk(B), older(6)) from the thresh() root.
    /// let condition = Condition {
    ///     csv: Some(Sequence(6)),
    ///     timelock: None,
    /// };
    ///
    /// // Inputs of the resulting transaction will carry nSequence = 6.
    /// let mut builder = wallet.build_tx();
    /// builder.set_condition(condition);
    ///
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    pub fn set_condition(&mut self, condition: Condition) -> &mut Self {
        self.params.condition = Some(condition);
        self
    }

    /// Add the list of outpoints to the internal list of UTXOs that **must** be spent.
    ///
    /// If an error occurs while adding any of the UTXOs then none of them are added and the error
    /// is returned.
    ///
    /// These have priority over the "unspendable" UTXOs, meaning that if a UTXO is present both in
    /// the "UTXOs" and the "unspendable" list, it will be spent.
    ///
    /// If a UTXO is inserted multiple times, only the final insertion will take effect.
    pub fn add_utxos(&mut self, outpoints: &[OutPoint]) -> Result<&mut Self, AddUtxoError> {
        // Canonicalize once, instead of once for every call to `get_utxo`.
        let unspent: HashMap<OutPoint, LocalOutput> = self
            .wallet
            .list_unspent()
            .map(|output| (output.outpoint, output))
            .collect();

        // Ensure that only unique outpoints are added, but keep insertion order.
        let mut visited = <HashSet<OutPoint>>::new();

        let utxos: Vec<WeightedUtxo> = outpoints
            .iter()
            .filter(|&&op| visited.insert(op))
            .map(|&op| -> Result<_, AddUtxoError> {
                let output = unspent
                    .get(&op)
                    .cloned()
                    .ok_or(AddUtxoError::UnknownUtxo(op))?;
                Ok(WeightedUtxo {
                    satisfaction_weight: self
                        .wallet
                        .public_descriptor(output.keychain)
                        .max_weight_to_satisfy()
                        .expect("descriptor should be satisfiable"),
                    utxo: Utxo::Local(output),
                })
            })
            .collect::<Result<_, _>>()?;

        // Remove already inserted UTXOs first.
        self.params
            .utxos
            .retain(|wutxo| !visited.contains(&wutxo.utxo.outpoint()));

        // Update the removed UTXOs in their new positions.
        self.params.utxos.extend_from_slice(&utxos);

        Ok(self)
    }

    /// Add a UTXO to the internal list of UTXOs that **must** be spent
    ///
    /// These have priority over the "unspendable" UTXOs, meaning that if a UTXO is present both in
    /// the "UTXOs" and the "unspendable" list, it will be spent.
    ///
    /// Manually selected UTXOs bypass optional-UTXO filtering (for example TRUC version
    /// compatibility checks). Callers must ensure any manually selected unconfirmed UTXO is valid
    /// for the transaction version being built.
    pub fn add_utxo(&mut self, outpoint: OutPoint) -> Result<&mut Self, AddUtxoError> {
        self.add_utxos(&[outpoint])
    }

    /// Add a foreign UTXO i.e. a UTXO not known by this wallet.
    ///
    /// Foreign UTXOs are not prioritized over local UTXOs. If a local UTXO is added to the
    /// manually selected list, it will replace any conflicting foreign UTXOs. However, a foreign
    /// UTXO cannot replace a conflicting local UTXO.
    ///
    /// There might be cases where the UTXO belongs to the wallet but it doesn't have knowledge of
    /// it. This is possible if the wallet is not synced or its not being use to track
    /// transactions. In those cases is the responsibility of the user to add any possible local
    /// UTXOs through the [`TxBuilder::add_utxo`] method.
    /// A manually added local UTXO will always have greater precedence than a foreign UTXO. No
    /// matter if it was added before or after the foreign UTXO.
    ///
    /// Manually selected UTXOs bypass optional-UTXO filtering (for example TRUC version
    /// compatibility checks). Callers must ensure any manually selected unconfirmed UTXO is valid
    /// for the transaction version being built.
    ///
    /// At a minimum to add a foreign UTXO we need:
    ///
    /// 1. `outpoint`: To add it to the raw transaction.
    /// 2. `psbt_input`: To know the value.
    /// 3. `satisfaction_weight`: To know how much weight/vbytes the input will add to the
    ///    transaction for fee calculation.
    ///
    /// There are several security concerns about adding foreign UTXOs that application
    /// developers should consider. First, how do you know the value of the input is correct? If a
    /// `non_witness_utxo` is provided in the `psbt_input` then this method implicitly verifies the
    /// value by checking it against the transaction. If only a `witness_utxo` is provided then this
    /// method doesn't verify the value but just takes it as a given -- it is up to you to check
    /// that whoever sent you the `input_psbt` was not lying!
    ///
    /// Secondly, you must somehow provide `satisfaction_weight` of the input. Depending on your
    /// application it may be important that this be known precisely. If not, a malicious
    /// counterparty may fool you into putting in a value that is too low, giving the transaction a
    /// lower than expected feerate. They could also fool you into putting a value that is too high
    /// causing you to pay a fee that is too high. The party who is broadcasting the transaction can
    /// of course check the real input weight matches the expected weight prior to broadcasting.
    ///
    /// To guarantee the `max_weight_to_satisfy` is correct, you can require the party providing the
    /// `psbt_input` provide a miniscript descriptor for the input so you can check it against the
    /// `script_pubkey` and then ask it for the [`max_weight_to_satisfy`].
    ///
    /// This is an **EXPERIMENTAL** feature, API and other major changes are expected.
    ///
    /// This method adds data to the builder, not to the wallet's transaction graph. To use
    /// [`Wallet::calculate_fee`] or [`Wallet::calculate_fee_rate`] on the resulting transaction,
    /// also insert the foreign output with [`Wallet::insert_txout`] or its full parent transaction
    /// with [`Wallet::apply_update`]. For fee bumping, see the foreign-input requirements on
    /// [`Wallet::build_fee_bump`].
    ///
    /// # Errors
    ///
    /// This method returns errors in the following circumstances:
    ///
    /// 1. The `psbt_input` does not contain a `witness_utxo` or `non_witness_utxo`.
    /// 2. The data in `non_witness_utxo` does not match what is in `outpoint`.
    ///
    /// Note unless you set [`only_witness_utxo`] any non-taproot `psbt_input` you pass to this
    /// method must have `non_witness_utxo` set otherwise you will get an error when [`finish`]
    /// is called.
    ///
    /// [`only_witness_utxo`]: Self::only_witness_utxo
    /// [`finish`]: Self::finish
    /// [`max_weight_to_satisfy`]: miniscript::Descriptor::max_weight_to_satisfy
    pub fn add_foreign_utxo(
        &mut self,
        outpoint: OutPoint,
        psbt_input: psbt::Input,
        satisfaction_weight: Weight,
    ) -> Result<&mut Self, AddForeignUtxoError> {
        self.add_foreign_utxo_with_sequence(
            outpoint,
            psbt_input,
            satisfaction_weight,
            Sequence::MAX,
        )
    }

    /// Same as [add_foreign_utxo](TxBuilder::add_foreign_utxo) but allows to set the nSequence
    /// value.
    pub fn add_foreign_utxo_with_sequence(
        &mut self,
        outpoint: OutPoint,
        mut psbt_input: psbt::Input,
        satisfaction_weight: Weight,
        sequence: Sequence,
    ) -> Result<&mut Self, AddForeignUtxoError> {
        // Always validate non_witness_utxo if present
        if let Some(tx) = psbt_input.non_witness_utxo.as_ref() {
            if tx.compute_txid() != outpoint.txid {
                return Err(AddForeignUtxoError::InvalidTxid {
                    input_txid: tx.compute_txid(),
                    foreign_utxo: outpoint,
                });
            }
            let prevout = validated_non_witness_prevout(&psbt_input, outpoint)
                .ok_or(AddForeignUtxoError::InvalidOutpoint(outpoint))?;
            // Set the existing witness UTXO to the verified prevout.
            if psbt_input.witness_utxo.is_some() {
                psbt_input.witness_utxo = Some(prevout.clone());
            }
        } else if psbt_input.witness_utxo.is_none() {
            return Err(AddForeignUtxoError::MissingUtxo);
        }

        let mut existing_index: Option<usize> = None;

        for (idx, wutxo) in self.params.utxos.iter().enumerate() {
            if wutxo.utxo.outpoint() == outpoint {
                match wutxo.utxo {
                    Utxo::Local(..) => return Ok(self),
                    Utxo::Foreign { .. } => {
                        existing_index = Some(idx);
                        break;
                    }
                }
            }
        }

        if let Some(idx) = existing_index {
            self.params.utxos.remove(idx);
        }

        self.params.utxos.push(WeightedUtxo {
            satisfaction_weight,
            utxo: Utxo::Foreign {
                outpoint,
                sequence,
                psbt_input: Box::new(psbt_input),
            },
        });

        Ok(self)
    }

    /// Only spend utxos added by [`add_utxo`].
    ///
    /// The wallet will **not** add additional utxos to the transaction even if they are needed to
    /// make the transaction valid.
    ///
    /// [`add_utxo`]: Self::add_utxo
    pub fn manually_selected_only(&mut self) -> &mut Self {
        self.params.manually_selected_only = true;
        self
    }

    /// Replace the internal list of unspendable utxos with a new list
    ///
    /// It's important to note that the "must-be-spent" utxos added with [`TxBuilder::add_utxo`]
    /// have priority over these. See the docs of the two linked methods for more details.
    pub fn unspendable(&mut self, unspendable: Vec<OutPoint>) -> &mut Self {
        self.params.unspendable = unspendable.into_iter().collect();
        self
    }

    /// Add a utxo to the internal list of unspendable utxos
    ///
    /// It's important to note that the "must-be-spent" utxos added with [`TxBuilder::add_utxo`]
    /// have priority over this. See the docs of the two linked methods for more details.
    pub fn add_unspendable(&mut self, unspendable: OutPoint) -> &mut Self {
        self.params.unspendable.insert(unspendable);
        self
    }

    /// Excludes any outpoints whose enclosing transaction has fewer than `min_confirms`
    /// confirmations.
    ///
    /// `min_confirms` is the minimum number of confirmations a transaction must have in order for
    /// its outpoints to remain spendable.
    /// - Passing `0` will include all transactions (no filtering).
    /// - Passing `1` will exclude all unconfirmed transactions (equivalent to
    ///   `exclude_unconfirmed`).
    /// - Passing `6` will only allow outpoints from transactions with at least 6 confirmations.
    ///
    /// If you chain this with other filtering methods, the final set of unspendable outpoints will
    /// be the union of all filters.
    pub fn exclude_below_confirmations(&mut self, min_confirms: u32) -> &mut Self {
        let tip_height = self.wallet.latest_checkpoint().height();
        let to_exclude = self
            .wallet
            .list_unspent()
            .filter(|utxo| {
                utxo.chain_position
                    .confirmation_height_upper_bound()
                    .map_or(0, |h| tip_height.saturating_add(1).saturating_sub(h))
                    < min_confirms
            })
            .map(|utxo| utxo.outpoint);
        for op in to_exclude {
            self.params.unspendable.insert(op);
        }
        self
    }

    /// Exclude outpoints whose enclosing transaction is unconfirmed.
    ///
    /// This is a shorthand for [`exclude_below_confirmations(1)`].
    ///
    /// [`exclude_below_confirmations(1)`]: Self::exclude_below_confirmations
    pub fn exclude_unconfirmed(&mut self) -> &mut Self {
        self.exclude_below_confirmations(1)
    }

    /// Sign with a specific sig hash
    ///
    /// **Use this option very carefully**
    pub fn sighash(&mut self, sighash: psbt::PsbtSighashType) -> &mut Self {
        self.params.sighash = Some(sighash);
        self
    }

    /// Choose the ordering for inputs and outputs of the transaction
    ///
    /// When [TxBuilder::ordering] is set to [TxOrdering::Untouched], the insertion order of
    /// recipients and manually selected UTXOs is preserved and reflected exactly in transaction's
    /// output and input vectors respectively. If algorithmically selected UTXOs are included, they
    /// will be placed after all the manually selected ones in the transaction's input vector.
    pub fn ordering(&mut self, ordering: TxOrdering) -> &mut Self {
        self.params.ordering = ordering;
        self
    }

    /// Use a specific nLockTime while creating the transaction
    ///
    /// This can cause conflicts if the wallet's descriptors contain an "after" (OP_CLTV) operator.
    pub fn nlocktime(&mut self, locktime: absolute::LockTime) -> &mut Self {
        self.params.locktime = Some(locktime);
        self
    }

    /// Build a transaction with a specific version
    ///
    /// The `version` should always be greater than `0` and greater than `1` if the wallet's
    /// descriptors contain an "older" (OP_CSV) operator.
    pub fn version(&mut self, version: i32) -> &mut Self {
        self.params.version = Some(Version(version));
        self
    }

    /// Do not spend change outputs
    ///
    /// This effectively adds all the change outputs to the "unspendable" list. See
    /// [`TxBuilder::unspendable`]. This method assumes the presence of an internal
    /// keychain, otherwise it has no effect.
    pub fn do_not_spend_change(&mut self) -> &mut Self {
        self.params.change_policy = ChangeSpendPolicy::ChangeForbidden;
        self
    }

    /// Only spend change outputs
    ///
    /// This effectively adds all the non-change outputs to the "unspendable" list. See
    /// [`TxBuilder::unspendable`]. This method assumes the presence of an internal
    /// keychain, otherwise it has no effect.
    pub fn only_spend_change(&mut self) -> &mut Self {
        self.params.change_policy = ChangeSpendPolicy::OnlyChange;
        self
    }

    /// Set a specific [`ChangeSpendPolicy`]. See [`TxBuilder::do_not_spend_change`] and
    /// [`TxBuilder::only_spend_change`] for some shortcuts. This method assumes the presence
    /// of an internal keychain, otherwise it has no effect.
    pub fn change_policy(&mut self, change_policy: ChangeSpendPolicy) -> &mut Self {
        self.params.change_policy = change_policy;
        self
    }

    /// Only Fill-in the [`psbt::Input::witness_utxo`](bitcoin::psbt::Input::witness_utxo) field
    /// when spending from SegWit descriptors.
    ///
    /// This reduces the size of the PSBT, but some signers might reject them due to the lack of
    /// the `non_witness_utxo`.
    pub fn only_witness_utxo(&mut self) -> &mut Self {
        self.params.only_witness_utxo = true;
        self
    }

    /// Fill-in the `PSBT_GLOBAL_XPUB` field with the extended keys contained in both the external
    /// and internal descriptors
    ///
    /// This is useful for offline signers that take part to a multisig. Some hardware wallets like
    /// BitBox and ColdCard are known to require this.
    pub fn add_global_xpubs(&mut self) -> &mut Self {
        self.params.add_global_xpubs = true;
        self
    }

    /// Spend all the available inputs. This respects filters like [`TxBuilder::unspendable`] and
    /// the change policy.
    pub fn drain_wallet(&mut self) -> &mut Self {
        self.params.drain_wallet = true;
        self
    }

    /// Choose the coin selection algorithm
    ///
    /// Overrides the [`CoinSelectionAlgorithm`]. If this method is not called, the builder uses
    /// [`DefaultCoinSelectionAlgorithm`], which is branch and bound coin selection with a single
    /// random draw fallback.
    ///
    /// Note that this function consumes the builder and returns it so it is usually best to put
    /// this as the first call on the builder.
    ///
    /// [`DefaultCoinSelectionAlgorithm`]: super::coin_selection::DefaultCoinSelectionAlgorithm
    pub fn coin_selection<P: CoinSelectionAlgorithm>(self, coin_selection: P) -> TxBuilder<'a, P> {
        TxBuilder {
            wallet: self.wallet,
            params: self.params,
            coin_selection,
        }
    }

    /// Set an exact nSequence value
    ///
    /// This can cause conflicts if the wallet's descriptors contain an
    /// "older" (OP_CSV) operator and the given `nsequence` is lower than the CSV value.
    pub fn set_exact_sequence(&mut self, n_sequence: Sequence) -> &mut Self {
        self.params.sequence = Some(n_sequence);
        self
    }

    /// Set the current blockchain height.
    ///
    /// This will be used to:
    /// 1. Set the nLockTime for preventing fee sniping. **Note**: This will be ignored if you
    ///    manually specify a nlocktime using [`TxBuilder::nlocktime`].
    /// 2. Decide whether coinbase outputs are mature or not. If the coinbase outputs are not mature
    ///    at spending height, which is `current_height` + 1, we ignore them in the coin selection.
    ///    If you want to create a transaction that spends immature coinbase inputs, manually add
    ///    them using [`TxBuilder::add_utxos`].
    ///
    /// In both cases, if you don't provide a current height, we use the last sync height.
    pub fn current_height(&mut self, height: u32) -> &mut Self {
        self.params.current_height =
            Some(absolute::LockTime::from_height(height).expect("Invalid height"));
        self
    }

    /// Set whether or not the dust limit is checked.
    ///
    /// **Note**: by avoiding a dust limit check you may end up with a transaction that is
    /// non-standard.
    pub fn allow_dust(&mut self, allow_dust: bool) -> &mut Self {
        self.params.allow_dust = allow_dust;
        self
    }

    /// Replace the recipients already added with a new list
    pub fn set_recipients(&mut self, recipients: Vec<(ScriptBuf, Amount)>) -> &mut Self {
        self.params.recipients = recipients;
        self
    }

    /// Add a recipient to the internal list
    pub fn add_recipient(
        &mut self,
        script_pubkey: impl Into<ScriptBuf>,
        amount: Amount,
    ) -> &mut Self {
        self.params.recipients.push((script_pubkey.into(), amount));
        self
    }

    /// Add data as an output, using OP_RETURN
    pub fn add_data<T: AsRef<PushBytes>>(&mut self, data: &T) -> &mut Self {
        let script = ScriptBuf::new_op_return(data);
        self.add_recipient(script, Amount::ZERO);
        self
    }

    /// Sets the address to *drain* excess coins to.
    ///
    /// Usually, when there are excess coins they are sent to a change address generated by the
    /// wallet. This option replaces the usual change address with an arbitrary `script_pubkey` of
    /// your choosing. Just as with a change output, if the drain output is not needed (the excess
    /// coins are too small) it will not be included in the resulting transaction. The only
    /// difference is that it is valid to use `drain_to` without setting any ordinary recipients
    /// with [`add_recipient`] (but it is perfectly fine to add recipients as well).
    ///
    /// If you choose not to set any recipients, you should provide the utxos that the
    /// transaction should spend via [`add_utxos`].
    ///
    /// # Example
    ///
    /// `drain_to` is very useful for draining all the coins in a wallet with [`drain_wallet`] to a
    /// single address.
    ///
    /// ```
    /// # use std::str::FromStr;
    /// # use bitcoin::*;
    /// # use bdk_wallet::*;
    /// # use bdk_wallet::ChangeSet;
    /// # use bdk_wallet::error::CreateTxError;
    /// # use anyhow::Error;
    /// # let to_address =
    /// Address::from_str("2N4eQYCbKUHCCTUjBJeHcJp9ok6J2GZsTDt")
    ///     .unwrap()
    ///     .assume_checked();
    /// # let mut wallet = doctest_wallet!();
    /// let mut tx_builder = wallet.build_tx();
    ///
    /// tx_builder
    ///     // Spend all outputs in this wallet.
    ///     .drain_wallet()
    ///     // Send the excess (which is all the coins minus the fee) to this address.
    ///     .drain_to(to_address.script_pubkey())
    ///     .fee_rate(FeeRate::from_sat_per_vb(5).expect("valid feerate"));
    /// let psbt = tx_builder.finish()?;
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    ///
    /// [`add_recipient`]: Self::add_recipient
    /// [`add_utxos`]: Self::add_utxos
    /// [`drain_wallet`]: Self::drain_wallet
    pub fn drain_to(&mut self, script_pubkey: ScriptBuf) -> &mut Self {
        self.params.drain_to = Some(script_pubkey);
        self
    }
}

impl<Cs: CoinSelectionAlgorithm> TxBuilder<'_, Cs> {
    /// Finish building the transaction.
    ///
    /// Uses the thread-local random number generator (rng).
    ///
    /// Returns a new [`Psbt`] per [`BIP174`].
    ///
    /// [`BIP174`]: https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki
    ///
    /// **WARNING**: To avoid change address reuse you must persist the changes resulting from one
    /// or more calls to this method before closing the wallet. See [`Wallet::reveal_next_address`].
    #[cfg(feature = "std")]
    pub fn finish(self) -> Result<Psbt, CreateTxError> {
        self.finish_with_aux_rand(&mut bitcoin::key::rand::thread_rng())
    }

    /// Finish building the transaction.
    ///
    /// Uses a provided random number generator (rng).
    ///
    /// Returns a new [`Psbt`] per [`BIP174`].
    ///
    /// [`BIP174`]: https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki
    ///
    /// **WARNING**: To avoid change address reuse you must persist the changes resulting from one
    /// or more calls to this method before closing the wallet. See [`Wallet::reveal_next_address`].
    pub fn finish_with_aux_rand(self, rng: &mut impl RngCore) -> Result<Psbt, CreateTxError> {
        self.wallet.create_tx(self.coin_selection, self.params, rng)
    }
}

#[derive(Debug)]
/// Error returned from [`TxBuilder::add_utxo`] and [`TxBuilder::add_utxos`]
#[non_exhaustive]
pub enum AddUtxoError {
    /// Happens when trying to spend an UTXO that is not in the internal database
    UnknownUtxo(OutPoint),
}

impl fmt::Display for AddUtxoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownUtxo(outpoint) => write!(
                f,
                "UTXO not found in the internal database for txid: {} with vout: {}",
                outpoint.txid, outpoint.vout
            ),
        }
    }
}

impl core::error::Error for AddUtxoError {}

#[derive(Debug)]
/// Error returned from [`TxBuilder::add_foreign_utxo`].
#[non_exhaustive]
pub enum AddForeignUtxoError {
    /// Foreign utxo outpoint txid does not match PSBT input txid
    InvalidTxid {
        /// PSBT input txid
        input_txid: Txid,
        /// Foreign UTXO outpoint
        foreign_utxo: OutPoint,
    },
    /// Requested outpoint doesn't exist in the tx (vout greater than available outputs)
    InvalidOutpoint(OutPoint),
    /// Foreign utxo missing witness_utxo or non_witness_utxo
    MissingUtxo,
}

impl fmt::Display for AddForeignUtxoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTxid {
                input_txid,
                foreign_utxo,
            } => write!(
                f,
                "Foreign UTXO outpoint txid: {} does not match PSBT input txid: {}",
                foreign_utxo.txid, input_txid,
            ),
            Self::InvalidOutpoint(outpoint) => write!(
                f,
                "Requested outpoint doesn't exist for txid: {} with vout: {}",
                outpoint.txid, outpoint.vout,
            ),
            Self::MissingUtxo => write!(f, "Foreign utxo missing witness_utxo or non_witness_utxo"),
        }
    }
}

impl core::error::Error for AddForeignUtxoError {}

type TxSort<T> = dyn (Fn(&T, &T) -> core::cmp::Ordering) + Send + Sync;

/// Ordering of the transaction's inputs and outputs
#[derive(Clone, Default)]
pub enum TxOrdering<In = TxIn, Out = TxOut> {
    /// Randomized (default)
    #[default]
    Shuffle,
    /// Untouched
    ///
    /// Untouched insertion order for recipients and for manually added UTXOs. This guarantees all
    /// recipients preserve insertion order in the transaction's output vector and manually added
    /// UTXOs preserve insertion order in the transaction's input vector, but does not make any
    /// guarantees about algorithmically selected UTXOs. However, by design they will always be
    /// placed after the manually selected ones.
    Untouched,
    /// Provide custom comparison functions for sorting
    Custom {
        /// Transaction inputs sort function
        input_sort: Arc<TxSort<In>>,
        /// Transaction outputs sort function
        output_sort: Arc<TxSort<Out>>,
    },
}

impl<I, O> core::fmt::Debug for TxOrdering<I, O> {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        match self {
            TxOrdering::Shuffle => write!(f, "Shuffle"),
            TxOrdering::Untouched => write!(f, "Untouched"),
            TxOrdering::Custom { .. } => write!(f, "Custom"),
        }
    }
}

impl TxOrdering {
    /// Sort transaction inputs and outputs by [`TxOrdering`] variant.
    ///
    /// Uses the thread-local random number generator (rng).
    #[cfg(feature = "std")]
    pub fn sort_tx(&self, tx: &mut Transaction) {
        self.sort_tx_with_aux_rand(tx, &mut bitcoin::key::rand::thread_rng())
    }

    /// Sort transaction inputs and outputs by [`TxOrdering`] variant.
    ///
    /// Uses a provided random number generator (rng).
    pub fn sort_tx_with_aux_rand(&self, tx: &mut Transaction, rng: &mut impl RngCore) {
        match self {
            TxOrdering::Untouched => {}
            TxOrdering::Shuffle => {
                shuffle_slice(&mut tx.input, rng);
                shuffle_slice(&mut tx.output, rng);
            }
            TxOrdering::Custom {
                input_sort,
                output_sort,
            } => {
                tx.input.sort_unstable_by(|a, b| input_sort(a, b));
                tx.output.sort_unstable_by(|a, b| output_sort(a, b));
            }
        }
    }
}

/// Policy regarding the use of change outputs when creating a transaction
#[derive(Default, Debug, Ord, PartialOrd, Eq, PartialEq, Hash, Clone, Copy)]
pub enum ChangeSpendPolicy {
    /// Use both change and non-change outputs (default)
    #[default]
    ChangeAllowed,
    /// Only use change outputs (see [`TxBuilder::only_spend_change`])
    OnlyChange,
    /// Only use non-change outputs (see [`TxBuilder::do_not_spend_change`])
    ChangeForbidden,
}

impl ChangeSpendPolicy {
    pub(crate) fn is_satisfied_by(&self, utxo: &LocalOutput) -> bool {
        match self {
            ChangeSpendPolicy::ChangeAllowed => true,
            ChangeSpendPolicy::OnlyChange => utxo.keychain == KeychainKind::Internal,
            ChangeSpendPolicy::ChangeForbidden => utxo.keychain == KeychainKind::External,
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod test {
    const ORDERING_TEST_TX: &str = "0200000003c26f3eb7932f7acddc5ddd26602b77e7516079b03090a16e2c2f54\
                                    85d1fd600f0100000000ffffffffc26f3eb7932f7acddc5ddd26602b77e75160\
                                    79b03090a16e2c2f5485d1fd600f0000000000ffffffff571fb3e02278217852\
                                    dd5d299947e2b7354a639adc32ec1fa7b82cfb5dec530e0500000000ffffffff\
                                    03e80300000000000002aaeee80300000000000001aa200300000000000001ff\
                                    00000000";
    macro_rules! ordering_test_tx {
        () => {
            deserialize::<bitcoin::Transaction>(&Vec::<u8>::from_hex(ORDERING_TEST_TX).unwrap())
                .unwrap()
        };
    }

    use crate::descriptor::ExtendedDescriptor;
    use crate::test_utils::*;
    use bitcoin::TxOut;
    use bitcoin::consensus::deserialize;
    use bitcoin::hex::FromHex;
    use miniscript::policy::Liftable;

    use super::*;

    #[test]
    fn test_condition_merge_empty() {
        let empty = Condition::default();
        assert_eq!(empty.merge(&empty), Ok(empty));

        for condition in [
            Condition {
                csv: Some(Sequence::from_height(6)),
                timelock: None,
            },
            Condition {
                csv: None,
                timelock: Some(absolute::LockTime::from_height(100).unwrap()),
            },
            Condition {
                csv: Some(Sequence::from_height(6)),
                timelock: Some(absolute::LockTime::from_height(100).unwrap()),
            },
        ] {
            assert_eq!(empty.merge(&condition), Ok(condition));
            assert_eq!(condition.merge(&empty), Ok(condition));
        }
    }

    #[test]
    fn test_condition_merge_same_units() {
        for (a, b) in [
            (
                Condition {
                    csv: Some(Sequence::from_height(6)),
                    timelock: Some(absolute::LockTime::from_height(100).unwrap()),
                },
                Condition {
                    csv: Some(Sequence::from_height(10)),
                    timelock: Some(absolute::LockTime::from_height(200).unwrap()),
                },
            ),
            (
                Condition {
                    csv: Some(Sequence::from_512_second_intervals(6)),
                    timelock: Some(absolute::LockTime::from_time(500_000_100).unwrap()),
                },
                Condition {
                    csv: Some(Sequence::from_512_second_intervals(10)),
                    timelock: Some(absolute::LockTime::from_time(500_000_200).unwrap()),
                },
            ),
        ] {
            assert_eq!(a.merge(&b), Ok(b));
            assert_eq!(b.merge(&a), Ok(b));
            assert_eq!(a.merge(&a), Ok(a));
        }
    }

    #[test]
    fn test_condition_merge_csv_bip68_fields() {
        let six_blocks = Condition {
            csv: Some(Sequence::from_height(6)),
            timelock: None,
        };
        for other in [
            // The 16-bit value is 1, the other bits are not part of the value.
            Sequence(0x0001_0001),
            // Relative lock-time disabled: OP_CSV requires nothing.
            Sequence(0x8000_0006),
            Sequence(0x8040_0006),
        ] {
            let other = Condition {
                csv: Some(other),
                timelock: None,
            };
            assert_eq!(six_blocks.merge(&other), Ok(six_blocks));
            assert_eq!(other.merge(&six_blocks), Ok(six_blocks));
        }
    }

    #[test]
    fn test_condition_merge_csv_and_cltv() {
        let csv = Condition {
            csv: Some(Sequence::from_height(6)),
            timelock: None,
        };
        // CSV and CLTV can use different units: they are independent requirements.
        let cltv = Condition {
            csv: None,
            timelock: Some(absolute::LockTime::from_time(500_000_100).unwrap()),
        };
        let combined = Condition {
            csv: csv.csv,
            timelock: cltv.timelock,
        };
        assert_eq!(csv.merge(&cltv), Ok(combined));
        assert_eq!(cltv.merge(&csv), Ok(combined));
    }

    #[test]
    fn test_condition_merge_mixed_csv_units() {
        let blocks = Condition {
            csv: Some(Sequence::from_height(6)),
            timelock: None,
        };
        let time = Condition {
            csv: Some(Sequence::from_512_second_intervals(1)),
            timelock: None,
        };
        assert_eq!(blocks.merge(&time), Err(MixedTimelockUnits));
        assert_eq!(time.merge(&blocks), Err(MixedTimelockUnits));
    }

    #[test]
    fn test_condition_merge_mixed_cltv_units() {
        let blocks = Condition {
            csv: None,
            timelock: Some(absolute::LockTime::from_height(100).unwrap()),
        };
        let time = Condition {
            csv: None,
            timelock: Some(absolute::LockTime::from_time(500_000_001).unwrap()),
        };
        assert_eq!(blocks.merge(&time), Err(MixedTimelockUnits));
        assert_eq!(time.merge(&blocks), Err(MixedTimelockUnits));
    }

    #[test]
    fn test_timelock_condition_multisig() {
        let descriptor: ExtendedDescriptor = concat!(
            "wsh(multi(1,",
            "031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f,",
            "024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766))",
        )
        .parse()
        .unwrap();

        assert_eq!(
            timelock_condition(&descriptor.lift().unwrap()),
            Some(Condition::default())
        );
    }

    /// A CSV requirement on only one branch requires explicit spending path selection.
    #[test]
    fn test_timelock_condition_requires_path_for_optional_csv() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let (descriptor, _) =
            ExtendedDescriptor::parse_descriptor(&secp, get_test_a_or_b_plus_csv()).unwrap();

        assert_eq!(timelock_condition(&descriptor.lift().unwrap()), None);
    }

    #[test]
    fn test_timelock_condition_csv_and_cltv() {
        let descriptor: ExtendedDescriptor = concat!(
            "wsh(and_v(v:pk(",
            "031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f",
            "),and_v(v:older(6),after(100))))",
        )
        .parse()
        .unwrap();

        assert_eq!(
            timelock_condition(&descriptor.lift().unwrap()),
            Some(Condition {
                csv: Some(Sequence::from_height(6)),
                timelock: Some(absolute::LockTime::from_height(100).unwrap()),
            })
        );
    }

    #[test]
    fn test_timelock_condition_multiple_height_timelocks() {
        let descriptor: ExtendedDescriptor = concat!(
            "sh(and_v(v:pk(",
            "031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f",
            "),and_v(v:after(100),after(200))))",
        )
        .parse()
        .unwrap();

        let condition = timelock_condition(&descriptor.lift().unwrap()).unwrap();
        assert_eq!(
            condition.timelock,
            Some(absolute::LockTime::from_height(200).unwrap())
        );
        assert_eq!(condition.csv, None);
    }

    #[test]
    fn test_timelock_condition_multiple_timestamp_timelocks() {
        let descriptor: ExtendedDescriptor = concat!(
            "sh(and_v(v:pk(",
            "024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766",
            "),and_v(v:after(500000100),after(500000200))))",
        )
        .parse()
        .unwrap();

        let condition = timelock_condition(&descriptor.lift().unwrap()).unwrap();
        assert_eq!(
            condition.timelock,
            Some(absolute::LockTime::from_time(500000200).unwrap())
        );
        assert_eq!(condition.csv, None);
    }

    #[test]
    fn test_required_timelock() {
        let a = "031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f";
        let b = "024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766";
        for (desc, expected) in [
            // One path has no OP_CLTV.
            (
                format!("wsh(or_d(pk({a}),and_v(v:pk({b}),after(100))))"),
                None,
            ),
            // Every path has OP_CLTV: the lowest value is required.
            (
                format!("wsh(or_i(and_v(v:pk({a}),after(200)),and_v(v:pk({b}),after(100))))"),
                Some(100),
            ),
            // Both OP_CLTV are on the only path: the highest value is required.
            (
                format!("wsh(and_v(v:pk({a}),and_v(v:after(100),after(200))))"),
                Some(200),
            ),
        ] {
            let descriptor: ExtendedDescriptor = desc.parse().unwrap();
            let expected = expected.map(|h| absolute::LockTime::from_height(h).unwrap());
            assert_eq!(
                required_timelock(&descriptor.lift().unwrap()),
                expected,
                "{desc}"
            );
        }
    }

    #[test]
    fn test_output_ordering_untouched() {
        let original_tx = ordering_test_tx!();
        let mut tx = original_tx.clone();

        TxOrdering::Untouched.sort_tx(&mut tx);

        assert_eq!(original_tx, tx);
    }

    #[test]
    fn test_output_ordering_shuffle() {
        let original_tx = ordering_test_tx!();
        let mut tx = original_tx.clone();

        (0..40)
            .find(|_| {
                TxOrdering::Shuffle.sort_tx(&mut tx);
                original_tx.input != tx.input
            })
            .expect("it should have moved the inputs at least once");

        let mut tx = original_tx.clone();
        (0..40)
            .find(|_| {
                TxOrdering::Shuffle.sort_tx(&mut tx);
                original_tx.output != tx.output
            })
            .expect("it should have moved the outputs at least once");
    }

    #[test]
    fn test_output_ordering_custom_but_bip69() {
        use core::str::FromStr;

        let original_tx = ordering_test_tx!();
        let mut tx = original_tx;

        let bip69_txin_cmp = |tx_a: &TxIn, tx_b: &TxIn| {
            let project_outpoint = |t: &TxIn| (t.previous_output.txid, t.previous_output.vout);
            project_outpoint(tx_a).cmp(&project_outpoint(tx_b))
        };

        let bip69_txout_cmp = |tx_a: &TxOut, tx_b: &TxOut| {
            let project_utxo = |t: &TxOut| (t.value, t.script_pubkey.clone());
            project_utxo(tx_a).cmp(&project_utxo(tx_b))
        };

        let custom_bip69_ordering = TxOrdering::Custom {
            input_sort: Arc::new(bip69_txin_cmp),
            output_sort: Arc::new(bip69_txout_cmp),
        };

        custom_bip69_ordering.sort_tx(&mut tx);

        assert_eq!(
            tx.input[0].previous_output,
            bitcoin::OutPoint::from_str(
                "0e53ec5dfb2cb8a71fec32dc9a634a35b7e24799295ddd5278217822e0b31f57:5"
            )
            .unwrap()
        );
        assert_eq!(
            tx.input[1].previous_output,
            bitcoin::OutPoint::from_str(
                "0f60fdd185542f2c6ea19030b0796051e7772b6026dd5ddccd7a2f93b73e6fc2:0"
            )
            .unwrap()
        );
        assert_eq!(
            tx.input[2].previous_output,
            bitcoin::OutPoint::from_str(
                "0f60fdd185542f2c6ea19030b0796051e7772b6026dd5ddccd7a2f93b73e6fc2:1"
            )
            .unwrap()
        );

        assert_eq!(tx.output[0].value.to_sat(), 800);
        assert_eq!(tx.output[1].script_pubkey, ScriptBuf::from(vec![0xAA]));
        assert_eq!(
            tx.output[2].script_pubkey,
            ScriptBuf::from(vec![0xAA, 0xEE])
        );
    }

    #[test]
    fn test_output_ordering_custom_with_sha256() {
        use bitcoin::hashes::{Hash, sha256};

        let original_tx = ordering_test_tx!();
        let mut tx_1 = original_tx.clone();
        let mut tx_2 = original_tx.clone();
        let shared_secret = "secret_tweak";

        let hash_txin_with_shared_secret_seed = Arc::new(|tx_a: &TxIn, tx_b: &TxIn| {
            let secret_digest_from_txin = |txin: &TxIn| {
                sha256::Hash::hash(
                    &[
                        &txin.previous_output.txid.to_raw_hash()[..],
                        &txin.previous_output.vout.to_be_bytes(),
                        shared_secret.as_bytes(),
                    ]
                    .concat(),
                )
            };
            secret_digest_from_txin(tx_a).cmp(&secret_digest_from_txin(tx_b))
        });

        let hash_txout_with_shared_secret_seed = Arc::new(|tx_a: &TxOut, tx_b: &TxOut| {
            let secret_digest_from_txout = |txin: &TxOut| {
                sha256::Hash::hash(
                    &[
                        &txin.value.to_sat().to_be_bytes(),
                        &txin.script_pubkey.clone().into_bytes()[..],
                        shared_secret.as_bytes(),
                    ]
                    .concat(),
                )
            };
            secret_digest_from_txout(tx_a).cmp(&secret_digest_from_txout(tx_b))
        });

        let custom_ordering_from_salted_sha256_1 = TxOrdering::Custom {
            input_sort: hash_txin_with_shared_secret_seed.clone(),
            output_sort: hash_txout_with_shared_secret_seed.clone(),
        };

        let custom_ordering_from_salted_sha256_2 = TxOrdering::Custom {
            input_sort: hash_txin_with_shared_secret_seed,
            output_sort: hash_txout_with_shared_secret_seed,
        };

        custom_ordering_from_salted_sha256_1.sort_tx(&mut tx_1);
        custom_ordering_from_salted_sha256_2.sort_tx(&mut tx_2);

        // Check the ordering is consistent between calls
        assert_eq!(tx_1, tx_2);
        // Check transaction order has changed
        assert_ne!(tx_1, original_tx);
        assert_ne!(tx_2, original_tx);
    }

    fn get_test_utxos() -> Vec<LocalOutput> {
        use bitcoin::hashes::Hash;

        vec![
            LocalOutput {
                outpoint: OutPoint {
                    txid: bitcoin::Txid::from_slice(&[0; 32]).unwrap(),
                    vout: 0,
                },
                txout: TxOut::NULL,
                keychain: KeychainKind::External,
                is_spent: false,
                chain_position: chain::ChainPosition::Unconfirmed {
                    first_seen: Some(1),
                    last_seen: Some(1),
                },
                derivation_index: 0,
            },
            LocalOutput {
                outpoint: OutPoint {
                    txid: bitcoin::Txid::from_slice(&[0; 32]).unwrap(),
                    vout: 1,
                },
                txout: TxOut::NULL,
                keychain: KeychainKind::Internal,
                is_spent: false,
                chain_position: chain::ChainPosition::Confirmed {
                    anchor: chain::ConfirmationBlockTime {
                        block_id: chain::BlockId {
                            height: 32,
                            hash: bitcoin::BlockHash::all_zeros(),
                        },
                        confirmation_time: 42,
                    },
                    transitively: None,
                },
                derivation_index: 1,
            },
        ]
    }

    #[test]
    fn test_change_spend_policy_default() {
        let change_spend_policy = ChangeSpendPolicy::default();
        let filtered = get_test_utxos()
            .into_iter()
            .filter(|u| change_spend_policy.is_satisfied_by(u))
            .count();

        assert_eq!(filtered, 2);
    }

    #[test]
    fn test_change_spend_policy_no_internal() {
        let change_spend_policy = ChangeSpendPolicy::ChangeForbidden;
        let filtered = get_test_utxos()
            .into_iter()
            .filter(|u| change_spend_policy.is_satisfied_by(u))
            .collect::<Vec<_>>();

        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].keychain, KeychainKind::External);
    }

    #[test]
    fn test_change_spend_policy_only_internal() {
        let change_spend_policy = ChangeSpendPolicy::OnlyChange;
        let filtered = get_test_utxos()
            .into_iter()
            .filter(|u| change_spend_policy.is_satisfied_by(u))
            .collect::<Vec<_>>();

        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].keychain, KeychainKind::Internal);
    }

    #[test]
    fn test_exclude_unconfirmed() {
        use bdk_chain::BlockId;
        use bitcoin::{BlockHash, Network, hashes::Hash};

        let mut wallet = Wallet::create_single(get_test_tr_single_sig())
            .network(Network::Regtest)
            .create_wallet_no_persist()
            .unwrap();
        let recipient = wallet.next_unused_address(KeychainKind::External).address;

        insert_checkpoint(
            &mut wallet,
            BlockId {
                height: 1,
                hash: BlockHash::all_zeros(),
            },
        );
        insert_checkpoint(
            &mut wallet,
            BlockId {
                height: 2,
                hash: BlockHash::all_zeros(),
            },
        );
        receive_output(
            &mut wallet,
            Amount::ONE_BTC,
            ReceiveTo::Block(chain::ConfirmationBlockTime {
                block_id: BlockId {
                    height: 1,
                    hash: BlockHash::all_zeros(),
                },
                confirmation_time: 1,
            }),
        );
        receive_output(
            &mut wallet,
            Amount::ONE_BTC * 2,
            ReceiveTo::Block(chain::ConfirmationBlockTime {
                block_id: BlockId {
                    height: 2,
                    hash: BlockHash::all_zeros(),
                },
                confirmation_time: 2,
            }),
        );
        receive_output(&mut wallet, Amount::ONE_BTC * 3, ReceiveTo::Mempool(100));

        // Exclude nothing.
        {
            let mut builder = wallet.build_tx();
            builder
                .fee_rate(FeeRate::ZERO)
                .exclude_below_confirmations(0)
                .drain_wallet()
                .drain_to(recipient.script_pubkey());
            let tx = builder.finish().unwrap();
            let output = tx.unsigned_tx.output.first().expect("must have one output");
            assert_eq!(output.value, Amount::ONE_BTC * 6);
        }

        // Exclude < 1 conf (a.k.a exclude unconfirmed).
        {
            let mut builder = wallet.build_tx();
            builder
                .fee_rate(FeeRate::ZERO)
                .exclude_below_confirmations(1)
                .drain_wallet()
                .drain_to(recipient.script_pubkey());
            let tx = builder.finish().unwrap();
            let output = tx.unsigned_tx.output.first().expect("must have one output");
            assert_eq!(output.value, Amount::ONE_BTC * 3);
        }

        // Exclude < 2 conf (a.k.a need at least 2 conf)
        {
            let mut builder = wallet.build_tx();
            builder
                .fee_rate(FeeRate::ZERO)
                .exclude_below_confirmations(2)
                .drain_wallet()
                .drain_to(recipient.script_pubkey());
            let tx = builder.finish().unwrap();
            let output = tx.unsigned_tx.output.first().expect("must have one output");
            assert_eq!(output.value, Amount::ONE_BTC);
        }
    }

    #[test]
    fn test_build_fee_bump_remove_change_output_single_desc() {
        use bdk_chain::BlockId;
        use bitcoin::{BlockHash, Network, hashes::Hash};

        let mut wallet = Wallet::create_single(get_test_tr_single_sig())
            .network(Network::Regtest)
            .create_wallet_no_persist()
            .unwrap();

        insert_checkpoint(
            &mut wallet,
            BlockId {
                height: 1,
                hash: BlockHash::all_zeros(),
            },
        );

        receive_output_in_latest_block(&mut wallet, Amount::ONE_BTC);

        // tx1 sending 15k sat to a recipient
        let recip = ScriptBuf::from_hex(
            "5120e8f5c4dc2f5d6a7595e7b108cb063da9c7550312da1e22875d78b9db62b59cd5",
        )
        .unwrap();
        let mut builder = wallet.build_tx();
        builder.add_recipient(recip.clone(), Amount::from_sat(15_000));
        builder.fee_absolute(Amount::from_sat(1_000));
        let mut psbt = builder.finish().unwrap();

        // sign tx1, unsigned txs spending wallet outputs are rejected
        let (_, keymap) = crate::descriptor::IntoWalletDescriptor::into_wallet_descriptor(
            get_test_tr_single_sig(),
            wallet.secp_ctx(),
            Network::Regtest.into(),
        )
        .unwrap();
        let signer = miniscript::descriptor::KeyMapWrapper::from(keymap);
        psbt.sign(&signer, wallet.secp_ctx()).unwrap();
        assert!(wallet.finalize_psbt(&mut psbt).unwrap());

        let tx = psbt.extract_tx().unwrap();
        let txid = tx.compute_txid();
        let feerate = wallet.calculate_fee_rate(&tx).unwrap().to_sat_per_kwu();
        insert_tx(&mut wallet, tx);

        // build fee bump
        let mut builder = wallet.build_fee_bump(txid).unwrap();
        assert_eq!(
            builder.params.recipients,
            vec![(recip, Amount::from_sat(15_000))]
        );
        builder.fee_rate(FeeRate::from_sat_per_kwu(feerate + 250));
        let _ = builder.finish().unwrap();
    }

    #[test]
    fn duplicated_utxos_in_add_utxos_are_only_added_once() {
        let (mut wallet, _) = get_funded_wallet_wpkh();
        let utxo = wallet.list_unspent().next().unwrap();
        let op = utxo.outpoint;

        let mut tx_builder = wallet.build_tx();
        tx_builder.add_utxos(&[op, op, op]).unwrap();

        assert_eq!(tx_builder.params.utxos.len(), 1);
    }

    #[test]
    fn not_duplicated_utxos_in_required_list() {
        let (mut wallet1, _) = get_funded_wallet_wpkh();
        let utxo1 @ LocalOutput { outpoint, .. } = wallet1.list_unspent().next().unwrap();
        let mut builder = wallet1.build_tx();
        let fake_weighted_utxo = WeightedUtxo {
            satisfaction_weight: Weight::from_wu(107),
            utxo: Utxo::Local(utxo1.clone()),
        };

        for _ in 0..3 {
            builder.add_utxo(outpoint).expect("should add");
        }
        assert_eq!(vec![fake_weighted_utxo], builder.params.utxos);
    }

    // This test demonstrates that `add_utxo` only considers the final insertion.
    #[test]
    fn test_add_utxo_final_outpoint_retained() {
        // Create empty wallet
        let (desc, change_desc) = get_test_wpkh_and_change_desc();
        let mut wallet = Wallet::create(desc, change_desc)
            .network(bdk_wallet::bitcoin::Network::Regtest)
            .create_wallet_no_persist()
            .unwrap();

        let outpoint_0 = receive_output(
            &mut wallet,
            Amount::from_sat(35_000),
            ReceiveTo::Mempool(50),
        );
        let outpoint_1 = receive_output(
            &mut wallet,
            Amount::from_sat(25_200),
            ReceiveTo::Mempool(100),
        );

        let send_to = wallet.next_unused_address(KeychainKind::External).address;
        let mut tx_builder = wallet.build_tx();
        tx_builder
            .add_utxo(outpoint_0)
            .unwrap()
            .add_utxo(outpoint_1)
            .unwrap()
            .add_utxo(outpoint_0)
            .unwrap()
            .add_recipient(send_to.script_pubkey(), Amount::from_sat(60_000))
            .fee_rate(FeeRate::from_sat_per_vb(1).unwrap())
            .ordering(crate::TxOrdering::Untouched);
        let psbt = tx_builder.finish().unwrap();

        assert_eq!(
            psbt.unsigned_tx
                .input
                .iter()
                .map(|txin| txin.previous_output)
                .collect::<Vec<_>>(),
            vec![outpoint_1, outpoint_0],
            "Last outpoint added should be retained"
        );
    }

    #[test]
    fn not_duplicated_foreign_utxos_with_same_outpoint_but_different_weight() {
        // Use two different wallets to avoid adding local UTXOs
        let (wallet1, txid1) = get_funded_wallet_wpkh();
        let (mut wallet2, txid2) = get_funded_wallet_single(get_test_wpkh());

        // if the transactions were produced by the same wallet the following assert should fail
        assert_ne!(txid1, txid2);

        let utxo1 = wallet1.list_unspent().next().unwrap();
        let tx1 = wallet1.get_tx(txid1).unwrap().tx_node.tx.clone();

        let satisfaction_weight = wallet1
            .public_descriptor(KeychainKind::External)
            .max_weight_to_satisfy()
            .unwrap();

        let mut builder = wallet2.build_tx();

        // add foreign UTXO with satisfaction weight x
        assert!(
            builder
                .add_foreign_utxo(
                    utxo1.outpoint,
                    psbt::Input {
                        non_witness_utxo: Some(tx1.as_ref().clone()),
                        ..Default::default()
                    },
                    satisfaction_weight,
                )
                .is_ok()
        );

        let modified_satisfaction_weight = satisfaction_weight - Weight::from_wu(6);

        assert_ne!(satisfaction_weight, modified_satisfaction_weight);

        // add foreign UTXO with same outpoint but satisfaction weight x - 6wu
        assert!(
            builder
                .add_foreign_utxo(
                    utxo1.outpoint,
                    psbt::Input {
                        non_witness_utxo: Some(tx1.as_ref().clone()),
                        ..Default::default()
                    },
                    modified_satisfaction_weight,
                )
                .is_ok()
        );

        assert_eq!(builder.params.utxos.len(), 1);
        assert_eq!(
            builder.params.utxos[0].satisfaction_weight,
            modified_satisfaction_weight
        );
    }

    // Test that local outputs have precedence over utxos added via `add_foreign_utxo`
    #[test]
    fn test_local_utxos_have_precedence_over_foreign_utxos() {
        let (mut wallet, _) = get_funded_wallet_wpkh();

        let utxo = wallet.list_unspent().next().unwrap();
        let outpoint = utxo.outpoint;

        // case 1: add foreign after local, expect local is kept
        let mut builder = wallet.build_tx();
        builder.add_utxo(outpoint).unwrap();

        assert_eq!(builder.params.utxos[0].utxo.outpoint(), outpoint);

        builder
            .add_foreign_utxo(
                outpoint,
                psbt::Input {
                    witness_utxo: Some(utxo.txout.clone()),
                    ..Default::default()
                },
                Weight::from_wu(107),
            )
            .unwrap();

        assert_eq!(builder.params.utxos.len(), 1);
        assert!(matches!(
            &builder.params.utxos[0].utxo,
            Utxo::Local(output) if output.outpoint == outpoint,
        ));

        // case 2: add local after foreign, expect foreign is removed
        builder.params = TxParams::default();

        builder
            .add_foreign_utxo(
                outpoint,
                psbt::Input {
                    witness_utxo: Some(utxo.txout),
                    ..Default::default()
                },
                Weight::from_wu(107),
            )
            .unwrap();

        assert_eq!(builder.params.utxos[0].utxo.outpoint(), outpoint);

        builder.add_utxo(outpoint).unwrap();

        assert_eq!(builder.params.utxos.len(), 1);
        assert!(
            matches!(&builder.params.utxos[0].utxo, Utxo::Local(output) if output.outpoint == outpoint)
        );
    }
}
