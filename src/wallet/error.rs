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

//! Errors that can be thrown by the [`Wallet`](crate::wallet::Wallet)

use crate::descriptor::{DescriptorError, ExtendedDescriptor};
use crate::wallet::coin_selection;
use crate::wallet::tx_builder::MixedTimelockUnits;
use crate::{KeychainKind, LoadWithPersistError, descriptor};
use alloc::{
    boxed::Box,
    string::{String, ToString},
};
#[cfg(all(bdk_wallet_unstable, feature = "bdk-tx"))]
use bdk_tx::bdk_coin_select;
use bitcoin::{Amount, BlockHash, Network, OutPoint, Sequence, Txid, absolute, psbt};
use core::fmt;

/// The error type when creating a [`Wallet`] from [`CreateParams`].
///
/// [`Wallet`]: crate::wallet::Wallet
/// [`CreateParams`]: crate::wallet::CreateParams
#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub enum CreateError<K> {
    /// A descriptor is invalid, does not match the network, or fails the checks applied to every
    /// wallet descriptor.
    Descriptor(DescriptorError),
    /// No keychains were added.
    MissingDescriptors,
    /// The keychain was added more than once.
    ///
    /// A keychain identifies exactly one descriptor for the life of the wallet.
    KeychainAlreadyAssigned(K),
    /// The descriptor is already assigned to a different keychain.
    ///
    /// Two keychains sharing a descriptor cannot be told apart when attributing discovered
    /// outputs, so the indexer rejects it. Two descriptors are the same descriptor when they
    /// derive the same scripts, even if they are written differently — see
    /// [`DescriptorId`](bdk_chain::DescriptorId).
    DescriptorAlreadyAssigned {
        /// The keychain whose descriptor conflicts with one already assigned.
        keychain: K,
        /// The keychain already assigned a descriptor deriving the same scripts.
        existing_keychain: K,
        /// The rejected descriptor, as it was given for `keychain`.
        descriptor: Box<ExtendedDescriptor>,
    },
}

impl<K> From<DescriptorError> for CreateError<K> {
    fn from(err: DescriptorError) -> Self {
        Self::Descriptor(err)
    }
}

impl<K: fmt::Debug> fmt::Display for CreateError<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Descriptor(e) => e.fmt(f),
            Self::MissingDescriptors => write!(f, "no keychains were added"),
            Self::KeychainAlreadyAssigned(keychain) => {
                write!(f, "keychain {keychain:?} was added more than once")
            }
            Self::DescriptorAlreadyAssigned {
                keychain,
                existing_keychain,
                descriptor,
            } => write!(
                f,
                "descriptor {descriptor} for keychain {keychain:?} derives the same scripts as \
                 the one on keychain {existing_keychain:?}"
            ),
        }
    }
}

impl<K: fmt::Debug> core::error::Error for CreateError<K> {}

/// The keychain is not tracked by this [`Wallet`].
///
/// Returned by the [`Wallet`] methods that take a keychain, such as
/// [`Wallet::reveal_next_address`], when the wallet holds no descriptor for it. Use
/// [`Wallet::keychains`] to list the keychains a wallet tracks.
///
/// [`Wallet`]: crate::wallet::Wallet
/// [`Wallet::reveal_next_address`]: crate::wallet::Wallet::reveal_next_address
/// [`Wallet::keychains`]: crate::wallet::Wallet::keychains
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeychainNotFound<K>(pub K);

impl<K: fmt::Debug> fmt::Display for KeychainNotFound<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "keychain {:?} is not tracked by this wallet", self.0)
    }
}

impl<K: fmt::Debug> core::error::Error for KeychainNotFound<K> {}

/// The error type when loading a [`Wallet`] from a [`ChangeSet`].
///
/// [`Wallet`]: crate::wallet::Wallet
/// [`ChangeSet`]: crate::wallet::ChangeSet
#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub enum LoadError<K> {
    /// There was a problem with the passed-in descriptor(s).
    Descriptor(crate::descriptor::DescriptorError),
    /// Data loaded from persistence is missing network type.
    MissingNetwork,
    /// Data loaded from persistence is missing genesis hash.
    MissingGenesis,
    /// Data loaded from persistence is missing descriptor.
    MissingDescriptors,
    /// Data loaded from persistence assigns the same descriptor to more than one keychain.
    ///
    /// Two descriptors are the same descriptor when they derive the same scripts, even if they
    /// are written differently — see [`DescriptorId`](bdk_chain::DescriptorId). A `ChangeSet`
    /// written by this crate never contains such a pair, because
    /// [`CreateParams`](crate::CreateParams) rejects one before a [`Wallet`](crate::Wallet) can be
    /// built; a changeset that does has been assembled or edited outside it.
    ConflictingDescriptors {
        /// The keychain whose descriptor conflicts with one already assigned.
        keychain: K,
        /// The keychain already assigned a descriptor deriving the same scripts.
        existing_keychain: K,
        /// The descriptor assigned to `existing_keychain`.
        ///
        /// The descriptor on `keychain` may be written differently while deriving the same
        /// scripts — that is the point of this error — so this is not necessarily how the
        /// conflicting keychain spells it.
        descriptor: Box<ExtendedDescriptor>,
    },
    /// Data loaded is unexpected.
    Mismatch(LoadMismatch<K>),
}

impl<K: fmt::Debug> fmt::Display for LoadError<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::Descriptor(e) => e.fmt(f),
            LoadError::MissingNetwork => write!(f, "loaded data is missing network type"),
            LoadError::MissingGenesis => write!(f, "loaded data is missing genesis hash"),
            LoadError::MissingDescriptors => {
                write!(f, "loaded data is missing descriptors")
            }
            LoadError::ConflictingDescriptors {
                keychain,
                existing_keychain,
                descriptor,
            } => write!(
                f,
                "loaded data assigns keychain {keychain:?} a descriptor deriving the same scripts \
                 as the one on keychain {existing_keychain:?}: {descriptor}"
            ),
            LoadError::Mismatch(e) => write!(f, "{e}"),
        }
    }
}

impl<K: fmt::Debug> core::error::Error for LoadError<K> {}

/// Represents a mismatch with what is loaded and what is expected from [`LoadParams`].
///
/// [`LoadParams`]: crate::wallet::LoadParams
#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub enum LoadMismatch<K> {
    /// Network does not match.
    Network {
        /// The network that is loaded.
        loaded: Network,
        /// The expected network.
        expected: Network,
    },
    /// Genesis hash does not match.
    Genesis {
        /// The genesis hash that is loaded.
        loaded: BlockHash,
        /// The expected genesis hash.
        expected: BlockHash,
    },
    /// Descriptor's [`DescriptorId`](bdk_chain::DescriptorId) does not match.
    Descriptor {
        /// Keychain identifying the descriptor.
        keychain: K,
        /// The loaded descriptor.
        loaded: Option<Box<ExtendedDescriptor>>,
        /// The expected descriptor.
        expected: Option<Box<ExtendedDescriptor>>,
    },
}

impl<K: fmt::Debug> fmt::Display for LoadMismatch<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadMismatch::Network { loaded, expected } => {
                write!(f, "Network mismatch: loaded {loaded}, expected {expected}")
            }
            LoadMismatch::Genesis { loaded, expected } => {
                write!(
                    f,
                    "Genesis hash mismatch: loaded {loaded}, expected {expected}"
                )
            }
            LoadMismatch::Descriptor {
                keychain,
                loaded,
                expected,
            } => {
                write!(
                    f,
                    "Descriptor mismatch for {:?} keychain: loaded {}, expected {}",
                    keychain,
                    loaded
                        .as_ref()
                        .map_or("None".to_string(), |d| d.to_string()),
                    expected
                        .as_ref()
                        .map_or("None".to_string(), |d| d.to_string())
                )
            }
        }
    }
}

impl<E, K> From<LoadMismatch<K>> for LoadWithPersistError<E, K> {
    fn from(mismatch: LoadMismatch<K>) -> Self {
        Self::InvalidChangeSet(LoadError::Mismatch(mismatch))
    }
}

impl<K> From<LoadMismatch<K>> for LoadError<K> {
    fn from(mismatch: LoadMismatch<K>) -> Self {
        Self::Mismatch(mismatch)
    }
}

/// Errors returned by miniscript when updating inconsistent PSBTs
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum MiniscriptPsbtError {
    /// Descriptor key conversion error
    Conversion(miniscript::descriptor::ConversionError),
    /// Return error type for PsbtExt::update_input_with_descriptor
    UtxoUpdate(miniscript::psbt::UtxoUpdateError),
    /// Return error type for PsbtExt::update_output_with_descriptor
    OutputUpdate(miniscript::psbt::OutputUpdateError),
}

impl fmt::Display for MiniscriptPsbtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conversion(err) => write!(f, "Conversion error: {err}"),
            Self::UtxoUpdate(err) => write!(f, "UTXO update error: {err}"),
            Self::OutputUpdate(err) => write!(f, "Output update error: {err}"),
        }
    }
}

impl core::error::Error for MiniscriptPsbtError {}

#[derive(Debug)]
/// Error returned from [`TxBuilder::finish`]
///
/// [`TxBuilder::finish`]: crate::wallet::tx_builder::TxBuilder::finish
#[non_exhaustive]
pub enum CreateTxError {
    /// There was a problem with the descriptors passed in
    Descriptor(DescriptorError),
    /// The timelock requirements of the keychains use different units.
    MixedTimelockUnits,
    /// Spending policy is not compatible with this [`KeychainKind`]
    SpendingPolicyRequired(KeychainKind),
    /// Requested invalid transaction version '0'
    Version0,
    /// Requested transaction version `1`, but at least `2` is needed to use OP_CSV
    Version1Csv,
    /// Requested `LockTime` is less than is required to spend from this script
    LockTime {
        /// Requested `LockTime`
        requested: absolute::LockTime,
        /// Required `LockTime`
        required: absolute::LockTime,
    },
    /// Cannot enable RBF with `Sequence` given a required OP_CSV
    RbfSequenceCsv {
        /// Given RBF `Sequence`
        sequence: Sequence,
        /// Required OP_CSV `Sequence`
        csv: Sequence,
    },
    /// When bumping a tx the absolute fee requested is lower than replaced tx absolute fee
    FeeTooLow {
        /// Required fee absolute value [`Amount`]
        required: Amount,
    },
    /// When bumping a tx the fee rate requested is lower than required
    FeeRateTooLow {
        /// Required fee rate
        required: bitcoin::FeeRate,
    },
    /// `manually_selected_only` option is selected but no utxo has been passed
    NoUtxosSelected,
    /// Output created is under the dust limit, 546 satoshis
    OutputBelowDustLimit(usize),
    /// Arithmetic overflow while calculating recipient amounts or fees, or their
    /// combined amount exceeds `Amount::MAX_MONEY`.
    AmountOverflow,
    /// There was an error with coin selection
    CoinSelection(coin_selection::InsufficientFunds),
    /// Cannot build a tx without recipients
    NoRecipients,
    /// Partially signed bitcoin transaction error
    Psbt(psbt::Error),
    /// In order to use the [`TxBuilder::add_global_xpubs`] option every extended
    /// key in the descriptor must either be a master key itself (having depth = 0) or have an
    /// explicit origin provided
    ///
    /// [`TxBuilder::add_global_xpubs`]: crate::wallet::tx_builder::TxBuilder::add_global_xpubs
    MissingKeyOrigin(String),
    /// Happens when trying to spend an UTXO that is not in the internal database
    UnknownUtxo,
    /// Missing non_witness_utxo on foreign utxo for given `OutPoint`
    MissingNonWitnessUtxo(OutPoint),
    /// Miniscript PSBT error
    MiniscriptPsbt(MiniscriptPsbtError),
}

impl fmt::Display for CreateTxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Descriptor(e) => e.fmt(f),
            Self::MixedTimelockUnits => MixedTimelockUnits.fmt(f),
            CreateTxError::SpendingPolicyRequired(keychain_kind) => {
                write!(f, "Spending policy required: {keychain_kind}")
            }
            CreateTxError::Version0 => {
                write!(f, "Invalid version `0`")
            }
            CreateTxError::Version1Csv => {
                write!(
                    f,
                    "TxBuilder requested version `1`, but at least `2` is needed to use OP_CSV"
                )
            }
            CreateTxError::LockTime {
                requested,
                required,
            } => {
                write!(
                    f,
                    "TxBuilder requested timelock of `{requested}`, but at least `{required}` is required to spend from this script"
                )
            }
            CreateTxError::RbfSequenceCsv { sequence, csv } => {
                write!(
                    f,
                    "Cannot enable RBF with nSequence `{sequence}` given a required OP_CSV of `{csv}`"
                )
            }
            CreateTxError::FeeTooLow { required } => {
                write!(f, "Fee to low: required {}", required.display_dynamic())
            }
            CreateTxError::FeeRateTooLow { required } => {
                write!(
                    f,
                    // Note: alternate fmt as sat/vb (ceil) available in bitcoin-0.31
                    //"Fee rate too low: required {required:#}"
                    "Fee rate too low: required {} sat/vb",
                    crate::floating_rate!(required)
                )
            }
            CreateTxError::NoUtxosSelected => {
                write!(f, "No UTXO selected")
            }
            CreateTxError::OutputBelowDustLimit(limit) => {
                write!(f, "Output below the dust limit: {limit}")
            }
            CreateTxError::AmountOverflow => {
                write!(
                    f,
                    "Recipient amount or fee calculation exceeds the supported range"
                )
            }
            CreateTxError::CoinSelection(e) => e.fmt(f),
            CreateTxError::NoRecipients => {
                write!(f, "Cannot build tx without recipients")
            }
            CreateTxError::Psbt(e) => e.fmt(f),
            CreateTxError::MissingKeyOrigin(err) => {
                write!(f, "Missing key origin: {err}")
            }
            CreateTxError::UnknownUtxo => {
                write!(f, "UTXO not found in the internal database")
            }
            CreateTxError::MissingNonWitnessUtxo(outpoint) => {
                write!(f, "Missing non_witness_utxo on foreign utxo {outpoint}")
            }
            CreateTxError::MiniscriptPsbt(err) => {
                write!(f, "Miniscript PSBT error: {err}")
            }
        }
    }
}

impl From<descriptor::error::Error> for CreateTxError {
    fn from(err: descriptor::error::Error) -> Self {
        CreateTxError::Descriptor(err)
    }
}

impl From<MixedTimelockUnits> for CreateTxError {
    fn from(_: MixedTimelockUnits) -> Self {
        CreateTxError::MixedTimelockUnits
    }
}

impl From<MiniscriptPsbtError> for CreateTxError {
    fn from(err: MiniscriptPsbtError) -> Self {
        CreateTxError::MiniscriptPsbt(err)
    }
}

impl From<psbt::Error> for CreateTxError {
    fn from(err: psbt::Error) -> Self {
        CreateTxError::Psbt(err)
    }
}

impl From<coin_selection::InsufficientFunds> for CreateTxError {
    fn from(err: coin_selection::InsufficientFunds) -> Self {
        CreateTxError::CoinSelection(err)
    }
}

impl core::error::Error for CreateTxError {}

#[derive(Debug)]
/// Error returned from [`Wallet::build_fee_bump`]
///
/// [`Wallet::build_fee_bump`]: super::Wallet::build_fee_bump
#[non_exhaustive]
pub enum BuildFeeBumpError {
    /// Happens when trying to spend an UTXO that is not in the internal database
    UnknownUtxo(OutPoint),
    /// Thrown when a tx is not found in the internal database
    TransactionNotFound(Txid),
    /// Happens when trying to bump a transaction that is already confirmed
    TransactionConfirmed(Txid),
    /// Trying to replace a tx that doesn't signal replace-by-fee (BIP125).
    ///
    /// The wallet refuses to bump a tx unless at least one input has a sequence number
    /// <= `0xFFFFFFFD`. Note that Bitcoin Core enables full-RBF unconditionally since v29.0, so the
    /// network may accept a replacement even when the original tx does not signal.
    IrreplaceableTransaction(Txid),
    /// The wallet's copy of the tx spends wallet-owned outputs without valid signatures (or other
    /// satisfactions).
    ///
    /// The tx was likely forged by a malicious chain source, and bumping it could pay the forger.
    /// It could also be an unsigned copy of one of the wallet's own transactions, persisted by an
    /// older version of the wallet. Either way it can't be bumped until the wallet holds a validly
    /// signed copy, e.g. after syncing with an honest chain source.
    InvalidSignature(Txid),
    /// Node doesn't have data to estimate a fee rate
    FeeRateUnavailable,
    /// Input references an invalid output index in the previous transaction
    InvalidOutputIndex(OutPoint),
}

impl fmt::Display for BuildFeeBumpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownUtxo(outpoint) => write!(
                f,
                "UTXO not found in the internal database with txid: {}, vout: {}",
                outpoint.txid, outpoint.vout
            ),
            Self::TransactionNotFound(txid) => {
                write!(
                    f,
                    "Transaction not found in the internal database with txid: {txid}"
                )
            }
            Self::TransactionConfirmed(txid) => {
                write!(f, "Transaction already confirmed with txid: {txid}")
            }
            Self::IrreplaceableTransaction(txid) => {
                write!(f, "Transaction can't be replaced with txid: {txid}")
            }
            Self::InvalidSignature(txid) => {
                write!(
                    f,
                    "Transaction spends wallet outputs without valid signatures with txid: {txid}"
                )
            }
            Self::FeeRateUnavailable => write!(f, "Fee rate unavailable"),
            Self::InvalidOutputIndex(op) => {
                write!(f, "A txin referenced an invalid output: {op}")
            }
        }
    }
}

impl core::error::Error for BuildFeeBumpError {}

/// Error when creating a PSBT.
#[cfg(all(bdk_wallet_unstable, feature = "bdk-tx"))]
#[derive(Debug)]
#[non_exhaustive]
pub enum CreatePsbtError {
    /// No Bnb solution.
    Bnb(bdk_coin_select::NoBnbSolution),
    /// No output destinations were configured. At least one recipient, or
    /// [`SelectionStrategy::All`] with an explicit [`change_script`], is required.
    ///
    /// [`SelectionStrategy::All`]: crate::SelectionStrategy::All
    /// [`change_script`]: crate::PsbtParams::change_script
    NoRecipients,
    /// No change destination was configured. Every PSBT needs one: set either
    /// [`change_keychain`] or [`change_script`].
    ///
    /// [`change_keychain`]: crate::PsbtParams::change_keychain
    /// [`change_script`]: crate::PsbtParams::change_script
    NoChangeSource,
    /// The keychain given to [`change_keychain`] is not held by this wallet.
    ///
    /// [`change_keychain`]: crate::PsbtParams::change_keychain
    UnknownChangeKeychain,
    /// After coin selection, all outputs fell below the dust threshold and were
    /// dropped to fees.
    AllOutputsBelowDust,
    /// Non-sufficient funds.
    InsufficientFunds(bdk_coin_select::InsufficientFunds),
    /// In order to use the [`add_global_xpubs`] option, every extended key in the descriptor must
    /// either be a master key itself, having a depth of 0, or have an explicit origin provided.
    ///
    /// [`add_global_xpubs`]: crate::psbt::PsbtParams::add_global_xpubs
    MissingKeyOrigin(bitcoin::bip32::Xpub),
    /// Failed to create a spending plan for a manually selected output.
    Plan(OutPoint),
    /// Failed to create PSBT.
    Psbt(bdk_tx::CreatePsbtError),
    /// Selector error.
    Selector(bdk_tx::SelectorError),
    /// The UTXO of outpoint could not be found.
    UnknownUtxo(OutPoint),
    /// Failed to set the sequence on an input.
    Sequence(bdk_tx::SetSequenceError),
}

#[cfg(all(bdk_wallet_unstable, feature = "bdk-tx"))]
impl fmt::Display for CreatePsbtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bnb(e) => write!(f, "{e}"),
            Self::InsufficientFunds(e) => write!(f, "{e}"),
            Self::NoRecipients => write!(f, "no output destinations were configured"),
            Self::NoChangeSource => write!(
                f,
                "no change destination configured: set a change keychain or a change script"
            ),
            Self::UnknownChangeKeychain => {
                write!(f, "the change keychain is not held by this wallet")
            }
            Self::AllOutputsBelowDust => write!(f, "all outputs are below the dust threshold",),
            Self::MissingKeyOrigin(e) => write!(f, "missing key origin: {e}"),
            Self::Plan(op) => write!(f, "failed to create a plan for txout with outpoint {op}"),
            Self::Psbt(e) => write!(f, "{e}"),
            Self::Selector(e) => write!(f, "{e}"),
            Self::UnknownUtxo(op) => write!(f, "unknown UTXO: {op}"),
            Self::Sequence(e) => write!(f, "invalid sequence: {e}"),
        }
    }
}

#[cfg(all(bdk_wallet_unstable, feature = "bdk-tx"))]
impl core::error::Error for CreatePsbtError {}

/// Error when creating a Replace-By-Fee transaction.
#[cfg(all(bdk_wallet_unstable, feature = "bdk-tx"))]
#[derive(Debug)]
#[non_exhaustive]
pub enum ReplaceByFeeError {
    /// There was a problem creating the PSBT
    CreatePsbt(CreatePsbtError),
    /// Failed to compute the fee of an original transaction
    PreviousFee(bdk_chain::tx_graph::CalculateFeeError),
    /// Original transaction could not be found
    MissingTransaction(Txid),
    /// One of the transactions to be replaced is already confirmed
    TransactionConfirmed(Txid),
    /// No original transactions were specified.
    NoOriginalTransactions,
    /// The replacement transaction has no inputs from the original transaction.
    NoInputsFromOriginal(Txid),
    /// A manually-selected input spends an output of a transaction in the replaced set
    /// (either a direct conflict or one of its descendants); including it would produce
    /// an invalid transaction.
    ConflictingInput(OutPoint),
    /// The wallet's copy of an original transaction spends wallet-owned outputs without valid
    /// signatures (or other satisfactions).
    ///
    /// The transaction was likely forged by a malicious chain source, and replacing it could pay
    /// the forger. It could also be an unsigned copy of one of the wallet's own transactions,
    /// persisted by an older version of the wallet. Either way it can't be replaced until the
    /// wallet holds a validly signed copy, e.g. after syncing with an honest chain source.
    InvalidSignature(Txid),
}

#[cfg(all(bdk_wallet_unstable, feature = "bdk-tx"))]
impl fmt::Display for ReplaceByFeeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CreatePsbt(e) => write!(f, "{e}"),
            Self::PreviousFee(e) => write!(f, "{e}"),
            Self::MissingTransaction(txid) => write!(f, "missing transaction: {txid}"),
            Self::TransactionConfirmed(txid) => {
                write!(f, "transaction already confirmed: {txid}")
            }
            Self::NoOriginalTransactions => write!(f, "no original transactions were specified"),
            Self::NoInputsFromOriginal(txid) => {
                write!(
                    f,
                    "replacement has no inputs from original transaction: {txid}"
                )
            }
            Self::ConflictingInput(outpoint) => {
                write!(
                    f,
                    "manually-selected input {outpoint} conflicts with the replacement set"
                )
            }
            Self::InvalidSignature(txid) => {
                write!(
                    f,
                    "original transaction {txid} spends wallet outputs without valid signatures"
                )
            }
        }
    }
}

#[cfg(all(bdk_wallet_unstable, feature = "bdk-tx"))]
impl core::error::Error for ReplaceByFeeError {}

#[cfg(all(bdk_wallet_unstable, feature = "bdk-tx"))]
impl From<CreatePsbtError> for ReplaceByFeeError {
    fn from(e: CreatePsbtError) -> Self {
        Self::CreatePsbt(e)
    }
}
