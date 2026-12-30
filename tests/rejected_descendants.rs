//! Tests that the wallet doesn't apply unconfirmed transactions that descend from a transaction it
//! rejected. Otherwise the balance counts both the coin spent by the rejected transaction and the
//! outputs that only exist if that transaction does.

use std::sync::Arc;

use assert_matches::assert_matches;
use bdk_chain::{BlockId, ConfirmationBlockTime, TxUpdate};
use bdk_wallet::error::CreateTxError;
use bdk_wallet::test_utils::*;
use bdk_wallet::{KeychainKind, TxRejectedReason, Update, Wallet, WalletEvent};
use bitcoin::{
    Amount, FeeRate, Network, OutPoint, Psbt, ScriptBuf, Transaction, TxIn, TxOut, Txid,
    hashes::Hash,
};

mod common;
use common::*;

/// Value of the confirmed coin that [`Chain::parent`] spends.
const COIN: Amount = Amount::from_sat(100_000);

/// A chain of transactions that starts with a taproot spend with a foreign input.
struct Chain {
    /// Prevout of the foreign input of `parent`.
    foreign: (OutPoint, TxOut),
    /// Spends the wallet's coin and the foreign input. Output 0 is the wallet's change and output
    /// 1 belongs to someone else.
    parent: Transaction,
    /// Spends the change of `parent`, with a change of 79_000 sats.
    child: Transaction,
    /// Spends the change of `child`, with a change of 73_000 sats.
    grandchild: Transaction,
}

fn foreign_spk() -> ScriptBuf {
    ScriptBuf::new_p2a()
}

fn spend(previous_output: OutPoint) -> TxIn {
    TxIn {
        previous_output,
        ..Default::default()
    }
}

fn txout(sats: u64, script_pubkey: ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey,
    }
}

/// A taproot wallet with a single confirmed coin.
fn wallet_with_coin() -> (Wallet, OutPoint) {
    let (desc, change_desc) = get_test_tr_single_sig_xprv_and_change_desc();
    let mut wallet = Wallet::create(desc, change_desc)
        .network(Network::Regtest)
        .create_wallet_no_persist()
        .unwrap();
    let spk = wallet
        .reveal_next_address(KeychainKind::External)
        .script_pubkey();
    let funding = Transaction {
        input: vec![spend(OutPoint::new(Hash::hash(b"funding"), 0))],
        output: vec![txout(COIN.to_sat(), spk)],
        ..new_tx(0)
    };
    let coin = OutPoint::new(funding.compute_txid(), 0);
    insert_tx_anchor(&mut wallet, funding, block(100));
    (wallet, coin)
}

fn block(height: u32) -> BlockId {
    BlockId {
        height,
        hash: Hash::hash(&height.to_le_bytes()),
    }
}

/// A wallet that doesn't know the foreign prevout, and the validly signed chain to apply to it.
fn wallet_and_chain() -> (Wallet, Chain) {
    let (mut signer, coin) = wallet_with_coin();
    let foreign_op = OutPoint::new(Hash::hash(b"foreign"), 1);
    let foreign_txout = txout(5_000, foreign_spk());
    signer.insert_txout(foreign_op, foreign_txout.clone());
    let mut change_spk = || {
        signer
            .reveal_next_address(KeychainKind::Internal)
            .script_pubkey()
    };
    let (spk0, spk1, spk2) = (change_spk(), change_spk(), change_spk());

    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        input: vec![spend(coin), spend(foreign_op)],
        output: vec![txout(90_000, spk0), txout(4_000, foreign_spk())],
        ..new_tx(0)
    })
    .unwrap();
    let utxo = signer.get_utxo(coin).unwrap();
    psbt.inputs[0] = signer.get_psbt_input(utxo, None, true).unwrap();
    psbt.inputs[1].witness_utxo = Some(foreign_txout.clone());
    let parent = sign_and_extract(&signer, psbt);
    signer.apply_unconfirmed_txs([(parent.clone(), 1_000)]);

    let child = sign_tx(
        &signer,
        Transaction {
            input: vec![spend(OutPoint::new(parent.compute_txid(), 0))],
            output: vec![txout(79_000, spk1), txout(10_000, foreign_spk())],
            ..new_tx(0)
        },
    );
    signer.apply_unconfirmed_txs([(child.clone(), 1_000)]);

    let grandchild = sign_tx(
        &signer,
        Transaction {
            input: vec![spend(OutPoint::new(child.compute_txid(), 0))],
            output: vec![txout(73_000, spk2), txout(5_000, foreign_spk())],
            ..new_tx(0)
        },
    );
    signer.apply_unconfirmed_txs([(grandchild.clone(), 1_000)]);
    assert_eq!(signer.balance().total(), Amount::from_sat(73_000));

    let chain = Chain {
        foreign: (foreign_op, foreign_txout),
        parent,
        child,
        grandchild,
    };
    (wallet_with_coin().0, chain)
}

fn update(txs: &[&Transaction], seen_at: u64) -> Update {
    let mut tx_update = TxUpdate::default();
    for tx in txs {
        tx_update.seen_ats.insert((tx.compute_txid(), seen_at));
        tx_update.txs.push(Arc::new((*tx).clone()));
    }
    Update {
        tx_update,
        ..Default::default()
    }
}

/// Applies `txs` with `apply_update_events` or `apply_unconfirmed_txs_events`, and returns the
/// sorted txids of the transactions reported as rejected.
fn apply(wallet: &mut Wallet, txs: &[&Transaction], as_update: bool) -> Vec<Txid> {
    let events = if as_update {
        wallet.apply_update_events(update(txs, 1_000)).unwrap()
    } else {
        wallet.apply_unconfirmed_txs_events(txs.iter().map(|tx| ((*tx).clone(), 1_000)))
    };
    rejected_txids(&events)
}

fn rejected_txids(events: &[WalletEvent]) -> Vec<Txid> {
    let mut txids: Vec<Txid> = events
        .iter()
        .filter_map(|event| match event {
            WalletEvent::TxRejected { txid, .. } => Some(*txid),
            _ => None,
        })
        .collect();
    txids.sort();
    txids
}

/// Applies `txs` with `apply_unconfirmed_txs_events` and returns the rejected `(txid, reason)`
/// pairs, sorted by txid.
fn apply_unconfirmed_rejected(
    wallet: &mut Wallet,
    txs: &[&Transaction],
) -> Vec<(Txid, TxRejectedReason)> {
    let events = wallet.apply_unconfirmed_txs_events(txs.iter().map(|tx| ((*tx).clone(), 1_000)));
    let mut rejected: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            WalletEvent::TxRejected { txid, reason, .. } => Some((*txid, *reason)),
            _ => None,
        })
        .collect();
    rejected.sort_by_key(|(txid, _)| *txid);
    rejected
}

/// A copy of `tx` that fails signature verification. The txid is unchanged.
fn unsigned_copy(tx: &Transaction) -> Transaction {
    let mut unsigned = tx.clone();
    unsigned.input[0].witness.clear();
    unsigned
}

fn sorted_txids(txs: &[&Transaction]) -> Vec<Txid> {
    let mut txids: Vec<Txid> = txs.iter().map(|tx| tx.compute_txid()).collect();
    txids.sort();
    txids
}

/// Checks that the wallet only has its confirmed coin, and only spends that coin.
#[track_caller]
fn assert_only_coin_is_spendable(wallet: &mut Wallet) {
    assert_eq!(wallet.balance().total(), COIN);

    let mut builder = wallet.build_tx();
    builder.add_recipient(foreign_spk(), Amount::from_sat(150_000));
    assert_matches!(builder.finish(), Err(CreateTxError::CoinSelection(_)));

    let mut builder = wallet.build_tx();
    builder
        .drain_wallet()
        .drain_to(foreign_spk())
        .fee_rate(FeeRate::BROADCAST_MIN);
    assert_eq!(builder.finish().unwrap().unsigned_tx.input.len(), 1);
}

#[test]
fn descendants_in_same_update_are_rejected() {
    for as_update in [true, false] {
        let (mut wallet, chain) = wallet_and_chain();
        // The order of the transactions doesn't matter.
        let txs = [&chain.grandchild, &chain.parent, &chain.child];
        assert_eq!(apply(&mut wallet, &txs, as_update), sorted_txids(&txs));
        assert_only_coin_is_spendable(&mut wallet);
    }
}

#[test]
fn descendants_in_later_updates_are_rejected() {
    for as_update in [true, false] {
        let (mut wallet, chain) = wallet_and_chain();
        for tx in [&chain.parent, &chain.child, &chain.grandchild] {
            assert_eq!(apply(&mut wallet, &[tx], as_update), sorted_txids(&[tx]));
            assert_only_coin_is_spendable(&mut wallet);
        }
    }
}

#[test]
fn rejection_reason_tells_parent_and_child_apart() {
    let (mut wallet, chain) = wallet_and_chain();
    let events = wallet
        .apply_update_events(update(&[&chain.parent, &chain.child], 1_000))
        .unwrap();
    assert_eq!(events.len(), 2, "no other event expected: {events:?}");
    for event in events {
        assert_matches!(event, WalletEvent::TxRejected { txid, reason, .. } => {
            if txid == chain.parent.compute_txid() {
                assert_eq!(reason, TxRejectedReason::MissingPrevouts { input_index: 0 });
            } else {
                assert_eq!(txid, chain.child.compute_txid());
                assert_eq!(reason, TxRejectedReason::RejectedParent { input_index: 0 });
            }
        });
    }
}

/// A txid doesn't commit to witnesses, so a batch can hold several copies of a transaction.
#[test]
fn valid_copy_of_rejected_tx_in_same_batch_is_accepted() {
    let (mut wallet, chain) = wallet_and_chain();
    let (foreign_op, foreign_txout) = chain.foreign;
    wallet.insert_txout(foreign_op, foreign_txout);
    let mut unsigned = chain.parent.clone();
    unsigned.input[0].witness.clear();

    apply(&mut wallet, &[&chain.parent, &unsigned], false);
    assert_eq!(wallet.balance().total(), Amount::from_sat(90_000));
}

/// The wallet may already hold the descendants when it rejects the parent, for example if they were
/// persisted by a version that didn't reject them.
#[test]
fn descendants_already_in_wallet_are_evicted() {
    for as_update in [true, false] {
        let (mut wallet, chain) = wallet_and_chain();
        let descendants = [&chain.child, &chain.grandchild];
        assert!(apply(&mut wallet, &descendants, as_update).is_empty());

        let txs = [&chain.parent, &chain.child, &chain.grandchild];
        assert_eq!(apply(&mut wallet, &txs, as_update), sorted_txids(&txs));
        assert_only_coin_is_spendable(&mut wallet);

        // The eviction is staged, so it survives a reload.
        let changeset = wallet.staged().unwrap().clone();
        let mut wallet = Wallet::load()
            .load_wallet_no_persist(changeset)
            .unwrap()
            .unwrap();
        assert_only_coin_is_spendable(&mut wallet);

        // They come back when they are seen again after the parent is accepted.
        let mut with_prevout = update(&txs, 2_000);
        with_prevout.tx_update.txouts.extend([chain.foreign]);
        let events = wallet.apply_update_events(with_prevout).unwrap();
        assert!(rejected_txids(&events).is_empty(), "{events:?}");
        assert_eq!(wallet.balance().total(), Amount::from_sat(73_000));
    }
}

/// A payment to the wallet can depend on the rejected transaction through transactions that have
/// nothing to do with the wallet. Those are not reported.
#[test]
fn descendant_through_unrelated_tx_is_rejected() {
    let (mut wallet, chain) = wallet_and_chain();
    let unrelated = Transaction {
        input: vec![spend(OutPoint::new(chain.parent.compute_txid(), 1))],
        output: vec![txout(3_500, foreign_spk())],
        ..new_tx(0)
    };
    let payment = Transaction {
        input: vec![spend(OutPoint::new(unrelated.compute_txid(), 0))],
        output: vec![txout(
            3_000,
            wallet
                .next_unused_address(KeychainKind::External)
                .script_pubkey(),
        )],
        ..new_tx(0)
    };

    assert_eq!(
        apply(&mut wallet, &[&chain.parent, &unrelated], false),
        sorted_txids(&[&chain.parent])
    );
    assert_eq!(
        apply(&mut wallet, &[&payment], false),
        sorted_txids(&[&payment])
    );
    assert_only_coin_is_spendable(&mut wallet);
}

#[test]
fn descendants_are_accepted_once_parent_confirms() {
    for as_update in [true, false] {
        let (mut wallet, chain) = wallet_and_chain();
        let descendants = [&chain.child, &chain.grandchild];
        apply(&mut wallet, &[&chain.parent], as_update);
        apply(&mut wallet, &descendants, as_update);
        assert_only_coin_is_spendable(&mut wallet);

        insert_tx_anchor(&mut wallet, chain.parent.clone(), block(101));
        assert_eq!(wallet.balance().total(), Amount::from_sat(90_000));

        assert!(apply(&mut wallet, &descendants, as_update).is_empty());
        assert_eq!(wallet.balance().total(), Amount::from_sat(73_000));
    }
}

/// Confirmed transactions are not rejected, and their unconfirmed descendants can be applied in the
/// update that confirms them.
#[test]
fn descendants_are_accepted_in_update_that_confirms_parent() {
    let (mut wallet, chain) = wallet_and_chain();
    let txs = [&chain.parent, &chain.child, &chain.grandchild];
    apply(&mut wallet, &txs, true);
    assert_only_coin_is_spendable(&mut wallet);

    let anchor = ConfirmationBlockTime {
        block_id: block(101),
        confirmation_time: 1_000,
    };
    let mut confirming = update(&txs, 1_000);
    confirming.chain = Some(wallet.latest_checkpoint().push(block(101)).unwrap());
    confirming.tx_update.anchors = [&chain.parent, &chain.child]
        .map(|tx| (anchor, tx.compute_txid()))
        .into();
    let events = wallet.apply_update_events(confirming).unwrap();
    assert!(rejected_txids(&events).is_empty(), "{events:?}");
    assert_eq!(wallet.balance().total(), Amount::from_sat(73_000));
}

#[test]
fn descendants_are_accepted_once_missing_prevout_is_known() {
    for as_update in [true, false] {
        let (mut wallet, chain) = wallet_and_chain();
        let txs = [&chain.parent, &chain.child, &chain.grandchild];
        apply(&mut wallet, &txs, as_update);
        assert_only_coin_is_spendable(&mut wallet);

        let (foreign_op, foreign_txout) = chain.foreign.clone();
        wallet.insert_txout(foreign_op, foreign_txout);
        assert!(apply(&mut wallet, &txs, as_update).is_empty());
        assert_eq!(wallet.balance().total(), Amount::from_sat(73_000));
    }
}

/// If the graph already holds the parent, the coin it spends isn't counted, so its descendants must
/// still be applied even though the parent can't be verified.
#[test]
fn descendants_of_unverified_parent_already_in_wallet_are_accepted() {
    let (wallet, chain) = wallet_and_chain();
    // The parent may be persisted by a wallet that synced before signatures were verified.
    let mut changeset = wallet.staged().unwrap().clone();
    let parent_txid = chain.parent.compute_txid();
    changeset
        .tx_graph
        .txs
        .insert(Arc::new(chain.parent.clone()));
    changeset.tx_graph.last_seen.insert(parent_txid, 500);
    let mut wallet = Wallet::load()
        .load_wallet_no_persist(changeset)
        .unwrap()
        .unwrap();
    assert_eq!(wallet.balance().total(), Amount::from_sat(90_000));

    let txs = [&chain.parent, &chain.child];
    assert_eq!(apply(&mut wallet, &txs, true), vec![parent_txid]);
    assert_eq!(wallet.balance().total(), Amount::from_sat(79_000));
}

/// A txid doesn't commit to witnesses. If one copy of the parent fails verification and another
/// copy succeeds, the parent is applied, so its child in the same batch must not be rejected.
#[test]
fn valid_copy_of_parent_keeps_child_in_same_batch() {
    for reverse in [false, true] {
        let (mut wallet, chain) = wallet_and_chain();
        let (foreign_op, foreign_txout) = chain.foreign.clone();
        wallet.insert_txout(foreign_op, foreign_txout);
        let unsigned = unsigned_copy(&chain.parent);
        let txs = if reverse {
            [&chain.parent, &unsigned, &chain.child]
        } else {
            [&unsigned, &chain.parent, &chain.child]
        };
        assert!(
            apply_unconfirmed_rejected(&mut wallet, &txs).is_empty(),
            "parent must not be reported rejected when a copy of it is applied"
        );
        assert_eq!(wallet.balance().total(), Amount::from_sat(79_000));
        assert!(wallet.get_tx(chain.parent.compute_txid()).is_some());
        assert!(wallet.get_tx(chain.child.compute_txid()).is_some());
    }
}

/// If the child is already in the wallet, a mixed batch of the parent must not evict it.
#[test]
fn valid_copy_of_parent_keeps_already_stored_child() {
    let (mut wallet, chain) = wallet_and_chain();
    let (foreign_op, foreign_txout) = chain.foreign.clone();
    wallet.insert_txout(foreign_op, foreign_txout);
    assert!(apply_unconfirmed_rejected(&mut wallet, &[&chain.child]).is_empty());
    assert!(wallet.get_tx(chain.child.compute_txid()).is_some());

    let unsigned = unsigned_copy(&chain.parent);
    let txs = [&unsigned, &chain.parent, &chain.child];
    assert!(apply_unconfirmed_rejected(&mut wallet, &txs).is_empty());
    assert_eq!(wallet.balance().total(), Amount::from_sat(79_000));
    assert!(wallet.get_tx(chain.child.compute_txid()).is_some());
}

/// Only invalid copies of the parent still reject the child.
#[test]
fn invalid_copies_of_parent_still_reject_child() {
    let (mut wallet, chain) = wallet_and_chain();
    let (foreign_op, foreign_txout) = chain.foreign.clone();
    wallet.insert_txout(foreign_op, foreign_txout);
    let unsigned = unsigned_copy(&chain.parent);
    let rejected = apply_unconfirmed_rejected(&mut wallet, &[&unsigned, &chain.child]);
    let mut expected = vec![
        (
            chain.parent.compute_txid(),
            TxRejectedReason::InvalidInput { input_index: 0 },
        ),
        (
            chain.child.compute_txid(),
            TxRejectedReason::RejectedParent { input_index: 0 },
        ),
    ];
    expected.sort_by_key(|(txid, _)| *txid);
    assert_eq!(rejected, expected);
    assert_only_coin_is_spendable(&mut wallet);
}

/// A child that has both an invalid and a valid copy is still rejected if the parent has no valid
/// copy.
#[test]
fn valid_copy_of_child_is_rejected_if_parent_is_rejected() {
    for reverse in [false, true] {
        let (mut wallet, chain) = wallet_and_chain();
        let (foreign_op, foreign_txout) = chain.foreign.clone();
        wallet.insert_txout(foreign_op, foreign_txout);
        let unsigned_parent = unsigned_copy(&chain.parent);
        let unsigned_child = unsigned_copy(&chain.child);
        let txs = if reverse {
            [&unsigned_parent, &chain.child, &unsigned_child]
        } else {
            [&unsigned_parent, &unsigned_child, &chain.child]
        };
        let rejected = apply_unconfirmed_rejected(&mut wallet, &txs);
        let mut expected = vec![
            (
                chain.parent.compute_txid(),
                TxRejectedReason::InvalidInput { input_index: 0 },
            ),
            (
                chain.child.compute_txid(),
                TxRejectedReason::RejectedParent { input_index: 0 },
            ),
        ];
        expected.sort_by_key(|(txid, _)| *txid);
        assert_eq!(rejected, expected);
        assert_only_coin_is_spendable(&mut wallet);
        assert!(wallet.get_tx(chain.child.compute_txid()).is_none());
    }
}

/// Documents a known limitation: `apply_unconfirmed_txs` does not store transactions that are not
/// relevant to the wallet. If such a transaction arrives before the rejected parent, a later
/// payment that depends on it cannot be linked back, so the payment stays counted.
#[test]
fn descendant_through_unrelated_tx_applied_earlier_is_not_rejected() {
    let (mut wallet, chain) = wallet_and_chain();
    let unrelated = Transaction {
        input: vec![spend(OutPoint::new(chain.parent.compute_txid(), 1))],
        output: vec![txout(3_500, foreign_spk())],
        ..new_tx(0)
    };
    let payment = Transaction {
        input: vec![spend(OutPoint::new(unrelated.compute_txid(), 0))],
        output: vec![txout(
            3_000,
            wallet
                .next_unused_address(KeychainKind::External)
                .script_pubkey(),
        )],
        ..new_tx(0)
    };

    assert!(apply_unconfirmed_rejected(&mut wallet, &[&unrelated]).is_empty());
    assert!(wallet.tx_graph().get_tx(unrelated.compute_txid()).is_none());
    assert!(apply_unconfirmed_rejected(&mut wallet, &[&payment]).is_empty());
    assert!(wallet.get_tx(payment.compute_txid()).is_some());
    assert_eq!(wallet.balance().total(), Amount::from_sat(103_000));

    let rejected = apply_unconfirmed_rejected(&mut wallet, &[&chain.parent]);
    assert_eq!(
        rejected,
        vec![(
            chain.parent.compute_txid(),
            TxRejectedReason::MissingPrevouts { input_index: 0 },
        )]
    );
    assert!(wallet.get_tx(payment.compute_txid()).is_some());
    assert_eq!(wallet.balance().total(), Amount::from_sat(103_000));

    // Once the unrelated transaction is seen again with the rejected parent, the payment is
    // linked and evicted.
    let rejected = apply_unconfirmed_rejected(&mut wallet, &[&chain.parent, &unrelated]);
    assert_eq!(
        rejected,
        vec![(
            chain.parent.compute_txid(),
            TxRejectedReason::MissingPrevouts { input_index: 0 },
        )]
    );
    assert!(wallet.get_tx(payment.compute_txid()).is_none());
    assert_only_coin_is_spendable(&mut wallet);
}
