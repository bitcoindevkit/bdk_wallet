use bdk_chain::{BlockId, CheckPoint, ConfirmationBlockTime};
use bdk_wallet::KeychainKind;
use bdk_wallet::Update;
use bdk_wallet::WalletEvent;
use bdk_wallet::test_utils::{
    get_test_wpkh_and_change_desc, new_tx, new_wallet_and_funding_update,
};
use bitcoin::block::Header;
use bitcoin::hashes::Hash;
use bitcoin::{
    Address, Amount, Block, BlockHash, FeeRate, OutPoint, Transaction, TxIn, TxMerkleNode, TxOut,
    Txid,
};
use core::str::FromStr;
use std::sync::Arc;

mod common;
use common::sign_and_extract;

/// apply_update_events tests.
#[test]
fn test_empty_update_should_return_no_events() {
    let (mut wallet, _) = bdk_wallet::test_utils::get_funded_wallet_wpkh();
    assert!(
        wallet
            .apply_update_events(Update::default())
            .is_ok_and(|vec| vec.is_empty()),
        "Empty update should return no events"
    );
}

#[test]
fn test_new_confirmed_tx_event() {
    let (desc, change_desc) = get_test_wpkh_and_change_desc();
    let (mut wallet, _, update) = new_wallet_and_funding_update(desc, Some(change_desc));

    let genesis = BlockId {
        height: 0,
        hash: wallet.local_chain().genesis_hash(),
    };
    let events = wallet.apply_update_events(update.clone()).unwrap();
    let new_tip1 = wallet.local_chain().tip().block_id();
    assert_eq!(events.len(), 3);
    assert!(
        matches!(events[0], WalletEvent::ChainTipChanged { old_tip, new_tip } if old_tip == genesis && new_tip == new_tip1)
    );
    assert!(
        matches!(events[1], WalletEvent::TxConfirmed { block_time, ..} if block_time.block_id.height == 1000)
    );
    assert!(matches!(&events[1], WalletEvent::TxConfirmed {tx, ..} if tx.output.len() == 1));
    assert!(
        matches!(&events[2], WalletEvent::TxConfirmed {tx, block_time, ..} if block_time.block_id.height == 2000 && tx.output.len() == 2)
    );
    // Repeatedly applying an update should have no effect
    assert!(
        wallet.apply_update_events(update).unwrap().is_empty(),
        "Applying repeat Update should return no events"
    );
}

#[test]
fn test_tx_unconfirmed_event() {
    let (desc, change_desc) = get_test_wpkh_and_change_desc();
    let (mut wallet, _, update) = new_wallet_and_funding_update(desc, Some(change_desc));
    // ignore funding events
    let _events = wallet.apply_update_events(update).unwrap();

    let reorg_block = BlockId {
        height: 2_000,
        hash: BlockHash::from_slice(&[1; 32]).unwrap(),
    };
    let mut cp = wallet.latest_checkpoint();
    cp = cp.insert(reorg_block);
    let reorg_update = Update {
        chain: Some(cp),
        ..Default::default()
    };
    let old_tip1 = wallet.local_chain().tip().block_id();
    let events = wallet.apply_update_events(reorg_update).unwrap();
    let new_tip1 = wallet.local_chain().tip().block_id();
    assert_eq!(events.len(), 2);
    assert!(
        matches!(events[0], WalletEvent::ChainTipChanged { old_tip, new_tip } if old_tip == old_tip1 && new_tip == new_tip1)
    );
    assert!(
        matches!(&events[1], WalletEvent::TxUnconfirmed {tx, old_block_time, ..} if tx.output.len() == 2 && old_block_time.is_some())
    );
}

#[test]
fn test_tx_replaced_event() {
    let (desc, change_desc) = get_test_wpkh_and_change_desc();
    let (mut wallet, _, update) = new_wallet_and_funding_update(desc, Some(change_desc));
    // ignore funding events
    let _events = wallet.apply_update_events(update).unwrap();

    // create original tx
    let mut builder = wallet.build_tx();
    builder.add_recipient(
        Address::from_str("tb1q6yn66vajcctph75pvylgkksgpp6nq04ppwct9a")
            .unwrap()
            .assume_checked(),
        Amount::from_sat(10_000),
    );
    let psbt = builder.finish().unwrap();
    let orig_tx = Arc::new(sign_and_extract(&wallet, psbt));
    let orig_txid = orig_tx.compute_txid();

    // update wallet with original tx
    let mut update = Update::default();
    update.tx_update.txs = vec![orig_tx.clone()];
    update.tx_update.seen_ats = [(orig_txid, 210)].into();
    let events = wallet.apply_update_events(update).unwrap();
    assert_eq!(events.len(), 1);
    assert!(
        matches!(&events[0], WalletEvent::TxUnconfirmed {tx, ..} if tx.compute_txid() == orig_txid)
    );

    // create rbf tx
    let mut builder = wallet.build_fee_bump(orig_txid).unwrap();
    builder.fee_rate(FeeRate::from_sat_per_vb(10).unwrap());
    let psbt = builder.finish().unwrap();
    let rbf_tx = Arc::new(sign_and_extract(&wallet, psbt));
    let rbf_txid = rbf_tx.compute_txid();

    // update wallet with rbf tx
    let mut update = Update::default();
    update.tx_update.txs = vec![rbf_tx.clone()];
    update.tx_update.evicted_ats = [(orig_txid, 220)].into();
    update.tx_update.seen_ats = [(rbf_txid, 220)].into();

    let events = wallet.apply_update_events(update).unwrap();
    assert_eq!(events.len(), 2);
    assert!(matches!(events[0], WalletEvent::TxUnconfirmed { txid, .. } if txid == rbf_txid));
    assert!(
        matches!(&events[1], WalletEvent::TxReplaced {txid, conflicts, ..} if *txid == orig_txid && conflicts.len() == 1 &&
            conflicts.contains(&(0, rbf_txid)))
    );
}

#[test]
fn test_tx_replaced_event_only_lists_canonical_conflicts() {
    let (desc, change_desc) = get_test_wpkh_and_change_desc();
    let (mut wallet, _, update) = new_wallet_and_funding_update(desc, Some(change_desc));
    let _events = wallet.apply_update_events(update).unwrap();

    let mut builder = wallet.build_tx();
    builder.add_recipient(
        Address::from_str("tb1q6yn66vajcctph75pvylgkksgpp6nq04ppwct9a")
            .unwrap()
            .assume_checked(),
        Amount::from_sat(10_000),
    );
    let psbt = builder.finish().unwrap();
    let tx_a = Arc::new(sign_and_extract(&wallet, psbt));
    let txid_a = tx_a.compute_txid();
    let mut update = Update::default();
    update.tx_update.txs = vec![tx_a];
    update.tx_update.seen_ats = [(txid_a, 210)].into();
    wallet.apply_update(update).unwrap();

    let mut builder = wallet.build_fee_bump(txid_a).unwrap();
    builder.fee_rate(FeeRate::from_sat_per_vb(10).unwrap());
    let psbt = builder.finish().unwrap();
    let tx_b = Arc::new(sign_and_extract(&wallet, psbt));
    let txid_b = tx_b.compute_txid();
    let mut update = Update::default();
    update.tx_update.txs = vec![tx_b.clone()];
    update.tx_update.evicted_ats = [(txid_a, 220)].into();
    update.tx_update.seen_ats = [(txid_b, 220)].into();
    wallet.apply_update(update).unwrap();

    let mut builder = wallet.build_fee_bump(txid_b).unwrap();
    builder.fee_rate(FeeRate::from_sat_per_vb(20).unwrap());
    let psbt = builder.finish().unwrap();
    let tx_c = Arc::new(sign_and_extract(&wallet, psbt));
    let txid_c = tx_c.compute_txid();
    let mut update = Update::default();
    update.tx_update.txs = vec![tx_c.clone()];
    update.tx_update.evicted_ats = [(txid_b, 230)].into();
    update.tx_update.seen_ats = [(txid_c, 230)].into();
    let events = wallet.apply_update_events(update).unwrap();
    assert_eq!(
        events,
        vec![
            WalletEvent::TxUnconfirmed {
                txid: txid_c,
                tx: tx_c.clone(),
                old_block_time: None,
            },
            WalletEvent::TxReplaced {
                txid: txid_b,
                tx: tx_b,
                conflicts: vec![(0, txid_c)],
            },
        ]
    );

    let mut update = Update::default();
    update.tx_update.evicted_ats = [(txid_c, 240)].into();
    let events = wallet.apply_update_events(update).unwrap();
    assert_eq!(
        events,
        vec![WalletEvent::TxDropped {
            txid: txid_c,
            tx: tx_c,
        }]
    );
}

#[test]
fn test_tx_replaced_event_with_non_wallet_conflict() {
    let (desc, change_desc) = get_test_wpkh_and_change_desc();
    let (mut wallet, _, update) = new_wallet_and_funding_update(desc, Some(change_desc));
    let _events = wallet.apply_update_events(update).unwrap();

    let external_spk = Address::from_str("tb1q6yn66vajcctph75pvylgkksgpp6nq04ppwct9a")
        .unwrap()
        .assume_checked()
        .script_pubkey();
    let spend_external = |vouts: &[u32], script_pubkey| {
        Arc::new(Transaction {
            input: vouts
                .iter()
                .map(|&vout| TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([1; 32]), vout),
                    ..Default::default()
                })
                .collect(),
            output: vec![TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey,
            }],
            ..new_tx(0)
        })
    };
    let receive_spk = wallet
        .peek_address(KeychainKind::External, 0)
        .script_pubkey();
    let tx_in = spend_external(&[0, 1], receive_spk);
    let tx_stale = spend_external(&[0], external_spk.clone());
    let tx_cfl = spend_external(&[1], external_spk);
    let txid_in = tx_in.compute_txid();
    let txid_stale = tx_stale.compute_txid();
    let txid_cfl = tx_cfl.compute_txid();

    let mut update = Update::default();
    update.tx_update.txs = vec![tx_in.clone(), tx_stale];
    update.tx_update.seen_ats = [(txid_stale, 290), (txid_in, 300)].into();
    update.tx_update.evicted_ats = [(txid_stale, 295)].into();
    wallet.apply_update(update).unwrap();

    let mut update = Update::default();
    update.tx_update.txs = vec![tx_cfl];
    update.tx_update.seen_ats = [(txid_cfl, 310)].into();
    let events = wallet.apply_update_events(update).unwrap();
    assert_eq!(
        events,
        vec![WalletEvent::TxReplaced {
            txid: txid_in,
            tx: tx_in,
            conflicts: vec![(1, txid_cfl)],
        }]
    );
}

#[test]
fn test_tx_confirmed_event() {
    let (desc, change_desc) = get_test_wpkh_and_change_desc();
    let (mut wallet, _, update) = new_wallet_and_funding_update(desc, Some(change_desc));
    // ignore funding events
    let _events = wallet.apply_update_events(update).unwrap();

    // create new tx
    let mut builder = wallet.build_tx();
    builder.add_recipient(
        Address::from_str("tb1q6yn66vajcctph75pvylgkksgpp6nq04ppwct9a")
            .unwrap()
            .assume_checked(),
        Amount::from_sat(10_000),
    );
    let psbt = builder.finish().unwrap();
    let new_tx = Arc::new(sign_and_extract(&wallet, psbt));
    let new_txid = new_tx.compute_txid();

    // update wallet with original tx
    let mut update = Update::default();
    update.tx_update.txs = vec![new_tx.clone()];
    update.tx_update.seen_ats = [(new_txid, 210)].into();
    let events = wallet.apply_update_events(update).unwrap();
    assert_eq!(events.len(), 1);
    assert!(
        matches!(&events[0], WalletEvent::TxUnconfirmed {tx, ..} if tx.compute_txid() == new_txid)
    );

    // confirm tx
    let mut update = Update::default();
    let parent_block = BlockId {
        height: 2000,
        hash: BlockHash::all_zeros(),
    };
    let new_block = BlockId {
        height: 2100,
        hash: BlockHash::all_zeros(),
    };

    let new_anchor = ConfirmationBlockTime {
        block_id: new_block,
        confirmation_time: 300,
    };
    update.chain = CheckPoint::from_block_ids([parent_block, new_block]).ok();
    update.tx_update.anchors = [(new_anchor, new_txid)].into();

    let orig_tip = wallet.local_chain().tip().block_id();
    let events = wallet.apply_update_events(update).unwrap();
    assert_eq!(events.len(), 2);
    assert!(
        matches!(events[0], WalletEvent::ChainTipChanged { old_tip, new_tip } if old_tip == orig_tip && new_tip == new_block)
    );
    assert!(matches!(events[1], WalletEvent::TxConfirmed { txid, .. } if txid == new_txid));
}

#[test]
fn test_tx_confirmed_new_block_event() {
    let (desc, change_desc) = get_test_wpkh_and_change_desc();
    let (mut wallet, _, update) = new_wallet_and_funding_update(desc, Some(change_desc));
    // ignore funding events
    let _events = wallet.apply_update_events(update).unwrap();

    // create new tx
    let mut builder = wallet.build_tx();
    builder.add_recipient(
        Address::from_str("tb1q6yn66vajcctph75pvylgkksgpp6nq04ppwct9a")
            .unwrap()
            .assume_checked(),
        Amount::from_sat(10_000),
    );
    let psbt = builder.finish().unwrap();
    let new_tx = Arc::new(sign_and_extract(&wallet, psbt));
    let new_txid = new_tx.compute_txid();

    // update wallet with original tx
    let mut update = Update::default();
    update.tx_update.txs = vec![new_tx.clone()];
    update.tx_update.seen_ats = [(new_txid, 210)].into();
    let events = wallet.apply_update_events(update).unwrap();
    assert_eq!(events.len(), 1);
    assert!(
        matches!(&events[0], WalletEvent::TxUnconfirmed {tx, ..} if tx.compute_txid() == new_txid)
    );

    // confirm tx
    let mut update = Update::default();
    let parent_block = BlockId {
        height: 2000,
        hash: BlockHash::all_zeros(),
    };
    let new_block = BlockId {
        height: 2100,
        hash: BlockHash::all_zeros(),
    };

    let new_anchor = ConfirmationBlockTime {
        block_id: new_block,
        confirmation_time: 300,
    };
    update.chain = CheckPoint::from_block_ids([parent_block, new_block]).ok();
    update.tx_update.anchors = [(new_anchor, new_txid)].into();

    let orig_tip = wallet.local_chain().tip().block_id();
    let events = wallet.apply_update_events(update).unwrap();
    assert_eq!(events.len(), 2);
    assert!(
        matches!(events[0], WalletEvent::ChainTipChanged { old_tip, new_tip } if old_tip == orig_tip && new_tip == new_block)
    );
    assert!(matches!(events[1], WalletEvent::TxConfirmed { txid, .. } if txid == new_txid));

    // confirm reorged tx
    let mut update = Update::default();
    let parent_block = BlockId {
        height: 2000,
        hash: BlockHash::all_zeros(),
    };
    let reorg_block = BlockId {
        height: 2100,
        hash: BlockHash::from_slice(&[1; 32]).unwrap(),
    };

    let reorg_anchor = ConfirmationBlockTime {
        block_id: reorg_block,
        confirmation_time: 310,
    };
    update.chain = CheckPoint::from_block_ids([parent_block, reorg_block]).ok();
    update.tx_update.anchors = [(reorg_anchor, new_txid)].into();

    let events = wallet.apply_update_events(update).unwrap();
    assert_eq!(events.len(), 2);
    assert!(
        matches!(events[0], WalletEvent::ChainTipChanged { old_tip, new_tip } if old_tip == new_block && new_tip == reorg_block)
    );
    assert!(
        matches!(events[1], WalletEvent::TxConfirmed { txid, block_time, old_block_time, .. } if txid == new_txid && block_time.block_id == reorg_block && old_block_time.is_some())
    );
}

#[test]
fn test_tx_dropped_event() {
    let (desc, change_desc) = get_test_wpkh_and_change_desc();
    let (mut wallet, _, update) = new_wallet_and_funding_update(desc, Some(change_desc));
    // ignore funding events
    let _events = wallet.apply_update_events(update).unwrap();

    // create new tx
    let mut builder = wallet.build_tx();
    builder.add_recipient(
        Address::from_str("tb1q6yn66vajcctph75pvylgkksgpp6nq04ppwct9a")
            .unwrap()
            .assume_checked(),
        Amount::from_sat(10_000),
    );
    let psbt = builder.finish().unwrap();
    let new_tx = Arc::new(sign_and_extract(&wallet, psbt));
    let new_txid = new_tx.compute_txid();

    // update wallet with original tx
    let mut update = Update::default();
    update.tx_update.txs = vec![new_tx.clone()];
    update.tx_update.seen_ats = [(new_txid, 210)].into();
    let events = wallet.apply_update_events(update).unwrap();
    assert_eq!(events.len(), 1);
    assert!(
        matches!(&events[0], WalletEvent::TxUnconfirmed {tx, ..} if tx.compute_txid() == new_txid)
    );

    // drop tx
    let mut update = Update::default();
    update.tx_update.evicted_ats = [(new_txid, 220)].into();
    let events = wallet.apply_update_events(update).unwrap();

    assert_eq!(events.len(), 1);
    assert!(matches!(events[0], WalletEvent::TxDropped { txid, .. } if txid == new_txid));
}

// apply_block_events tests.

fn test_block(prev_blockhash: BlockHash, time: u32, txdata: Vec<Transaction>) -> Block {
    Block {
        header: Header {
            version: Default::default(),
            prev_blockhash,
            merkle_root: TxMerkleNode::all_zeros(),
            time,
            bits: Default::default(),
            nonce: time,
        },
        txdata,
    }
}

#[test]
fn test_apply_block_new_confirmed_tx_event() {
    let (desc, change_desc) = get_test_wpkh_and_change_desc();
    let (mut wallet, _, update) = new_wallet_and_funding_update(desc, Some(change_desc));

    let genesis = BlockId {
        height: 0,
        hash: wallet.local_chain().genesis_hash(),
    };
    // apply empty block
    let block1 = test_block(genesis.hash, 1000, vec![]);
    let events = wallet.apply_block_events(&block1, 1).unwrap();
    assert_eq!(events.len(), 1);

    // apply funding block
    let block2 = test_block(
        block1.block_hash(),
        2000,
        update.tx_update.txs[..1]
            .iter()
            .map(|tx| (**tx).clone())
            .collect(),
    );
    let events = wallet.apply_block_events(&block2, 2).unwrap();
    assert_eq!(events.len(), 2);
    let new_tip2 = wallet.local_chain().tip().block_id();
    assert!(
        matches!(events[0], WalletEvent::ChainTipChanged { old_tip, new_tip } if old_tip == (1, block1.block_hash()).into() && new_tip == new_tip2)
    );
    assert!(
        matches!(&events[1], WalletEvent::TxConfirmed { tx, block_time, ..} if block_time.block_id.height == 2 && tx.output.len() == 1)
    );

    // apply empty block
    let block3 = test_block(block2.block_hash(), 3000, vec![]);
    let events = wallet.apply_block_events(&block3, 3).unwrap();
    assert_eq!(events.len(), 1);

    // apply spending block
    let block4 = test_block(
        block3.block_hash(),
        4000,
        update.tx_update.txs[1..]
            .iter()
            .map(|tx| (**tx).clone())
            .collect(),
    );
    let events = wallet.apply_block_events(&block4, 4).unwrap();
    let new_tip3 = wallet.local_chain().tip().block_id();
    assert_eq!(events.len(), 2);
    assert!(
        matches!(events[0], WalletEvent::ChainTipChanged { old_tip, new_tip } if old_tip == (3, block3.block_hash()).into() && new_tip == new_tip3)
    );
    assert!(
        matches!(&events[1], WalletEvent::TxConfirmed {tx, block_time, ..} if block_time.block_id.height == 4 && tx.output.len() == 2)
    );
}

#[test]
fn test_apply_block_tx_unconfirmed_event() {
    let (desc, change_desc) = get_test_wpkh_and_change_desc();
    let (mut wallet, _, update) = new_wallet_and_funding_update(desc, Some(change_desc));
    // apply funding block
    let genesis = BlockId {
        height: 0,
        hash: wallet.local_chain().genesis_hash(),
    };
    let block1 = test_block(
        genesis.hash,
        1000,
        update.tx_update.txs[..1]
            .iter()
            .map(|tx| (**tx).clone())
            .collect(),
    );
    let events = wallet.apply_block_events(&block1, 1).unwrap();
    assert_eq!(events.len(), 2);

    // apply spending block
    let block2 = test_block(
        block1.block_hash(),
        2000,
        update.tx_update.txs[1..]
            .iter()
            .map(|tx| (**tx).clone())
            .collect(),
    );
    let events = wallet.apply_block_events(&block2, 2).unwrap();
    assert_eq!(events.len(), 2);
    let new_tip2 = wallet.local_chain().tip().block_id();
    assert!(
        matches!(events[0], WalletEvent::ChainTipChanged { old_tip, new_tip } if old_tip == (1, block1.block_hash()).into() && new_tip == new_tip2)
    );
    assert!(
        matches!(&events[1], WalletEvent::TxConfirmed {block_time, tx, ..} if block_time.block_id.height == 2 && tx.output.len() == 2)
    );

    // apply reorg of spending block without previously confirmed tx
    let reorg_block2 = test_block(block1.block_hash(), 2100, vec![]);
    let events = wallet.apply_block_events(&reorg_block2, 2).unwrap();
    assert_eq!(events.len(), 2);
    assert!(matches!(
        events[0],
        WalletEvent::ChainTipChanged { old_tip, new_tip }
        if old_tip == (2, block2.block_hash()).into()
        && new_tip == (2, reorg_block2.block_hash()).into()
    ));
    assert!(matches!(
        &events[1],
        WalletEvent::TxUnconfirmed {tx, old_block_time, ..}
        if tx.output.len() == 2
        && old_block_time.is_some()
    ));
}

#[test]
fn test_apply_block_tx_confirmed_new_block_event() {
    let (desc, change_desc) = get_test_wpkh_and_change_desc();
    let (mut wallet, _, update) = new_wallet_and_funding_update(desc, Some(change_desc));
    // apply funding block
    let genesis = BlockId {
        height: 0,
        hash: wallet.local_chain().genesis_hash(),
    };
    let block1 = test_block(
        genesis.hash,
        1000,
        update.tx_update.txs[..1]
            .iter()
            .map(|tx| (**tx).clone())
            .collect(),
    );
    let events = wallet.apply_block_events(&block1, 1).unwrap();
    assert_eq!(events.len(), 2);

    // apply spending block
    let spending_tx: Transaction = (*update.tx_update.txs[1].clone()).clone();
    let block2 = test_block(block1.block_hash(), 2000, vec![spending_tx.clone()]);
    let events = wallet.apply_block_events(&block2, 2).unwrap();
    assert_eq!(events.len(), 2);
    let new_tip2 = wallet.local_chain().tip().block_id();
    assert!(
        matches!(events[0], WalletEvent::ChainTipChanged { old_tip, new_tip } if old_tip == (1, block1.block_hash()).into() && new_tip == new_tip2)
    );
    assert!(matches!(
        events[1],
        WalletEvent::TxConfirmed { txid, block_time, old_block_time, .. }
        if txid == spending_tx.compute_txid()
        && block_time.block_id == (2, block2.block_hash()).into()
        && old_block_time.is_none()
    ));

    // apply reorg of spending block including the original spending tx
    let reorg_block2 = test_block(block1.block_hash(), 2100, vec![spending_tx.clone()]);
    let events = wallet.apply_block_events(&reorg_block2, 2).unwrap();
    assert_eq!(events.len(), 2);
    assert!(matches!(
        events[0],
        WalletEvent::ChainTipChanged { old_tip, new_tip }
        if old_tip == (2, block2.block_hash()).into()
        && new_tip == (2, reorg_block2.block_hash()).into()
    ));
    assert!(matches!(
        events[1],
        WalletEvent::TxConfirmed { txid, block_time, old_block_time, .. }
        if txid == spending_tx.compute_txid()
        && block_time.block_id == (2, reorg_block2.block_hash()).into()
        && old_block_time.is_some()
    ));
}

#[test]
fn test_apply_unconfirmed_txs_tx_unconfirmed_event() {
    let (desc, change_desc) = get_test_wpkh_and_change_desc();
    let (mut wallet, _, update) = new_wallet_and_funding_update(desc, Some(change_desc));
    let unconfirmed_tx = update.tx_update.txs[1].clone();
    let events = wallet.apply_unconfirmed_txs_events([(unconfirmed_tx.clone(), 1010)]);
    assert_eq!(events.len(), 1);
    assert!(matches!(
        &events[0],
        WalletEvent::TxUnconfirmed {tx, old_block_time, ..}
        if *tx == unconfirmed_tx
        && old_block_time.is_none()
    ));
}

#[test]
fn test_apply_evicted_txs_tx_dropped_event() {
    let (desc, change_desc) = get_test_wpkh_and_change_desc();
    let (mut wallet, _, update) = new_wallet_and_funding_update(desc, Some(change_desc));
    let unconfirmed_tx = update.tx_update.txs[1].clone();
    let _events = wallet.apply_unconfirmed_txs_events([(unconfirmed_tx.clone(), 1010)]);
    let events = wallet.apply_evicted_txs_events([(unconfirmed_tx.compute_txid(), 1010)]);
    assert_eq!(events.len(), 1);
    assert!(matches!(
        &events[0],
        WalletEvent::TxDropped {txid, tx}
        if *txid == tx.compute_txid() && *tx == unconfirmed_tx
    ));
}
