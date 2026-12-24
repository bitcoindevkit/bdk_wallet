use bdk_wallet::Wallet;
use bdk_wallet::error::CreateTxError;
use bdk_wallet::test_utils::*;
use bdk_wallet::tx_builder::AddUtxoError;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, FeeRate, ScriptBuf, Txid};

mod common;
use common::*;

fn pay(wallet: &mut Wallet, sat: u64) -> Txid {
    let mut builder = wallet.build_tx();
    builder.add_recipient(
        ScriptBuf::new_p2wsh(&Hash::hash(b"recipient")),
        Amount::from_sat(sat),
    );
    let psbt = builder.finish().unwrap();
    let tx = sign_and_extract(wallet, psbt);
    let txid = tx.compute_txid();
    insert_tx(wallet, tx);
    txid
}

#[test]
fn fee_bump_rejects_change_of_replaced_tx() {
    // The wallet has one coin of 50,000 sat.
    let (mut wallet, _) = get_funded_wallet_wpkh();
    let payment = pay(&mut wallet, 45_000);
    let change = wallet.list_unspent().next().unwrap();
    assert_eq!(change.outpoint.txid, payment);

    let mut builder = wallet.build_fee_bump(payment).unwrap();
    builder.fee_rate(FeeRate::from_sat_per_vb(50).unwrap());
    let error = builder.add_utxo(change.outpoint).unwrap_err();
    assert!(
        matches!(error, AddUtxoError::ConflictingInput(op) if op == change.outpoint),
        "unexpected error: {error:?}"
    );

    // Without an extra input there isn't enough money for this fee.
    let error = builder.finish().unwrap_err();
    assert!(matches!(error, CreateTxError::CoinSelection(_)));
}

#[test]
fn fee_bump_rejects_change_of_descendant() {
    let (mut wallet, _) = get_funded_wallet_wpkh();
    let payment = pay(&mut wallet, 20_000);
    let child = pay(&mut wallet, 10_000);
    let change = wallet.list_unspent().next().unwrap();
    assert_eq!(change.outpoint.txid, child);

    let mut builder = wallet.build_fee_bump(payment).unwrap();
    let error = builder.add_utxo(change.outpoint).unwrap_err();
    assert!(
        matches!(error, AddUtxoError::ConflictingInput(op) if op == change.outpoint),
        "unexpected error: {error:?}"
    );
}
