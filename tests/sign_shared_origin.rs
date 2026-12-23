#![allow(deprecated)]
use bdk_wallet::test_utils::*;
use bdk_wallet::{KeychainKind, SignOptions, Wallet};
use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, Network, OutPoint, Transaction, TxIn, TxOut};

fn key(seed: u8) -> Xpriv {
    Xpriv::new_master(Network::Regtest, &[seed; 32]).unwrap()
}

/// Spends a coin at each of the first 20 indexes, with the cosigner labelled with our origin.
fn check(descriptor: impl Fn(String, String) -> String) {
    let secp = Secp256k1::new();
    let fp = key(1).fingerprint(&secp);
    let cosigner = Xpub::from_priv(&secp, &key(2));
    let desc = descriptor(format!("{}/0/*", key(1)), format!("[{fp}/0]{cosigner}/*"));
    let mut failed = vec![];
    for index in 0..20 {
        let mut wallet = Wallet::create_single(desc.clone())
            .network(Network::Regtest)
            .create_wallet_no_persist()
            .unwrap();
        let _ = wallet.reveal_addresses_to(KeychainKind::External, index);
        let spk = wallet
            .peek_address(KeychainKind::External, index)
            .script_pubkey();
        let funding = Transaction {
            input: vec![TxIn {
                previous_output: OutPoint::new(Hash::hash(b"payer"), 0),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: spk.clone(),
            }],
            ..new_tx(0)
        };
        wallet.apply_unconfirmed_txs([(funding, 1)]);
        let mut builder = wallet.build_tx();
        builder.drain_wallet().drain_to(spk);
        let mut psbt = builder.finish().unwrap();
        if !matches!(wallet.sign(&mut psbt, SignOptions::default()), Ok(true)) {
            failed.push(index);
        }
    }
    assert!(failed.is_empty(), "failed at {failed:?}");
}

#[test]
fn wsh_shared_origin() {
    check(|ours, other| format!("wsh(multi(1,{ours},{other}))"));
}

#[test]
fn taproot_shared_origin() {
    let internal = Xpub::from_priv(&Secp256k1::new(), &key(3));
    check(|ours, other| format!("tr({internal}/*,multi_a(1,{ours},{other}))"));
}
