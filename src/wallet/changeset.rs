use crate::collections::BTreeMap;
use bdk_chain::{
    ConfirmationBlockTime, Merge, indexed_tx_graph, keychain_txout, local_chain, tx_graph,
};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde::{Deserialize, Serialize};

use crate::locked_outpoints;

type IndexedTxGraphChangeSet =
    indexed_tx_graph::ChangeSet<ConfirmationBlockTime, keychain_txout::ChangeSet>;

/// A change set for [`Wallet`].
///
/// ## Definition
///
/// The change set is responsible for transmitting data between the persistent storage layer and the
/// core library components. Specifically, it serves two primary functions:
///
/// 1) Recording incremental changes to the in-memory representation that need to be persisted to
///    disk
/// 2) Applying aggregate changes from the persistence layer to the in-memory representation at
///    startup
///
/// ## Contract
///
/// The change set maintains and enforces the following properties:
///
/// * Change sets must implement [`Serialize`] and [`Deserialize`] to meet the definition from
///   above.
/// * Change sets must implement [`Default`] as a way of instantiating new empty objects.
/// * Change sets must implement [`Merge`] so that many instances can be aggregated into a single
///   instance.
/// * A change set is composed of a number of individual "sub-change sets" that adhere to the same
///   rules as above. This is for increased modularity and portability. For example the core modules
///   each have their own change set (`tx_graph`, `local_chain`, etc).
///
/// ## Members and required fields
///
/// The change set has certain required fields without which a [`Wallet`] cannot function.
/// These include the [`descriptors`] and the [`bitcoin::Network`] in use. These are required to be
/// non-empty *in the aggregate*, meaning the field must be present and non-null in the union of all
/// persisted changes, but may be empty in any one change set, where "empty" is defined by the
/// [`Merge`](Merge::is_empty) implementation of that change set. This requirement also applies to
/// the [`local_chain`] field in that the aggregate change set must include a genesis block.
///
/// For example, the [`descriptors`] and [`bitcoin::Network`] are present in the first change set
/// after wallet creation, but are usually omitted in subsequent updates, as they are not permitted
/// to change at any point thereafter.
///
/// Other fields of the change set are not required to be non-empty, that is they may be empty even
/// in the aggregate. However, in practice they should contain the data needed to recover a wallet
/// state between sessions. These include:
/// * [`tx_graph`](Self::tx_graph)
/// * [`indexer`](Self::indexer)
///
/// The set of keychains, and the descriptor bound to each, is fixed when the wallet is created.
/// Keychains cannot be added, removed or rebound afterwards: to track a different set of
/// keychains, create a new wallet.
///
/// ## Staging
///
/// For greater efficiency the [`Wallet`] is able to *stage* the to-be-persisted changes. Many
/// operations result in staged changes which require persistence on the part of the user. These
/// include address revelation, applying an [`Update`], and introducing transactions and chain
/// data to the wallet. To get the staged changes see [`Wallet::staged`] and similar methods. Once
/// the changes are committed to the persistence layer the contents of the stage should be
/// discarded.
///
/// Users should persist early and often generally speaking, however in principle there is no
/// limit to the number or type of changes that can be staged prior to persisting or the order in
/// which they're staged. This is because change sets are designed to be [merged]. The change
/// that is ultimately persisted will encompass the combined effect of each change individually.
///
/// ## Extensibility
///
/// Existing fields may be extended in the future with additional sub-fields. New top-level fields
/// are likely to be added as new features and core components are implemented. Existing fields may
/// be removed in future versions of the library following the deprecation policy below.
///
/// ## Version Compatibility
///
/// Any change to the [`ChangeSet`] data structure MUST correlate with a major version bump per
/// [Semantic Versioning]. We guarantee that version N can read and
/// deserialize [`ChangeSet`] data written by version N-1 (one major version back), but this
/// guarantee does NOT extend to version N-2 or earlier. New fields added in version N must
/// implement [`Default`] so that when reading N-1 data, absent fields are populated with default
/// values.
///
/// Limited forward compatibility is provided for downgrades: version N-1 will successfully
/// deserialize version N data without errors by ignoring unknown fields. Users should be aware that
/// features introduced in version N will not be available when downgrading to N-1, and that
/// downgrading can result in loss of data if not backed up. For this reason we recommend carefully
/// planning major upgrades and backing up necessary data to avoid compatibility issues.
///
/// Fields can be removed using a 3-version deprecation cycle: fields are marked deprecated in
/// version N with a reason and instructions for migrating, the field is retained in version N+1
/// for compatibility where it deserializes but may not be used, and finally removed in version
/// N+2. This ensures the standard backwards compatibility guarantees while allowing the removal of
/// deprecated fields.
///
/// ### Responsibilities
///
/// Library authors SHOULD test all upgrade paths using the persistence test suite and in CI.
/// Library authors MUST document API changes prominently in the release notes and CHANGELOG,
/// clearly mark deprecated fields including migration instructions, and follow the 3-version
/// deprecation cycle before removing fields.
///
/// Users SHOULD back up wallet data before major version upgrades, test upgrades in non-production
/// environments first, and monitor the release notes for warnings and updates. Users MUST complete
/// migrations within the compatibility window, and not skip major versions (i.e. upgrade major
/// versions sequentially).
///
/// ### Custom Persistence Implementations
///
/// The resulting interface is designed to give the user more control of what to persist and when
/// to persist it. Custom implementations should consider and account for the possibility of
/// partial or repeat writes, the atomicity of persistence operations, and the order of reads and
/// writes among the fields of the change set. BDK comes with support for [SQLite] that handles
/// the details for you and is recommended for many users. If implementing your own persistence,
/// please refer to the documentation for [`WalletPersister`] and [`PersistedWallet`] for more
/// information.
///
/// [`descriptors`]: Self::descriptors
/// [`local_chain`]: Self::local_chain
/// [merged]: bdk_chain::Merge
/// [`network`]: Self::network
/// [`PersistedWallet`]: crate::PersistedWallet
/// [SQLite]: <https://docs.rs/rusqlite/0.31.0/rusqlite/>
/// [`Update`]: crate::Update
/// [`WalletPersister`]: crate::WalletPersister
/// [`Wallet::staged`]: crate::Wallet::staged
/// [`Wallet`]: crate::Wallet
/// [Semantic Versioning]: <https://doc.rust-lang.org/cargo/reference/semver.html>
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ChangeSet<K: Ord> {
    /// The descriptor tracked by each keychain.
    ///
    /// This is written once, as a whole, when the wallet is created, and never changes afterwards.
    /// Like [`network`](Self::network), [`Merge`] keeps the first non-empty value: it neither
    /// adds keychains to it nor changes the descriptor of one it holds.
    pub descriptors: BTreeMap<K, Descriptor<DescriptorPublicKey>>,
    /// Stores the network type of the transaction data.
    pub network: Option<bitcoin::Network>,
    /// Changes to the [`LocalChain`](local_chain::LocalChain).
    pub local_chain: local_chain::ChangeSet,
    /// Changes to [`TxGraph`](tx_graph::TxGraph).
    pub tx_graph: tx_graph::ChangeSet<ConfirmationBlockTime>,
    /// Changes to [`KeychainTxOutIndex`](keychain_txout::KeychainTxOutIndex).
    pub indexer: keychain_txout::ChangeSet,
    /// Changes to locked outpoints.
    #[serde(default)]
    pub locked_outpoints: locked_outpoints::ChangeSet,
}

impl<K: Ord> Default for ChangeSet<K> {
    fn default() -> Self {
        Self {
            descriptors: BTreeMap::new(),
            network: None,
            local_chain: Default::default(),
            tx_graph: Default::default(),
            indexer: Default::default(),
            locked_outpoints: Default::default(),
        }
    }
}

impl<K: Ord> Merge for ChangeSet<K> {
    /// Merge another [`ChangeSet`] into itself.
    fn merge(&mut self, other: Self) {
        // The keychain set is fixed at wallet creation, so it is merged as a single write-once
        // value: first write wins. Merging per keychain would let a later changeset add a
        // keychain, or (with `extend`) swap a descriptor out from under a loaded wallet.
        if self.descriptors.is_empty() {
            self.descriptors = other.descriptors;
        } else {
            debug_assert!(
                other.descriptors.is_empty() || self.descriptors == other.descriptors,
                "descriptors must never change"
            );
        }
        if self.network.is_none() && other.network.is_some() {
            self.network = other.network;
        } else {
            debug_assert!(
                other.network.is_none() || self.network == other.network,
                "network must never change"
            );
        }

        // merge locked outpoints
        self.locked_outpoints.merge(other.locked_outpoints);

        Merge::merge(&mut self.local_chain, other.local_chain);
        Merge::merge(&mut self.tx_graph, other.tx_graph);
        Merge::merge(&mut self.indexer, other.indexer);
    }

    fn is_empty(&self) -> bool {
        self.descriptors.is_empty()
            && self.network.is_none()
            && self.local_chain.is_empty()
            && self.tx_graph.is_empty()
            && self.indexer.is_empty()
            && self.locked_outpoints.is_empty()
    }
}

#[cfg(feature = "rusqlite")]
impl<K> ChangeSet<K>
where
    K: Ord + Clone + chain::rusqlite::ToSql + chain::rusqlite::types::FromSql,
{
    /// Schema name for wallet.
    pub const WALLET_SCHEMA_NAME: &'static str = "bdk_wallet";
    /// Name of table to store wallet descriptors and network.
    pub const WALLET_TABLE_NAME: &'static str = "bdk_wallet";
    /// Name of table to store wallet locked outpoints.
    pub const WALLET_OUTPOINT_LOCK_TABLE_NAME: &'static str = "bdk_wallet_locked_outpoints";

    /// Get v0 sqlite [ChangeSet] schema
    pub fn schema_v0() -> alloc::string::String {
        format!(
            "CREATE TABLE {} ( \
                id INTEGER PRIMARY KEY NOT NULL CHECK (id = 0), \
                descriptor TEXT, \
                change_descriptor TEXT, \
                network TEXT \
                ) STRICT;",
            Self::WALLET_TABLE_NAME,
        )
    }

    /// Get v1 sqlite [`ChangeSet`] schema. Schema v1 adds a table for locked outpoints.
    pub fn schema_v1() -> alloc::string::String {
        format!(
            "CREATE TABLE {} ( \
                txid TEXT NOT NULL, \
                vout INTEGER NOT NULL, \
                PRIMARY KEY(txid, vout) \
                ) STRICT;",
            Self::WALLET_OUTPOINT_LOCK_TABLE_NAME,
        )
    }

    /// Name of table storing one descriptor per keychain.
    pub const WALLET_KEYCHAIN_TABLE_NAME: &'static str = "bdk_wallet_keychain";

    /// Get v2 sqlite [`ChangeSet`] schema.
    ///
    /// Schema v2 replaces the single-row `descriptor` / `change_descriptor` columns with one row
    /// per keychain, so a wallet may track any number of them.
    pub fn schema_v2() -> alloc::string::String {
        format!(
            "CREATE TABLE {} ( \
                keychain TEXT PRIMARY KEY NOT NULL, \
                descriptor TEXT NOT NULL \
                ) STRICT;",
            Self::WALLET_KEYCHAIN_TABLE_NAME,
        )
    }

    /// Initialize sqlite tables for wallet tables.
    pub fn init_sqlite_tables(db_tx: &chain::rusqlite::Transaction) -> chain::rusqlite::Result<()> {
        crate::rusqlite_impl::migrate_schema(
            db_tx,
            Self::WALLET_SCHEMA_NAME,
            &[&Self::schema_v0(), &Self::schema_v1(), &Self::schema_v2()],
        )?;

        bdk_chain::local_chain::ChangeSet::init_sqlite_tables(db_tx)?;
        bdk_chain::tx_graph::ChangeSet::<ConfirmationBlockTime>::init_sqlite_tables(db_tx)?;
        bdk_chain::keychain_txout::ChangeSet::init_sqlite_tables(db_tx)?;

        Ok(())
    }

    /// Recover a [`ChangeSet`] from sqlite database.
    pub fn from_sqlite(db_tx: &chain::rusqlite::Transaction) -> chain::rusqlite::Result<Self> {
        use bitcoin::{OutPoint, Txid};
        use chain::Impl;
        use chain::rusqlite::OptionalExtension;

        let mut changeset = Self::default();

        let mut network_statement =
            db_tx.prepare(&format!("SELECT network FROM {}", Self::WALLET_TABLE_NAME,))?;
        let row = network_statement
            .query_row([], |row| {
                row.get::<_, Option<Impl<bitcoin::Network>>>("network")
            })
            .optional()?;
        if let Some(network) = row.flatten() {
            changeset.network = Some(network.into_inner());
        }

        let mut keychain_statement = db_tx.prepare(&format!(
            "SELECT keychain, descriptor FROM {}",
            Self::WALLET_KEYCHAIN_TABLE_NAME,
        ))?;
        let rows = keychain_statement.query_map([], |row| {
            Ok((
                row.get::<_, K>("keychain")?,
                row.get::<_, Impl<Descriptor<DescriptorPublicKey>>>("descriptor")?,
            ))
        })?;
        for row in rows {
            let (keychain, Impl(descriptor)) = row?;
            changeset.descriptors.insert(keychain, descriptor);
        }

        // Select locked outpoints.
        let mut stmt = db_tx.prepare(&format!(
            "SELECT txid, vout FROM {}",
            Self::WALLET_OUTPOINT_LOCK_TABLE_NAME,
        ))?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, Impl<Txid>>("txid")?,
                row.get::<_, u32>("vout")?,
            ))
        })?;
        let locked_outpoints = &mut changeset.locked_outpoints.outpoints;
        for row in rows {
            let (Impl(txid), vout) = row?;
            let outpoint = OutPoint::new(txid, vout);
            locked_outpoints.insert(outpoint, true);
        }

        changeset.local_chain = local_chain::ChangeSet::from_sqlite(db_tx)?;
        changeset.tx_graph = tx_graph::ChangeSet::<_>::from_sqlite(db_tx)?;
        changeset.indexer = keychain_txout::ChangeSet::from_sqlite(db_tx)?;

        Ok(changeset)
    }

    /// Persist [`ChangeSet`] to sqlite database.
    pub fn persist_to_sqlite(
        &self,
        db_tx: &chain::rusqlite::Transaction,
    ) -> chain::rusqlite::Result<()> {
        use chain::Impl;
        use chain::rusqlite::named_params;

        // The keychain set is fixed at wallet creation, so it is written once, as a whole: if any
        // keychain is already stored, the stored set wins and nothing is added to it.
        let keychains_stored: bool = db_tx.query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM {})",
                Self::WALLET_KEYCHAIN_TABLE_NAME,
            ),
            [],
            |row| row.get(0),
        )?;
        let mut keychain_statement = db_tx.prepare_cached(&format!(
            "INSERT OR IGNORE INTO {}(keychain, descriptor) VALUES(:keychain, :descriptor)",
            Self::WALLET_KEYCHAIN_TABLE_NAME,
        ))?;
        for (keychain, descriptor) in self.descriptors.iter().filter(|_| !keychains_stored) {
            keychain_statement.execute(named_params! {
                ":keychain": keychain,
                ":descriptor": Impl(descriptor.clone()),
            })?;
        }

        let mut network_statement = db_tx.prepare_cached(&format!(
            "INSERT INTO {}(id, network) VALUES(:id, :network) ON CONFLICT(id) DO UPDATE SET network=COALESCE({}.network, :network)",
            Self::WALLET_TABLE_NAME,
            Self::WALLET_TABLE_NAME,
        ))?;
        if let Some(network) = self.network {
            network_statement.execute(named_params! {
                ":id": 0,
                ":network": Impl(network),
            })?;
        }

        // Insert or delete locked outpoints.
        let mut insert_stmt = db_tx.prepare_cached(&format!(
            "INSERT OR IGNORE INTO {}(txid, vout) VALUES(:txid, :vout)",
            Self::WALLET_OUTPOINT_LOCK_TABLE_NAME
        ))?;
        let mut delete_stmt = db_tx.prepare_cached(&format!(
            "DELETE FROM {} WHERE txid=:txid AND vout=:vout",
            Self::WALLET_OUTPOINT_LOCK_TABLE_NAME,
        ))?;
        for (&outpoint, &is_locked) in &self.locked_outpoints.outpoints {
            let bitcoin::OutPoint { txid, vout } = outpoint;
            if is_locked {
                insert_stmt.execute(named_params! {
                    ":txid": Impl(txid),
                    ":vout": vout,
                })?;
            } else {
                delete_stmt.execute(named_params! {
                    ":txid": Impl(txid),
                    ":vout": vout,
                })?;
            }
        }

        self.local_chain.persist_to_sqlite(db_tx)?;
        self.tx_graph.persist_to_sqlite(db_tx)?;
        self.indexer.persist_to_sqlite(db_tx)?;
        Ok(())
    }

    /// Recover descriptors written by schema v0 or v1.
    ///
    /// Those versions stored the wallet's two descriptors as `descriptor` and `change_descriptor`
    /// columns on a single row, rather than one row per keychain in
    /// [`WALLET_KEYCHAIN_TABLE_NAME`](Self::WALLET_KEYCHAIN_TABLE_NAME).
    ///
    /// The legacy columns carry no keychain identifier of their own — the schema encoded it
    /// positionally. They are recovered here by asking `K` to parse the same strings
    /// [`KeychainKind`](crate::KeychainKind) serialises to, `"external"` and `"internal"`. A
    /// keychain type that does not recognise them cannot have written a v0/v1 database in the
    /// first place, so it is left untouched.
    ///
    /// The legacy columns are only read when the v2 table held no keychains. The keychain set is
    /// written once, as a whole, so a database with v2 rows already has its complete set and the
    /// legacy columns are never merged into it.
    pub fn read_legacy_descriptors(
        db_tx: &chain::rusqlite::Transaction,
        changeset: &mut Self,
    ) -> chain::rusqlite::Result<()> {
        use chain::Impl;
        use chain::rusqlite::OptionalExtension;
        use chain::rusqlite::types::ValueRef;

        if !changeset.descriptors.is_empty() {
            return Ok(());
        }

        let mut statement = db_tx.prepare(&format!(
            "SELECT descriptor, change_descriptor FROM {}",
            Self::WALLET_TABLE_NAME,
        ))?;
        let row = statement
            .query_row([], |row| {
                Ok((
                    row.get::<_, Option<Impl<Descriptor<DescriptorPublicKey>>>>("descriptor")?,
                    row.get::<_, Option<Impl<Descriptor<DescriptorPublicKey>>>>(
                        "change_descriptor",
                    )?,
                ))
            })
            .optional()?;

        let Some((descriptor, change_descriptor)) = row else {
            return Ok(());
        };

        for (column, keychain_name) in [(descriptor, "external"), (change_descriptor, "internal")] {
            let Some(Impl(descriptor)) = column else {
                continue;
            };
            // `K` not recognising the legacy name means this database was never written by a
            // wallet using this keychain type. Nothing to migrate.
            let Ok(keychain) = K::column_result(ValueRef::Text(keychain_name.as_bytes())) else {
                continue;
            };
            changeset.descriptors.insert(keychain, descriptor);
        }

        Ok(())
    }
}

impl<K: Ord> From<local_chain::ChangeSet> for ChangeSet<K> {
    fn from(chain: local_chain::ChangeSet) -> Self {
        Self {
            local_chain: chain,
            ..Default::default()
        }
    }
}

impl<K: Ord> From<IndexedTxGraphChangeSet> for ChangeSet<K> {
    fn from(indexed_tx_graph: IndexedTxGraphChangeSet) -> Self {
        Self {
            tx_graph: indexed_tx_graph.tx_graph,
            indexer: indexed_tx_graph.indexer,
            ..Default::default()
        }
    }
}

impl<K: Ord> From<tx_graph::ChangeSet<ConfirmationBlockTime>> for ChangeSet<K> {
    fn from(tx_graph: tx_graph::ChangeSet<ConfirmationBlockTime>) -> Self {
        Self {
            tx_graph,
            ..Default::default()
        }
    }
}

impl<K: Ord> From<keychain_txout::ChangeSet> for ChangeSet<K> {
    fn from(indexer: keychain_txout::ChangeSet) -> Self {
        Self {
            indexer,
            ..Default::default()
        }
    }
}

impl<K: Ord> From<locked_outpoints::ChangeSet> for ChangeSet<K> {
    fn from(locked_outpoints: locked_outpoints::ChangeSet) -> Self {
        Self {
            locked_outpoints,
            ..Default::default()
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod test {
    use super::*;

    fn descriptor(i: usize) -> Descriptor<DescriptorPublicKey> {
        crate::persist_test_utils::DESCRIPTORS[i].parse().unwrap()
    }

    // Tests that merging `ChangeSet`s with write-once fields follows "first write wins" semantics
    //
    // Verifies four scenarios:
    // 1. empty + x => x (initial write accepted)
    // 2. x + empty => x (field is not cleared)
    // 3. x + y => x (a different value is ignored)
    // 4. x + (x plus another keychain) => x (no keychain is added after creation)
    #[cfg(not(debug_assertions))]
    #[test]
    fn merge_first_write_wins() {
        use crate::KeychainKind::{External, Internal};
        use bitcoin::Network;

        let created: BTreeMap<_, _> = [(External, descriptor(0)), (Internal, descriptor(1))].into();
        let created_changeset = || ChangeSet {
            descriptors: created.clone(),
            network: Some(Network::Bitcoin),
            ..ChangeSet::default()
        };

        // Scenario 1: empty + x - first write populates the field
        let mut change_set = ChangeSet::default();
        Merge::merge(&mut change_set, created_changeset());
        assert_eq!(
            change_set.descriptors, created,
            "first merge populates descriptors"
        );
        assert_eq!(change_set.network, Some(Network::Bitcoin));

        // Scenario 2: x + empty - existing field is unchanged
        let mut change_set = created_changeset();
        Merge::merge(&mut change_set, ChangeSet::default());
        assert_eq!(
            change_set.descriptors, created,
            "empty merge must not clear descriptors"
        );
        assert_eq!(change_set.network, Some(Network::Bitcoin));

        // Scenario 3: x + y - a different value is ignored
        let mut change_set = created_changeset();
        Merge::merge(
            &mut change_set,
            ChangeSet {
                descriptors: [(External, descriptor(2)), (Internal, descriptor(3))].into(),
                network: Some(Network::Regtest),
                ..ChangeSet::default()
            },
        );
        assert_eq!(
            change_set.descriptors, created,
            "descriptors must not be rebound"
        );
        assert_eq!(change_set.network, Some(Network::Bitcoin));

        // Scenario 4: a later changeset cannot add a keychain
        let mut change_set = ChangeSet {
            descriptors: [(External, descriptor(0))].into(),
            ..ChangeSet::default()
        };
        Merge::merge(
            &mut change_set,
            ChangeSet {
                descriptors: [(External, descriptor(0)), (Internal, descriptor(1))].into(),
                ..ChangeSet::default()
            },
        );
        assert_eq!(
            change_set.descriptors,
            [(External, descriptor(0))].into(),
            "no keychain may be added after creation"
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "descriptors must never change")]
    fn merge_adding_a_keychain_panics_in_debug() {
        use crate::KeychainKind::{External, Internal};

        let mut change_set = ChangeSet {
            descriptors: [(External, descriptor(0))].into(),
            ..ChangeSet::default()
        };
        Merge::merge(
            &mut change_set,
            ChangeSet {
                descriptors: [(Internal, descriptor(1))].into(),
                ..ChangeSet::default()
            },
        );
    }

    #[cfg(feature = "rusqlite")]
    #[test]
    fn sqlite_never_adds_keychains_after_the_first_write() {
        use crate::KeychainKind::{External, Internal};
        use chain::rusqlite::Connection;

        let mut conn = Connection::open_in_memory().unwrap();
        let db_tx = conn.transaction().unwrap();
        ChangeSet::<crate::KeychainKind>::init_sqlite_tables(&db_tx).unwrap();

        let created: BTreeMap<_, _> = [(External, descriptor(0))].into();
        ChangeSet {
            descriptors: created.clone(),
            ..ChangeSet::default()
        }
        .persist_to_sqlite(&db_tx)
        .unwrap();
        ChangeSet {
            descriptors: [(Internal, descriptor(1))].into(),
            ..ChangeSet::default()
        }
        .persist_to_sqlite(&db_tx)
        .unwrap();

        let loaded = ChangeSet::<crate::KeychainKind>::from_sqlite(&db_tx).unwrap();
        assert_eq!(
            loaded.descriptors, created,
            "the stored keychain set is fixed by the first write"
        );
    }

    #[cfg(feature = "rusqlite")]
    #[test]
    fn reads_descriptors_from_a_legacy_v0_database() {
        use crate::KeychainKind;
        use bitcoin::Network;
        use chain::rusqlite::{Connection, named_params};

        const EXTERNAL: &str = "wpkh([41f2aed0/84h/1h/0h]tpubDDFSdQWw75hk1ewbwnNpPp5DvXFRKt68ioPoyJDY752cNHKkFxPWqkqCyCf4hxrEfpuxh46QisehL3m8Bi6MsAv394QVLopwbtfvryFQNUH/0/*)";
        const INTERNAL: &str = "wpkh([41f2aed0/84h/1h/0h]tpubDDFSdQWw75hk1ewbwnNpPp5DvXFRKt68ioPoyJDY752cNHKkFxPWqkqCyCf4hxrEfpuxh46QisehL3m8Bi6MsAv394QVLopwbtfvryFQNUH/1/*)";

        let mut conn = Connection::open_in_memory().unwrap();
        let db_tx = conn.transaction().unwrap();
        ChangeSet::<KeychainKind>::init_sqlite_tables(&db_tx).unwrap();

        // Simulate a wallet written before schema v2: descriptors live in the columns on the
        // single wallet row, and the per-keychain table is empty.
        let external: Descriptor<DescriptorPublicKey> = EXTERNAL.parse().unwrap();
        let internal: Descriptor<DescriptorPublicKey> = INTERNAL.parse().unwrap();
        db_tx
            .execute(
                &format!(
                    "INSERT INTO {}(id, descriptor, change_descriptor, network) \
                     VALUES(:id, :descriptor, :change_descriptor, :network)",
                    ChangeSet::<KeychainKind>::WALLET_TABLE_NAME
                ),
                named_params! {
                    ":id": 0,
                    ":descriptor": chain::Impl(external.clone()),
                    ":change_descriptor": chain::Impl(internal.clone()),
                    ":network": chain::Impl(Network::Testnet),
                },
            )
            .unwrap();

        let mut changeset = ChangeSet::<KeychainKind>::from_sqlite(&db_tx).unwrap();
        // Nothing in the v2 table yet.
        assert!(changeset.descriptors.is_empty());
        assert_eq!(changeset.network, Some(Network::Testnet));

        ChangeSet::<KeychainKind>::read_legacy_descriptors(&db_tx, &mut changeset).unwrap();

        assert_eq!(
            changeset.descriptors.get(&KeychainKind::External),
            Some(&external),
            "legacy `descriptor` column must map to the external keychain"
        );
        assert_eq!(
            changeset.descriptors.get(&KeychainKind::Internal),
            Some(&internal),
            "legacy `change_descriptor` column must map to the internal keychain"
        );
    }

    #[cfg(feature = "rusqlite")]
    #[test]
    fn legacy_columns_are_ignored_once_v2_holds_keychains() {
        use crate::KeychainKind;
        use chain::rusqlite::{Connection, named_params};

        const V2_DESC: &str = "wpkh([41f2aed0/84h/1h/0h]tpubDDFSdQWw75hk1ewbwnNpPp5DvXFRKt68ioPoyJDY752cNHKkFxPWqkqCyCf4hxrEfpuxh46QisehL3m8Bi6MsAv394QVLopwbtfvryFQNUH/0/*)";
        const LEGACY_DESC: &str = "wpkh([41f2aed0/84h/1h/0h]tpubDDFSdQWw75hk1ewbwnNpPp5DvXFRKt68ioPoyJDY752cNHKkFxPWqkqCyCf4hxrEfpuxh46QisehL3m8Bi6MsAv394QVLopwbtfvryFQNUH/1/*)";

        let mut conn = Connection::open_in_memory().unwrap();
        let db_tx = conn.transaction().unwrap();
        ChangeSet::<KeychainKind>::init_sqlite_tables(&db_tx).unwrap();

        let v2: Descriptor<DescriptorPublicKey> = V2_DESC.parse().unwrap();
        let legacy: Descriptor<DescriptorPublicKey> = LEGACY_DESC.parse().unwrap();

        // Stale legacy columns alongside an authoritative v2 row: one for the same keychain, and
        // one for a keychain the v2 set does not hold.
        db_tx
            .execute(
                &format!(
                    "INSERT INTO {}(id, descriptor, change_descriptor) \
                     VALUES(:id, :descriptor, :change_descriptor)",
                    ChangeSet::<KeychainKind>::WALLET_TABLE_NAME
                ),
                named_params! {
                    ":id": 0,
                    ":descriptor": chain::Impl(legacy.clone()),
                    ":change_descriptor": chain::Impl(legacy),
                },
            )
            .unwrap();

        let mut changeset = ChangeSet::<KeychainKind>::default();
        changeset
            .descriptors
            .insert(KeychainKind::External, v2.clone());

        ChangeSet::<KeychainKind>::read_legacy_descriptors(&db_tx, &mut changeset).unwrap();

        assert_eq!(
            changeset.descriptors.get(&KeychainKind::External),
            Some(&v2),
            "schema v2 is authoritative; a legacy column must not overwrite it"
        );
        assert_eq!(
            changeset.descriptors.get(&KeychainKind::Internal),
            None,
            "a legacy column must not add a keychain to a v2 keychain set"
        );
    }

    /// A keychain type that has nothing to do with `external`/`internal`.
    #[cfg(feature = "rusqlite")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Account {
        Savings,
        Spending,
    }

    #[cfg(feature = "rusqlite")]
    impl chain::rusqlite::ToSql for Account {
        fn to_sql(&self) -> chain::rusqlite::Result<chain::rusqlite::types::ToSqlOutput<'_>> {
            Ok(match self {
                Account::Savings => "savings".into(),
                Account::Spending => "spending".into(),
            })
        }
    }

    #[cfg(feature = "rusqlite")]
    impl chain::rusqlite::types::FromSql for Account {
        fn column_result(
            value: chain::rusqlite::types::ValueRef<'_>,
        ) -> chain::rusqlite::types::FromSqlResult<Self> {
            match value.as_str()? {
                "savings" => Ok(Account::Savings),
                "spending" => Ok(Account::Spending),
                other => Err(chain::rusqlite::types::FromSqlError::Other(
                    alloc::boxed::Box::new(crate::types::UnknownKeychain(
                        alloc::string::String::from(other),
                    )),
                )),
            }
        }
    }

    #[cfg(feature = "rusqlite")]
    #[test]
    fn descriptors_round_trip_through_sqlite_for_a_custom_keychain() {
        use bitcoin::Network;
        use chain::rusqlite::Connection;

        const SAVINGS: &str = "wpkh([41f2aed0/84h/1h/0h]tpubDDFSdQWw75hk1ewbwnNpPp5DvXFRKt68ioPoyJDY752cNHKkFxPWqkqCyCf4hxrEfpuxh46QisehL3m8Bi6MsAv394QVLopwbtfvryFQNUH/0/*)";
        const SPENDING: &str = "wpkh([41f2aed0/84h/1h/0h]tpubDDFSdQWw75hk1ewbwnNpPp5DvXFRKt68ioPoyJDY752cNHKkFxPWqkqCyCf4hxrEfpuxh46QisehL3m8Bi6MsAv394QVLopwbtfvryFQNUH/1/*)";

        let mut changeset = ChangeSet::<Account> {
            network: Some(Network::Testnet),
            ..Default::default()
        };
        changeset
            .descriptors
            .insert(Account::Savings, SAVINGS.parse().unwrap());
        changeset
            .descriptors
            .insert(Account::Spending, SPENDING.parse().unwrap());

        let mut conn = Connection::open_in_memory().unwrap();
        let db_tx = conn.transaction().unwrap();
        ChangeSet::<Account>::init_sqlite_tables(&db_tx).unwrap();
        changeset.persist_to_sqlite(&db_tx).unwrap();
        let read_back = ChangeSet::<Account>::from_sqlite(&db_tx).unwrap();
        db_tx.commit().unwrap();

        assert_eq!(
            read_back.descriptors, changeset.descriptors,
            "a custom keychain type must survive the sqlite round-trip"
        );
        assert_eq!(read_back.network, Some(Network::Testnet));
    }

    #[cfg(feature = "rusqlite")]
    #[test]
    fn legacy_read_is_a_no_op_for_a_keychain_type_that_never_wrote_one() {
        use bitcoin::Network;
        use chain::rusqlite::{Connection, named_params};

        const EXTERNAL: &str = "wpkh([41f2aed0/84h/1h/0h]tpubDDFSdQWw75hk1ewbwnNpPp5DvXFRKt68ioPoyJDY752cNHKkFxPWqkqCyCf4hxrEfpuxh46QisehL3m8Bi6MsAv394QVLopwbtfvryFQNUH/0/*)";

        let mut conn = Connection::open_in_memory().unwrap();
        let db_tx = conn.transaction().unwrap();
        ChangeSet::<Account>::init_sqlite_tables(&db_tx).unwrap();

        // A v0/v1-shaped row, whose descriptors are keyed positionally as external/internal.
        let external: Descriptor<DescriptorPublicKey> = EXTERNAL.parse().unwrap();
        db_tx
            .execute(
                &format!(
                    "INSERT INTO {}(id, descriptor, network) VALUES(:id, :descriptor, :network)",
                    ChangeSet::<Account>::WALLET_TABLE_NAME
                ),
                named_params! {
                    ":id": 0,
                    ":descriptor": chain::Impl(external),
                    ":network": chain::Impl(Network::Testnet),
                },
            )
            .unwrap();

        // `Account` cannot represent "external", so there is nothing to recover — and crucially
        // this must not be an error, since such a database was never written by this wallet.
        let mut changeset = ChangeSet::<Account>::default();
        ChangeSet::<Account>::read_legacy_descriptors(&db_tx, &mut changeset).unwrap();

        assert!(
            changeset.descriptors.is_empty(),
            "legacy descriptors must not be forced onto an unrelated keychain type"
        );
    }
}
