//! A connector whose writes are no longer confirmed must say so.
//!
//! Blokli can keep answering reads and subscriptions while every transaction it accepted stays
//! untracked, so that the connector's tracking calls time out one after another. Nothing in the
//! subscriptions shows it. The connector is the only component that sees it, and callers such as the
//! channel-lifecycle strategy decide whether to keep spending on the chain's reported status.

// This integration test requires the `testing` feature.
#![cfg(feature = "testing")]

use std::time::Duration;

use blokli_client::{
    api::types::TransactionStatus,
    errors::{ErrorKind, TrackingErrorKind},
};
use hex_literal::hex;
use hopr_api::{
    ComponentState,
    chain::{ChainReceipt, ChainWriteChannelOperations},
    node::ComponentStatusReporter,
    types::{
        crypto::prelude::{ChainKeypair, Keypair, OffchainKeypair},
        internal::prelude::{AccountEntry, AccountType},
        primitive::prelude::{Address, BytesRepresentable, HoprBalance, XDaiBalance},
    },
};
use hopr_chain_connector::{
    BlockchainConnectorConfig, HeadStallConfig, WriteStallConfig, create_trustless_hopr_blokli_connector,
    errors::ConnectorError,
    testing::{BlokliTestClient, BlokliTestStateBuilder, FullStateEmulator},
};

const PEERS: usize = 8;

/// How long a simulated tracking call waits before it reads the transaction's status.
///
/// Wide against [`Silence`]'s own flip interval (5 ms, a 60x margin), the same way the head-stall
/// tests keep a 200-300 ms margin around their poll interval: a busy runner must not let a write
/// confirm before `Silence` gets a chance to flip its status to timed out.
const TRACKING_DELAY: Duration = Duration::from_millis(300);

struct Chain {
    client: BlokliTestClient<FullStateEmulator>,
    peers: Vec<Address>,
    me: ChainKeypair,
    module: Address,
}

/// A chain simulator where the node and [`PEERS`] other accounts exist, and writes confirm.
fn chain() -> anyhow::Result<Chain> {
    let me = ChainKeypair::from_secret(&hex!(
        "c14b8faa0a9b8a5fa4453664996f23a7e7de606d42297d723fc4a794f375e260"
    ))?;
    let account = |keys: &ChainKeypair, safe: u8, id: u32| AccountEntry {
        public_key: *OffchainKeypair::random().public(),
        chain_addr: keys.public().to_address(),
        entry_type: AccountType::NotAnnounced,
        safe_address: Some(Address::new(&[safe; Address::SIZE])),
        key_id: id.into(),
    };
    let peer_keys: Vec<ChainKeypair> = (0..PEERS).map(|_| ChainKeypair::random()).collect();

    let mut accounts = vec![(
        account(&me, 1, 1),
        HoprBalance::new_base(1000),
        XDaiBalance::new_base(1),
    )];
    accounts.extend(peer_keys.iter().enumerate().map(|(i, keys)| {
        (
            account(keys, 2 + i as u8, 2 + i as u32),
            HoprBalance::new_base(100),
            XDaiBalance::new_base(1),
        )
    }));

    let module = Address::new(&[0x11u8; Address::SIZE]);
    let client = BlokliTestStateBuilder::default()
        .with_accounts(accounts)
        .with_hopr_network_chain_info("piz-palu-staging")
        .build_dynamic_client(module)
        .with_tx_simulation_delay(TRACKING_DELAY);

    Ok(Chain {
        client,
        peers: peer_keys.iter().map(|keys| keys.public().to_address()).collect(),
        me,
        module,
    })
}

/// Makes every transaction Blokli accepted stay unconfirmed: tracking it times out, as it does when Blokli's
/// tracking stalls, while reads and subscriptions keep working. Dropping the guard lets writes confirm again.
struct Silence(tokio::task::JoinHandle<()>);

impl Silence {
    fn start(client: &BlokliTestClient<FullStateEmulator>) -> Self {
        let client = client.clone();
        Self(tokio::spawn(async move {
            loop {
                client.hidden_state_update(|state| {
                    state
                        .active_txs
                        .values_mut()
                        .for_each(|tx| tx.status = TransactionStatus::Timeout);
                });
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }))
    }
}

impl Drop for Silence {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Opens a channel to `peer` and waits for the write to resolve either way.
///
/// Returns the typed result rather than collapsing every failure to a bare `bool`: a write held
/// back by the write-health gate before it ever reaches tracking and a genuine tracking timeout are
/// both failures, but they are not the same failure, and a test asserting one must not silently
/// accept the other instead.
async fn open_and_wait<C>(connector: &C, peer: &Address) -> Result<ChainReceipt, C::Error>
where
    C: ChainWriteChannelOperations,
{
    connector.open_channel(peer, 10.into()).await?.await
}

/// Whether `outcome` is specifically a tracking timeout, as opposed to any other failure
/// (`SubmissionFailed` also increments the write-health streak, so it must not be mistaken for one;
/// an admission-gate error must not either).
fn is_tracking_timeout(outcome: &Result<ChainReceipt, ConnectorError>) -> bool {
    matches!(
        outcome,
        Err(ConnectorError::ClientError(client_error))
            if matches!(client_error.kind(), ErrorKind::TrackingError(TrackingErrorKind::Timeout))
    )
}

/// Whether `outcome` is specifically the write-health gate's admission error.
fn is_gate_error<T>(outcome: &Result<T, ConnectorError>) -> bool {
    matches!(outcome, Err(ConnectorError::InvalidState(_)))
}

/// Blokli stops tracking the writes of a node that is otherwise healthy. After several writes in a row
/// that timed out, the connector's status must not stay `Ready`.
#[tokio::test]
async fn connector_should_report_degraded_when_writes_keep_timing_out() -> anyhow::Result<()> {
    let chain = chain()?;
    let contracts = hopr_api::types::chain::contract_addresses_for_network("piz-palu-staging")
        .expect("network contracts")
        .1;
    let mut connector = create_trustless_hopr_blokli_connector(
        &chain.me,
        BlockchainConnectorConfig::default(),
        chain.client.clone(),
        chain.module,
        contracts,
    )?;
    connector.connect().await?;
    anyhow::ensure!(
        connector.component_status().is_ready(),
        "a freshly connected connector must be ready, got {}",
        connector.component_status()
    );

    let _silence = Silence::start(&chain.client);
    let mut peers = chain.peers.iter();
    // The default threshold is three: each of these must be a genuine tracking timeout, admitted
    // normally and failing only once its own tracking gives up, not held back by the gate, which
    // only starts refusing writes once the connector is already degraded.
    for peer in peers.by_ref().take(3) {
        let outcome = open_and_wait(&connector, peer).await;
        anyhow::ensure!(
            is_tracking_timeout(&outcome),
            "must be a genuine tracking timeout, not an admission gate error or any other tracking \
             failure, got {outcome:?}"
        );
    }

    assert!(
        connector.component_status().is_degraded(),
        "three writes in a row timed out while reads kept working, so the chain must be reported as degraded, got {}",
        connector.component_status()
    );

    // A write attempted while already degraded is a different failure: held back by the gate
    // before it ever reaches tracking, not a new timeout.
    let gated = open_and_wait(&connector, peers.next().expect("a peer")).await;
    assert!(
        is_gate_error(&gated),
        "a write attempted while already degraded must be held back by the gate, got {gated:?}"
    );
    Ok(())
}

/// A stalled write path ends on its own after the hold, so that a caller that stopped writing can send the write
/// that probes it, and a write that gets an answer clears the count: later timeouts start from zero again.
#[tokio::test]
async fn connector_should_recover_when_a_write_gets_an_answer_after_the_hold() -> anyhow::Result<()> {
    // The shortest hold the connector accepts.
    const HOLD: Duration = Duration::from_secs(1);

    let chain = chain()?;
    let contracts = hopr_api::types::chain::contract_addresses_for_network("piz-palu-staging")
        .expect("network contracts")
        .1;
    let cfg = BlockchainConnectorConfig {
        write_stall: WriteStallConfig {
            threshold: 3,
            hold: HOLD,
        },
        ..Default::default()
    };
    let mut connector =
        create_trustless_hopr_blokli_connector(&chain.me, cfg, chain.client.clone(), chain.module, contracts)?;
    connector.connect().await?;
    let mut peers = chain.peers.iter();

    let silence = Silence::start(&chain.client);
    for peer in peers.by_ref().take(3) {
        let _ = open_and_wait(&connector, peer).await;
    }
    anyhow::ensure!(
        connector.component_status().is_degraded(),
        "three timed out writes must degrade the chain, got {}",
        connector.component_status()
    );
    assert_eq!(connector.component_state(), ComponentState::Degraded);

    drop(silence);
    tokio::time::sleep(HOLD + Duration::from_millis(100)).await;
    assert!(
        connector.component_status().is_ready(),
        "the report must end after the hold, got {}",
        connector.component_status()
    );
    assert_eq!(connector.component_state(), ComponentState::Running);

    let probe = peers.next().expect("a peer");
    assert!(
        open_and_wait(&connector, probe).await.is_ok(),
        "the chain answers again, so the probe write must confirm"
    );

    let _silence = Silence::start(&chain.client);
    for peer in peers.by_ref().take(2) {
        let _ = open_and_wait(&connector, peer).await;
    }
    assert!(
        connector.component_status().is_ready(),
        "an answered write clears the count, so two timeouts are below the threshold again, got {}",
        connector.component_status()
    );
    Ok(())
}

/// Once the hold ends, two writes racing for the probe must not both go out: exactly one is
/// admitted, the other is held back and stays retryable.
#[tokio::test]
async fn connector_should_admit_only_one_of_two_writes_racing_for_the_probe() -> anyhow::Result<()> {
    const HOLD: Duration = Duration::from_secs(1);

    let chain = chain()?;
    let contracts = hopr_api::types::chain::contract_addresses_for_network("piz-palu-staging")
        .expect("network contracts")
        .1;
    let cfg = BlockchainConnectorConfig {
        write_stall: WriteStallConfig {
            threshold: 1,
            hold: HOLD,
        },
        ..Default::default()
    };
    let mut connector =
        create_trustless_hopr_blokli_connector(&chain.me, cfg, chain.client.clone(), chain.module, contracts)?;
    connector.connect().await?;
    let mut peers = chain.peers.iter();

    let silence = Silence::start(&chain.client);
    let _ = open_and_wait(&connector, peers.next().expect("a peer")).await;
    drop(silence);
    anyhow::ensure!(
        connector.component_status().is_degraded(),
        "one timed out write must degrade the chain at this threshold, got {}",
        connector.component_status()
    );
    tokio::time::sleep(HOLD + Duration::from_millis(100)).await;
    anyhow::ensure!(
        connector.component_status().is_ready(),
        "the report must end after the hold, got {}",
        connector.component_status()
    );

    let (probe_a, probe_b) = (peers.next().expect("a peer"), peers.next().expect("a peer"));
    let (a, b) = tokio::join!(
        connector.open_channel(probe_a, 10.into()),
        connector.open_channel(probe_b, 10.into())
    );

    let outcomes = [a, b];
    assert_eq!(
        1,
        outcomes.iter().filter(|r| r.is_ok()).count(),
        "exactly one of the two must be admitted as the probe"
    );
    assert_eq!(
        1,
        outcomes.iter().filter(|r| is_gate_error(r)).count(),
        "the other must be held back specifically by the gate while that probe is outstanding"
    );
    for receipt in outcomes.into_iter().flatten() {
        assert!(
            receipt.await.is_ok(),
            "the admitted probe must confirm, since the chain answers again"
        );
    }
    Ok(())
}

/// Fewer timeouts than the threshold are noise, not a stall.
#[tokio::test]
async fn connector_should_stay_ready_below_the_stall_threshold() -> anyhow::Result<()> {
    let chain = chain()?;
    let contracts = hopr_api::types::chain::contract_addresses_for_network("piz-palu-staging")
        .expect("network contracts")
        .1;
    let mut connector = create_trustless_hopr_blokli_connector(
        &chain.me,
        BlockchainConnectorConfig::default(),
        chain.client.clone(),
        chain.module,
        contracts,
    )?;
    connector.connect().await?;

    let _silence = Silence::start(&chain.client);
    for peer in chain.peers.iter().take(2) {
        let _ = open_and_wait(&connector, peer).await;
    }

    assert!(
        connector.component_status().is_ready(),
        "two timeouts are below the default threshold of three, got {}",
        connector.component_status()
    );
    Ok(())
}

/// While blocks keep arriving, the report names the writes. Once the head stalls as well, the stalled head is the
/// reason given, because a chain that does not move explains why its writes are not confirmed.
#[tokio::test]
async fn connector_should_name_the_writes_while_the_head_advances_and_the_head_once_it_stalls() -> anyhow::Result<()> {
    let chain = chain()?;
    let contracts = hopr_api::types::chain::contract_addresses_for_network("piz-palu-staging")
        .expect("network contracts")
        .1;
    let cfg = BlockchainConnectorConfig {
        head_stall: HeadStallConfig {
            poll_interval: Duration::from_millis(100),
            stall_after: Some(Duration::from_secs(1)),
        },
        ..Default::default()
    };
    let mut connector =
        create_trustless_hopr_blokli_connector(&chain.me, cfg, chain.client.clone(), chain.module, contracts)?;
    connector.connect().await?;

    let mining = {
        let client = chain.client.clone();
        tokio::spawn(async move {
            loop {
                client.hidden_state_update(|state| state.chain_info.block_number += 1);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
    };
    let _silence = Silence::start(&chain.client);
    for peer in chain.peers.iter().take(3) {
        let _ = open_and_wait(&connector, peer).await;
    }
    let status = connector.component_status().to_string();
    anyhow::ensure!(
        status.contains("writes"),
        "blocks keep arriving, so the writes must be named, got {status}"
    );

    mining.abort();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let status = connector.component_status().to_string();
    assert!(
        status.contains("head"),
        "the head stalled as well, so it must be named, got {status}"
    );
    Ok(())
}
