//! A connector whose chain head stopped moving must say so.
//!
//! Blokli pushes only the events that matter to the node, so a silent subscription proves nothing
//! about the chain. The connector reads the indexed head itself and reports itself degraded while
//! the head stays at one block.

// This integration test requires the `testing` feature.
#![cfg(feature = "testing")]

use std::time::Duration;

use hex_literal::hex;
use hopr_api::{
    ComponentState,
    node::ComponentStatusReporter,
    types::{
        crypto::prelude::{ChainKeypair, Keypair, OffchainKeypair},
        internal::prelude::{AccountEntry, AccountType},
        primitive::prelude::{Address, BytesRepresentable, HoprBalance, XDaiBalance},
    },
};
use hopr_chain_connector::{
    BlockchainConnectorConfig, HeadStallConfig, HoprBlockchainConnector, create_trustless_hopr_blokli_connector,
    testing::{BlokliTestClient, BlokliTestStateBuilder, FullStateEmulator},
};

/// The shortest stall time the connector accepts.
const STALL_AFTER: Duration = Duration::from_secs(1);
const POLL_INTERVAL: Duration = Duration::from_millis(100);

struct Chain {
    client: BlokliTestClient<FullStateEmulator>,
    me: ChainKeypair,
    module: Address,
}

fn chain() -> anyhow::Result<Chain> {
    let me = ChainKeypair::from_secret(&hex!(
        "c14b8faa0a9b8a5fa4453664996f23a7e7de606d42297d723fc4a794f375e260"
    ))?;
    let account = AccountEntry {
        public_key: *OffchainKeypair::random().public(),
        chain_addr: me.public().to_address(),
        entry_type: AccountType::NotAnnounced,
        safe_address: Some(Address::new(&[1u8; Address::SIZE])),
        key_id: 1.into(),
    };
    let module = Address::new(&[0x11u8; Address::SIZE]);
    let client = BlokliTestStateBuilder::default()
        .with_accounts([(account, HoprBalance::new_base(1000), XDaiBalance::new_base(1))])
        .with_hopr_network_chain_info("piz-palu-staging")
        .build_dynamic_client(module);
    Ok(Chain { client, me, module })
}

async fn connected(
    chain: &Chain,
) -> anyhow::Result<HoprBlockchainConnector<BlokliTestClient<FullStateEmulator>, impl Sized, impl Sized, impl Sized>> {
    let contracts = hopr_api::types::chain::contract_addresses_for_network("piz-palu-staging")
        .expect("network contracts")
        .1;
    let cfg = BlockchainConnectorConfig {
        head_stall: HeadStallConfig {
            poll_interval: POLL_INTERVAL,
            stall_after: Some(STALL_AFTER),
        },
        ..Default::default()
    };
    let mut connector =
        create_trustless_hopr_blokli_connector(&chain.me, cfg, chain.client.clone(), chain.module, contracts)?;
    connector.connect().await?;
    Ok(connector)
}

/// Moves the head of the simulated chain forward until the guard is dropped.
struct Mining(tokio::task::JoinHandle<()>);

impl Mining {
    fn start(client: &BlokliTestClient<FullStateEmulator>) -> Self {
        let client = client.clone();
        Self(tokio::spawn(async move {
            loop {
                client.hidden_state_update(|state| state.chain_info.block_number += 1);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }))
    }
}

impl Drop for Mining {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Subscriptions stay up but no block arrives: the connector must not stay `Ready`.
#[tokio::test]
async fn connector_should_report_degraded_when_the_head_stops_advancing() -> anyhow::Result<()> {
    let chain = chain()?;
    let connector = connected(&chain).await?;
    anyhow::ensure!(
        connector.component_status().is_ready(),
        "a freshly connected connector must be ready, got {}",
        connector.component_status()
    );

    tokio::time::sleep(STALL_AFTER + 3 * POLL_INTERVAL).await;

    let status = connector.component_status();
    assert!(
        status.is_degraded(),
        "the head did not move for longer than the stall time, so the chain must be degraded, got {status}"
    );
    assert!(
        status.to_string().contains("stuck at block"),
        "the fixture's head answers but never advances, so the reason must say it is stuck, not merely \
         unreadable (both mention \"head\"), got {status}"
    );
    assert_eq!(connector.component_state(), ComponentState::Degraded);
    Ok(())
}

#[tokio::test]
async fn connector_should_recover_when_the_head_advances_again() -> anyhow::Result<()> {
    let chain = chain()?;
    let connector = connected(&chain).await?;
    tokio::time::sleep(STALL_AFTER + 3 * POLL_INTERVAL).await;
    anyhow::ensure!(
        connector.component_status().is_degraded(),
        "the stalled head must degrade the chain, got {}",
        connector.component_status()
    );
    anyhow::ensure!(connector.component_state() == ComponentState::Degraded);

    let _mining = Mining::start(&chain.client);
    tokio::time::sleep(3 * POLL_INTERVAL).await;

    assert!(
        connector.component_status().is_ready(),
        "a head that advances again clears the report, got {}",
        connector.component_status()
    );
    assert_eq!(connector.component_state(), ComponentState::Running);
    Ok(())
}

#[tokio::test]
async fn connector_should_stay_ready_while_the_head_keeps_advancing() -> anyhow::Result<()> {
    let chain = chain()?;
    let connector = connected(&chain).await?;

    let _mining = Mining::start(&chain.client);
    tokio::time::sleep(2 * STALL_AFTER).await;

    assert!(
        connector.component_status().is_ready(),
        "the head moves, so the chain is healthy, got {}",
        connector.component_status()
    );
    Ok(())
}

/// A test fixture whose simulated chain never advances its own block number must not be degraded
/// just because this check is on; disabling it must keep the connector ready regardless.
#[tokio::test]
async fn connector_should_stay_ready_with_a_stuck_head_when_head_stall_is_disabled() -> anyhow::Result<()> {
    let chain = chain()?;
    let contracts = hopr_api::types::chain::contract_addresses_for_network("piz-palu-staging")
        .expect("network contracts")
        .1;
    let cfg = BlockchainConnectorConfig {
        head_stall: HeadStallConfig {
            poll_interval: POLL_INTERVAL,
            stall_after: None,
        },
        ..Default::default()
    };
    let mut connector =
        create_trustless_hopr_blokli_connector(&chain.me, cfg, chain.client.clone(), chain.module, contracts)?;
    connector.connect().await?;

    tokio::time::sleep(STALL_AFTER + 3 * POLL_INTERVAL).await;

    assert!(
        connector.component_status().is_ready(),
        "a head stuck at one block must not be reported while the check is disabled, got {}",
        connector.component_status()
    );
    Ok(())
}
