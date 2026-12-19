use std::{
    cmp::Ordering,
    str::FromStr,
    sync::atomic::{AtomicU32, Ordering as AtomicOrdering},
    time::Duration,
};

use blokli_client::{
    BlokliClientError, SubscriptionHealth, SubscriptionHealthHandle, SubscriptionStatus,
    api::{BlokliQueryClient, BlokliSubscriptionClient, BlokliTransactionClient},
};
use futures::{FutureExt, StreamExt, TryFutureExt, TryStreamExt};
use futures_concurrency::stream::Merge;
use futures_time::future::FutureExt as FuturesTimeExt;
use hopr_api::{
    chain::{ChainPathResolver, ChainReceipt, HoprKeyIdent, ServiceSelector},
    types::{chain::prelude::*, crypto::prelude::*, internal::prelude::*, primitive::prelude::*},
};
use hopr_utils::runtime::AbortHandle;
use petgraph::prelude::DiGraphMap;

use crate::{
    HoprBlockchainReader,
    backend::Backend,
    connector::{
        head_health::{HeadHealth, HeadStall},
        keys::HoprKeyMapper,
        sequencer::TransactionSequencer,
        services::{
            ReplayedServiceTypes, ReplayedServices, ServiceEvent, service_registry_config_to_events,
            service_type_update_to_event, service_update_to_event,
        },
        values::CHAIN_INFO_CACHE_KEY,
        write_health::WriteHealth,
    },
    errors::ConnectorError,
    metrics::{PHASE_TRACK, record_tx_outcome},
    utils::{
        OpenChannelCounter, ParsedChainInfo, event_for_first_seen_channel, model_to_account_entry,
        model_to_service_registry_config, model_to_ticket_params, process_channel_changes_into_events,
    },
};

mod accounts;
mod cache;
#[cfg(test)]
mod channel_cache_race_tests;
mod channels;
mod events;
mod graph_stream;
mod head_health;
mod keys;
mod reconcile;
mod safe;
mod sequencer;
#[cfg(test)]
pub(crate) mod service_fixtures;
mod services;
#[cfg(feature = "serde")]
pub(crate) mod state_reads;
mod tickets;
mod values;
mod write_health;

pub use head_health::HeadStallConfig;
pub use write_health::WriteStallConfig;

type EventsChannel = (
    async_broadcast::Sender<ChainEvent>,
    async_broadcast::InactiveReceiver<ChainEvent>,
);

const MIN_CONNECTION_TIMEOUT: Duration = Duration::from_millis(100);
/// Budget of the service registry pre-read, as a share of the connection sync timeout.
///
/// The read is auxiliary: it only decides whether the subscription replay is suppressed. It runs
/// before the graph sync starts and is not counted against the sync timeout, so it can never
/// spend the time the channel graph needs to sync.
const REGISTRY_READ_BUDGET_DIVISOR: u32 = 4;
const MIN_TX_CONFIRM_TIMEOUT: Duration = Duration::from_secs(1);
/// Multiplier of finality x block time for the confirmation wait. Alone it is only 20 s at finality 1 on Gnosis.
const TX_TIMEOUT_MULTIPLIER: u32 = 4;
/// Lower bound of the confirmation wait at any finality. Must exceed Blokli's unmined timeout (45 s) with margin.
const MIN_TX_TIMEOUT: Duration = Duration::from_secs(60);
/// Must exceed Blokli's unmined transaction timeout (45 s by default) with margin.
const NONCE_GAP_TOLERANCE: Duration = Duration::from_mins(2);
const DEFAULT_SYNC_TOLERANCE_PCT: usize = 90;
const CHANNEL_CUSTOM_TIMEMOUT_MULTIPLIER: u32 = 4;
const TICKET_CUSTOM_TIMEOUT_MULTIPLIER: u32 = 4;

/// How often the health of the chain subscriptions is checked.
const SUBSCRIPTION_HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// How often the node's own channels are reconciled against Blokli, after the one right when the connection is ready.
///
/// A pass costs two channel queries (plus an account lookup for each unknown endpoint). Every few minutes bounds how
/// long a channel missed by the subscription stays wrong, while the load stays negligible next to the subscriptions.
const CHANNEL_RECONCILE_INTERVAL: Duration = Duration::from_mins(5);

/// Name of the graph subscription in the list of subscription health handles.
const GRAPH_SUBSCRIPTION: &str = "graph";

/// How often the chain state gauges are refreshed. Independent of the state dump interval.
#[cfg(feature = "telemetry")]
const CHAIN_GAUGE_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// Time a transaction waits for its confirmation: `multiplier` times the finality in block times, but never less than
/// `floor`.
///
/// The floor keeps the wait above Blokli's unmined timeout when the finality is low, so Blokli's diagnosis of an
/// unmined transaction reaches the connector before it gives up.
fn tx_confirm_timeout(multiplier: u32, finality: u32, expected_block_time: Duration, floor: Duration) -> Duration {
    (multiplier.max(1) * finality * expected_block_time)
        .max(floor)
        .max(MIN_TX_CONFIRM_TIMEOUT)
}

/// Whether a subscription has stopped working for long enough to affect the chain health.
///
/// Short outages ([`Degraded`](SubscriptionStatus::Degraded)) do not count: blokli-client reconnects on its own and
/// reports a [`Stalled`](SubscriptionStatus::Stalled) subscription once an outage has lasted its stall threshold.
#[inline]
fn subscription_is_failing(health: &SubscriptionHealth) -> bool {
    matches!(
        health.status,
        SubscriptionStatus::Stalled | SubscriptionStatus::Rejected | SubscriptionStatus::Ended(_)
    )
}

/// Chooses the subscription state without overwriting a connection failure or a dropped connector.
fn chain_health_after_check(current: ChainHealthState, any_failing: bool, any_ended: bool) -> Option<ChainHealthState> {
    let next = match current {
        ChainHealthState::Connecting if any_ended => ChainHealthState::SubscriptionEnded,
        ChainHealthState::Ready | ChainHealthState::SubscriptionDegraded => {
            if any_ended {
                ChainHealthState::SubscriptionEnded
            } else if any_failing {
                ChainHealthState::SubscriptionDegraded
            } else {
                ChainHealthState::Ready
            }
        }
        _ => return None,
    };
    (next != current).then_some(next)
}

fn set_subscription_health(health: &AtomicChainHealthState, any_failing: bool, any_ended: bool) {
    // Retry if connect() concurrently changes Connecting to Ready.
    let mut current = health.load(AtomicOrdering::Relaxed);
    while let Some(next) = chain_health_after_check(current, any_failing, any_ended) {
        match health.compare_exchange(current, next, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed) {
            Ok(_) => break,
            Err(actual) => current = actual,
        }
    }
}

/// Logs each subscription's transitions independently of the aggregate chain state.
fn observe_subscription_health(
    subscription: impl std::fmt::Display,
    current: &SubscriptionHealth,
    previous: &mut Option<SubscriptionStatus>,
) {
    if previous.as_ref() == Some(&current.status) {
        return;
    }
    if subscription_is_failing(current) {
        tracing::warn!(
            %subscription,
            status = ?current.status,
            last_problem = ?current.last_problem,
            "chain subscription not working"
        );
    } else if previous
        .as_ref()
        .is_some_and(|status| matches!(status, SubscriptionStatus::Stalled | SubscriptionStatus::Rejected))
    {
        tracing::info!(%subscription, status = ?current.status, "chain subscription recovering");
    }
    *previous = Some(current.status.clone());
}

fn update_chain_health(
    health: &AtomicChainHealthState,
    subscriptions: &[SubscriptionHealthHandle],
    previous: &mut [Option<SubscriptionStatus>],
) {
    update_chain_health_from_snapshots(
        health,
        subscriptions.iter().map(|handle| (handle.subscription(), handle.get())),
        previous,
    );
}

/// Reduces one health snapshot per feed, keeping logging independent of aggregate state changes.
fn update_chain_health_from_snapshots<N: std::fmt::Display>(
    health: &AtomicChainHealthState,
    subscriptions: impl IntoIterator<Item = (N, SubscriptionHealth)>,
    previous: &mut [Option<SubscriptionStatus>],
) {
    let mut any_failing = false;
    let mut any_ended = false;
    for ((subscription, current), previous) in subscriptions.into_iter().zip(previous) {
        observe_subscription_health(subscription, &current, previous);
        any_failing |= subscription_is_failing(&current);
        any_ended |= matches!(current.status, SubscriptionStatus::Ended(_));
    }
    set_subscription_health(health, any_failing, any_ended);
}

/// Observes actual completion even when the client's health handle is untracked.
fn with_subscription_end<S>(
    stream: S,
    subscription: &'static str,
    health: std::sync::Arc<AtomicChainHealthState>,
) -> impl futures::Stream<Item = S::Item>
where
    S: futures::Stream,
{
    stream.chain(
        futures::stream::once(async move {
            tracing::warn!(subscription, "chain subscription ended, marking chain unavailable");
            set_subscription_health(&health, false, true);
            None::<S::Item>
        })
        .filter_map(futures::future::ready),
    )
}

/// Polls checks fairly alongside the data, stopping as soon as the data stream ends.
fn with_health_checks<S, C>(subscriptions: S, checks: C) -> impl futures::Stream<Item = S::Item>
where
    S: futures::Stream,
    C: futures::Stream<Item = S::Item>,
{
    let subscriptions = subscriptions
        .map(Some)
        .chain(futures::stream::once(futures::future::ready(None)));
    futures::stream::select(subscriptions, checks.map(Some))
        .take_while(|event| futures::future::ready(event.is_some()))
        .map(|event| event.expect("termination sentinel is consumed by take_while"))
}

/// An error from one of the chain subscriptions, together with the name of that subscription.
///
/// The names match the ones blokli-client uses for the subscription's health, so log lines from both can be matched.
#[derive(Debug)]
struct SubscriptionError {
    subscription: &'static str,
    error: ConnectorError,
}

impl SubscriptionError {
    fn new(subscription: &'static str, error: ConnectorError) -> Self {
        Self { subscription, error }
    }
}

/// Connector health states.
///
/// Each value maps to a `ComponentStatus` variant plus a fixed detail message.
/// Storage and updates are lock-free via [`AtomicChainHealthState`]; reads
/// convert to `ComponentStatus` which allocates for non-`Ready` variants.
#[atomic_enum::atomic_enum]
#[derive(PartialEq, Eq)]
enum ChainHealthState {
    Ready = 0,
    WaitingForConnection = 1,
    Connecting = 2,
    /// At least one required subscription has permanently ended.
    SubscriptionEnded = 3,
    SyncTimedOut = 4,
    ServerNotHealthy = 5,
    ConnectionFailed = 6,
    Dropped = 7,
    /// A subscription is stalled or rejected and is still being retried.
    SubscriptionDegraded = 8,
}

// Coarse operational state of the live chain workflow. Keep the richer lifecycle as the
// single source of truth so subscription retries, terminal failures and their reasons remain intact.
impl From<ChainHealthState> for hopr_api::ComponentState {
    fn from(state: ChainHealthState) -> Self {
        match state {
            ChainHealthState::Ready => Self::Running,
            ChainHealthState::WaitingForConnection
            | ChainHealthState::Connecting
            | ChainHealthState::SyncTimedOut
            | ChainHealthState::SubscriptionDegraded => Self::Degraded,
            ChainHealthState::SubscriptionEnded
            | ChainHealthState::ServerNotHealthy
            | ChainHealthState::ConnectionFailed
            | ChainHealthState::Dropped => Self::Failed,
        }
    }
}

impl From<ChainHealthState> for hopr_api::node::ComponentStatus {
    fn from(state: ChainHealthState) -> Self {
        match state {
            ChainHealthState::Ready => Self::Ready,
            ChainHealthState::WaitingForConnection => Self::Initializing("waiting for chain connection".into()),
            ChainHealthState::Connecting => Self::Initializing("connecting to blokli".into()),
            ChainHealthState::SubscriptionEnded => Self::Unavailable("chain subscription ended".into()),
            ChainHealthState::SyncTimedOut => Self::Degraded("connection sync timed out".into()),
            ChainHealthState::ServerNotHealthy => Self::Unavailable("blokli server not healthy".into()),
            ChainHealthState::ConnectionFailed => Self::Unavailable("chain connection failed".into()),
            ChainHealthState::Dropped => Self::Unavailable("connector dropped".into()),
            ChainHealthState::SubscriptionDegraded => Self::Degraded("chain subscription not working".into()),
        }
    }
}

/// Reads the registry state that a snapshot-first subscription is going to replay.
///
/// The entries come from one unfiltered enumeration, which Blokli answers from cursor pages pinned
/// to a single indexer watermark, so what is read is a consistent snapshot. The service types are a
/// separate query because they carry no watermark of their own; the set is owner-gated by the type
/// registration fee and therefore bounded, unlike the entries.
async fn read_registry<C>(
    client: &std::sync::Arc<C>,
) -> Result<(ReplayedServices, ReplayedServiceTypes), ConnectorError>
where
    C: BlokliQueryClient + Send + Sync + 'static,
{
    let service_types = client
        .query_service_types(None)
        .await?
        .iter()
        .filter_map(|info| match crate::utils::model_to_service_type(&info.service_type) {
            Ok(service_type) => Some(service_type),
            // An unreadable type cannot be matched against a replay either, so its replay is
            // reported rather than suppressed. Saying so beats a silent gap.
            Err(error) => {
                tracing::error!(%error, "cannot suppress the replay of an unreadable service type");
                None
            }
        })
        .collect::<ReplayedServiceTypes>();

    let entries = HoprBlockchainReader(client.clone())
        .query_service_entries(ServiceSelector::default())
        .await?;

    Ok((entries.into_iter().collect(), service_types))
}

/// How long a single head read may take, independent of [`HeadHealth::poll_interval`]: the two serve
/// different purposes, and bounding the read by the tick cadence would cancel and misreport a read
/// that is merely a little slower than the poll interval, even though it is well within the stall
/// threshold.
const HEAD_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Reads the indexed chain head and records it, giving up after [`HEAD_READ_TIMEOUT`].
///
/// A failed, late, or unusable read does not move the known block or restart the clock, the same as a
/// repeated block: the head then counts as not advancing, which is what the stall check needs to see,
/// and it can still warn once about it.
async fn poll_chain_head<C>(client: std::sync::Arc<C>, head_health: std::sync::Arc<HeadHealth>)
where
    C: BlokliQueryClient + Send + Sync + 'static,
{
    match client
        .query_chain_info()
        .timeout(futures_time::time::Duration::from(HEAD_READ_TIMEOUT))
        .await
    {
        Ok(Ok(info)) => match u64::try_from(info.block_number) {
            Ok(block) => head_health.record_head(block),
            // A negative block number is a bad read, not a real head at block 0: counting it would
            // either fake an advance or mask an actual stall behind a block that never happened.
            Err(_) => {
                tracing::debug!(block_number = info.block_number, "chain head reported a negative block");
                head_health.record_unreadable();
            }
        },
        Ok(Err(error)) => {
            tracing::debug!(%error, "cannot read the chain head");
            head_health.record_unreadable();
        }
        Err(_) => {
            tracing::debug!(deadline = ?HEAD_READ_TIMEOUT, "reading the chain head timed out");
            head_health.record_unreadable();
        }
    }
}

/// Reads the replayed registry state within `budget`, giving up the suppression rather than the
/// connection.
///
/// The service registry is auxiliary to the channel graph, so neither a failed read nor a slow one
/// may stop the connector from becoming ready. Giving up degrades to the behaviour that existed
/// before the suppression: the replay is delivered as registrations.
async fn read_replayed_registry<C>(
    client: &std::sync::Arc<C>,
    budget: Duration,
) -> (ReplayedServices, ReplayedServiceTypes)
where
    C: BlokliQueryClient + Send + Sync + 'static,
{
    match read_registry(client)
        .timeout(futures_time::time::Duration::from(budget))
        .await
    {
        Ok(Ok(replayed)) => replayed,
        Ok(Err(error)) => {
            tracing::warn!(%error, "cannot read the service registry, its replay will be reported as new registrations");
            Default::default()
        }
        Err(_) => {
            tracing::warn!(
                ?budget,
                "timed out reading the service registry, its replay will be reported as new registrations"
            );
            Default::default()
        }
    }
}

/// Configuration of the [`HoprBlockchainConnector`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, smart_default::SmartDefault)]
pub struct BlockchainConnectorConfig {
    /// Maximum time to wait for the on-chain graph to sync during [connection](HoprBlockchainConnector::connect).
    ///
    /// The service registry is read before the sync starts, within a quarter of this time on top of it.
    ///
    /// Default is 30 seconds, minimum is 100 milliseconds.
    #[default(Duration::from_secs(30))]
    pub connection_sync_timeout: Duration,
    /// Percentage of the total number of accounts and opened channels that must
    /// be received during a [connection attempt](HoprBlockchainConnector::connect)
    /// to be successful.
    ///
    /// Default is 90%, minimum is 1, maximum is 100.
    #[default(DEFAULT_SYNC_TOLERANCE_PCT)]
    pub sync_tolerance: usize,
    /// Transaction waits for confirmation by multiplying chain's blocktime, finality, and this multiplier.
    /// Set it to higher values if transactions are failing due to timeout at the client.
    ///
    /// Default is 4 (20 s on Gnosis Chain with finality 1), minimum is 1. The result is never shorter than
    /// [`tx_timeout_floor`](Self::tx_timeout_floor).
    #[default(TX_TIMEOUT_MULTIPLIER)]
    pub tx_timeout_multiplier: u32,
    /// Lower bound of the time a transaction waits for confirmation, so a low finality does not shorten it.
    ///
    /// Default is 60 seconds. It must exceed Blokli's unmined transaction timeout (45 s by default) with margin,
    /// otherwise the connector gives up before Blokli's diagnosis of an unmined transaction reaches it.
    #[default(MIN_TX_TIMEOUT)]
    pub tx_timeout_floor: Duration,
    /// How long the local nonce may stay ahead of an unchanging on-chain pending count before
    /// it is resynced, so a lost transaction does not block the signer for good.
    ///
    /// Default is 2 minutes. It must exceed Blokli's unmined transaction timeout (45 s by default).
    #[default(NONCE_GAP_TOLERANCE)]
    pub nonce_gap_tolerance: Duration,
    /// When writes that keep timing out make the connector report itself as degraded.
    ///
    /// See [`WriteStallConfig`] for the defaults.
    pub write_stall: WriteStallConfig,
    /// When a chain head that stops advancing makes the connector report itself as degraded.
    ///
    /// See [`HeadStallConfig`] for the defaults.
    pub head_stall: HeadStallConfig,
}

/// A connector acting as middleware between the HOPR APIs (see the [`hopr_api`] crate) and the Blokli Client API (see
/// the [`blokli_client`] crate).
///
/// The connector object cannot be cloned and shall be used inside an `Arc` if cloning is needed.
pub struct HoprBlockchainConnector<C, B, P, R> {
    payload_generator: P,
    chain_key: ChainKeypair,
    client: std::sync::Arc<C>,
    graph: std::sync::Arc<parking_lot::RwLock<DiGraphMap<HoprKeyIdent, ChannelId, ahash::RandomState>>>,
    backend: std::sync::Arc<B>,
    // Public remote accounts in the backend; initialized once per connection.
    announced: std::sync::Arc<std::sync::atomic::AtomicU64>,
    connection_handle: Option<AbortHandle>,
    sequencer: TransactionSequencer<C, R>,
    events: EventsChannel,
    cfg: BlockchainConnectorConfig,
    health: std::sync::Arc<AtomicChainHealthState>,
    // Whether the writes still get an answer; reported through the chain status
    write_health: std::sync::Arc<WriteHealth>,
    // Whether the indexed chain head keeps advancing; reported through the chain status
    head_health: std::sync::Arc<HeadHealth>,

    // KeyId <-> OffchainPublicKey mapping
    mapper: HoprKeyMapper<B>,
    // Fast retrieval of chain keys by address
    chain_to_packet: moka::sync::Cache<Address, Option<OffchainPublicKey>, ahash::RandomState>,
    // Fast retrieval of packet keys by chain key
    packet_to_chain: moka::sync::Cache<OffchainPublicKey, Option<Address>, ahash::RandomState>,
    // Fast retrieval of channel entries by id
    channel_by_id: moka::sync::Cache<ChannelId, Option<ChannelEntry>, ahash::RandomState>,
    // Fast retrieval of channel entries by parties
    channel_by_parties: moka::sync::Cache<ChannelParties, Option<ChannelEntry>, ahash::RandomState>,
    // Contains chain info (no TTL - kept fresh by subscription handler)
    values: moka::future::Cache<u32, ParsedChainInfo>,
    // Ticket values (winning probability, price), kept fresh by subscription handler
    // Set only when connected
    ticket_values: std::sync::Arc<parking_lot::RwLock<Option<(WinningProbability, HoprBalance)>>>,
}

const EXPECTED_NUM_NODES: usize = 10_000;
const EXPECTED_NUM_CHANNELS: usize = 100_000;

const DEFAULT_CACHE_TIMEOUT: Duration = Duration::from_mins(10);

impl<B, C, P> HoprBlockchainConnector<C, B, P, P::TxRequest>
where
    B: Backend + Send + Sync + 'static,
    C: BlokliSubscriptionClient + BlokliQueryClient + BlokliTransactionClient + Send + Sync + 'static,
    P: PayloadGenerator + Send + Sync + 'static,
    P::TxRequest: Clone + Send + Sync + 'static,
{
    /// Creates a new instance.
    pub fn new(
        chain_key: ChainKeypair,
        cfg: BlockchainConnectorConfig,
        client: C,
        backend: B,
        payload_generator: P,
    ) -> Self {
        let backend = std::sync::Arc::new(backend);
        let (mut events_tx, events_rx) = async_broadcast::broadcast(1024);
        events_tx.set_overflow(true);
        events_tx.set_await_active(false);

        let client = std::sync::Arc::new(client);
        let write_health = std::sync::Arc::new(WriteHealth::new(cfg.write_stall));
        Self {
            payload_generator,
            write_health: write_health.clone(),
            head_health: std::sync::Arc::new(HeadHealth::new(cfg.head_stall)),
            health: std::sync::Arc::new(AtomicChainHealthState::new(ChainHealthState::WaitingForConnection)),
            graph: std::sync::Arc::new(parking_lot::RwLock::new(DiGraphMap::with_capacity_and_hasher(
                EXPECTED_NUM_NODES,
                EXPECTED_NUM_CHANNELS,
                ahash::RandomState::default(),
            ))),
            backend: backend.clone(),
            announced: Default::default(),
            connection_handle: None,
            sequencer: TransactionSequencer::new(
                chain_key.clone(),
                client.clone(),
                cfg.nonce_gap_tolerance,
                write_health,
            ),
            events: (events_tx, events_rx.deactivate()),
            client,
            chain_key,
            cfg,
            mapper: HoprKeyMapper {
                id_to_key: moka::sync::CacheBuilder::new(EXPECTED_NUM_NODES as u64)
                    .time_to_idle(DEFAULT_CACHE_TIMEOUT)
                    .build_with_hasher(ahash::RandomState::default()),
                key_to_id: moka::sync::CacheBuilder::new(EXPECTED_NUM_NODES as u64)
                    .time_to_idle(DEFAULT_CACHE_TIMEOUT)
                    .build_with_hasher(ahash::RandomState::default()),
                backend,
            },
            chain_to_packet: moka::sync::CacheBuilder::new(EXPECTED_NUM_NODES as u64)
                .time_to_idle(DEFAULT_CACHE_TIMEOUT)
                .build_with_hasher(ahash::RandomState::default()),
            packet_to_chain: moka::sync::CacheBuilder::new(EXPECTED_NUM_NODES as u64)
                .time_to_idle(DEFAULT_CACHE_TIMEOUT)
                .build_with_hasher(ahash::RandomState::default()),
            channel_by_id: moka::sync::CacheBuilder::new(EXPECTED_NUM_CHANNELS as u64)
                .time_to_idle(DEFAULT_CACHE_TIMEOUT)
                .build_with_hasher(ahash::RandomState::default()),
            channel_by_parties: moka::sync::CacheBuilder::new(EXPECTED_NUM_CHANNELS as u64)
                .time_to_idle(DEFAULT_CACHE_TIMEOUT)
                .build_with_hasher(ahash::RandomState::default()),
            // No TTL: kept fresh by the Blokli subscription handler
            values: moka::future::CacheBuilder::new(1).build(),
            ticket_values: Default::default(),
        }
    }

    async fn do_connect(&self, timeout: Duration) -> Result<AbortHandle, ConnectorError> {
        // Seed from stored accounts before any subscription updates. This also supports
        // pre-populated backends and reconnects without retaining duplicate identities.
        let backend = self.backend.clone();
        let me = self.chain_key.public().to_address();
        let count = hopr_utils::runtime::prelude::spawn_blocking(move || {
            backend.count_announced_accounts(&me).map_err(ConnectorError::backend)
        })
        .await
        .map_err(ConnectorError::backend)??;
        self.announced.store(count, AtomicOrdering::Relaxed);

        let sync_quota = self.cfg.sync_tolerance.clamp(1, 100) as f64 / 100.0;
        let min_accounts = (self
            .client
            .count_accounts(blokli_client::api::AccountSelector::Any)
            .await? as f64
            * sync_quota)
            .round() as u32;
        let min_channels = (self
            .client
            .query_channel_stats(blokli_client::api::ChannelSelector {
                filter: None,
                status: Some(blokli_client::api::types::ChannelStatus::Open),
                ..Default::default()
            })
            .await?
            .count as f64
            * sync_quota)
            .round() as u32;

        let server_health = self.client.query_health().await?;
        if !server_health.eq_ignore_ascii_case("OK") {
            tracing::error!(server_health, "blokli server not healthy");
            return Err(ConnectorError::ServerNotHealthy);
        }

        let (abort_handle, abort_reg) = AbortHandle::new_pair();

        let (connection_ready_tx, connection_ready_rx) = futures::channel::oneshot::channel();
        let mut connection_ready_tx = Some(connection_ready_tx);

        let client = self.client.clone();
        let mapper = self.mapper.clone();
        let backend = self.backend.clone();
        let graph = self.graph.clone();
        let announced = self.announced.clone();
        let event_tx = self.events.0.clone();
        let me = self.chain_key.public().to_address();
        let values_cache = self.values.clone();

        let chain_to_packet = self.chain_to_packet.clone();
        let packet_to_chain = self.packet_to_chain.clone();

        let channel_by_id = self.channel_by_id.clone();
        let channel_by_parties = self.channel_by_parties.clone();
        let reconciler = std::sync::Arc::new(reconcile::OwnChannelReconciler {
            client: self.client.clone(),
            backend: self.backend.clone(),
            graph: self.graph.clone(),
            channel_by_id: self.channel_by_id.clone(),
            channel_by_parties: self.channel_by_parties.clone(),
            event_tx: self.events.0.clone(),
            me,
            in_flight: Default::default(),
        });
        // Fires once the connection is ready, which starts the first reconciliation.
        let (first_reconcile_tx, first_reconcile_rx) = futures::channel::oneshot::channel::<()>();
        let mut first_reconcile_tx = Some(first_reconcile_tx);

        // Query chain info to populate the cache
        let initial_chain_values = self.query_cached_chain_info().await?;
        self.ticket_values
            .write()
            .replace((initial_chain_values.ticket_win_prob, initial_chain_values.ticket_price));

        #[allow(clippy::large_enum_variant)]
        #[derive(Debug)]
        enum SubscribedEventType {
            Account((AccountEntry, Option<AccountEntry>)),
            /// An account event that was rejected by conversion. It is safe to skip, so the sync gate counts it.
            /// A failed backend write is an error instead, so it never counts.
            AccountSkipped(ConnectorError),
            Channel((ChannelEntry, Option<Vec<ChannelChange>>)),
            /// The graph snapshot has been delivered completely.
            ///
            /// `missing` holds the known channels that are not closed and that the snapshot did not hold, read when
            /// the snapshot completed. `all_stored` is true when every entry of the snapshot was converted and
            /// stored, which is what the sync gate needs.
            SnapshotComplete {
                missing: Vec<reconcile::Missing>,
                all_stored: bool,
            },
            WinningProbability((WinningProbability, Option<WinningProbability>)),
            TicketPrice((HoprBalance, Option<HoprBalance>)),
            /// A change of the service registry, already decoded into the event it stands for.
            ///
            /// Both registry subscriptions feed this variant: entry changes give the three
            /// `ServiceEvent::{Registered,Updated,Deregistered}` values, and configuration changes
            /// give the remaining seven. `ServiceEvent` rather than the whole `ChainEvent`, so a
            /// registry stream cannot smuggle an account or channel event through here.
            Service(ServiceEvent),
            /// New wxHOPR allowance that the node's Safe grants to the Channels contract.
            SafeAllowance(Address, HoprBalance),
            /// Time to check the health of the subscriptions.
            HealthCheck,
            /// Time to read the indexed chain head.
            HeadCheck,
            /// Time to reconcile the node's own channels with Blokli.
            ReconcileChannels,
            /// Time to refresh the chain state gauges.
            #[cfg(feature = "telemetry")]
            MetricsRefresh,
        }

        impl SubscribedEventType {
            /// Whether the value is a timer tick rather than chain data.
            fn is_tick(&self) -> bool {
                match self {
                    SubscribedEventType::HealthCheck
                    | SubscribedEventType::HeadCheck
                    | SubscribedEventType::ReconcileChannels => true,
                    #[cfg(feature = "telemetry")]
                    SubscribedEventType::MetricsRefresh => true,
                    _ => false,
                }
            }
        }

        let ticket_values = self.ticket_values.clone();
        let health = self.health.clone();
        let head_health = self.head_health.clone();

        // The registry subscriptions below are snapshot-first: each replays the state that
        // already exists as a `Registered` event before it reports any change. `connect` does
        // not wait for those replays, and an event broadcast before a consumer subscribes is
        // dropped, so a consumer that subscribes right after `connect` would see the
        // pre-existing registry as either a burst of fresh registrations or nothing at all,
        // depending on scheduling. Reading that state here, immediately before subscribing,
        // lets the handlers below drop each replayed registration once. The read has its own
        // budget and runs before the sync timeout starts.
        //
        // This read and the subscriptions share no watermark, so the suppression is
        // best-effort: anything created in the gap is replayed as though it were new, and so is
        // the whole registry when the read is given up on. See the module documentation of
        // `services` for what a consumer may and may not conclude from a registry event.
        let registry_read_started = std::time::Instant::now();
        let (mut replayed_services, mut replayed_service_types) =
            read_replayed_registry(&client, timeout / REGISTRY_READ_BUDGET_DIVISOR).await;
        tracing::info!(elapsed = ?registry_read_started.elapsed(), "read the service registry");

        // shortcut: the Safe is looked up once per connection, a node registered with a Safe later gets its
        // allowance updates after the next connect.
        let my_safe = safe::registered_safe(client.as_ref(), me).await?;

        // Counts of the accounts and open channels received so far, for the timeout report.
        let sync_progress = std::sync::Arc::new((AtomicU32::new(0), AtomicU32::new(0)));
        let task_sync_progress = sync_progress.clone();

        tracing::info!(
            accounts_needed = min_accounts,
            open_channels_needed = min_channels,
            sync_tolerance = self.cfg.sync_tolerance,
            ?timeout,
            "syncing the on-chain graph from Blokli"
        );
        hopr_utils::runtime::prelude::spawn(async move {
            let sync_started = std::time::Instant::now();

            // Each subscription comes with its own health, checked below to tell whether the chain
            // feed still works.
            let connections = (|| -> Result<_, BlokliClientError> {
                let (accounts, accounts_health) =
                    client.subscribe_accounts_with_health(blokli_client::api::AccountSelector::Any)?;
                let (channels, channels_health) = client.subscribe_graph_with_health()?;
                let (ticket_params, ticket_params_health) = client.subscribe_ticket_params_with_health()?;
                let (services, services_health) =
                    client.subscribe_services_with_health(blokli_client::api::ServiceSelector::Any)?;
                let (service_types, service_types_health) = client.subscribe_service_types_with_health(None)?;
                let (registry_config, registry_config_health) =
                    client.subscribe_service_registry_config_with_health()?;
                let safe_allowance = my_safe
                    .map(|safe| {
                        client
                            .subscribe_safe_hopr_approval_with_health(safe.into())
                            .map(|sub| (safe, sub))
                    })
                    .transpose()?;
                let mut health = vec![
                    accounts_health,
                    channels_health,
                    ticket_params_health,
                    services_health,
                    service_types_health,
                    registry_config_health,
                ];
                let safe_allowance = safe_allowance.map(|(safe, (stream, safe_allowance_health))| {
                    health.push(safe_allowance_health);
                    (safe, stream)
                });
                Ok((
                    (
                        accounts,
                        channels,
                        ticket_params,
                        services,
                        service_types,
                        registry_config,
                        safe_allowance,
                    ),
                    health,
                ))
            })();

            let (
                (
                    account_stream,
                    channel_stream,
                    ticket_params_stream,
                    service_stream,
                    service_type_stream,
                    service_registry_config_stream,
                    safe_allowance,
                ),
                subscription_health,
            ) = match connections {
                Ok(connections) => connections,
                Err(error) => {
                    if let Some(connection_ready_tx) = connection_ready_tx.take() {
                        let _ = connection_ready_tx.send(Err(error));
                    }
                    return;
                }
            };

            #[cfg(feature = "telemetry")]
            let (gauge_client, gauge_backend, gauge_graph, gauge_freshness) = (
                client.clone(),
                backend.clone(),
                graph.clone(),
                std::sync::Arc::new(crate::metrics::InfoFreshness::default()),
            );
            // Stream of Account events (Announcements)
            let graph_clone = graph.clone();
            let account_stream = account_stream
                .inspect_ok(|entry| tracing::trace!(?entry, "new account event"))
                .map_err(ConnectorError::from)
                .map_ok(model_to_account_entry)
                .and_then(move |parsed| {
                    let graph = graph_clone.clone();
                    let mapper = mapper.clone();
                    let announced = announced.clone();
                    let chain_to_packet = chain_to_packet.clone();
                    let packet_to_chain = packet_to_chain.clone();
                    // An account that conversion rejects is still a received event. It is reported as
                    // `AccountSkipped` so that the sync gate counts it, otherwise one such account keeps
                    // `connect()` from ever finishing at a tolerance of 100. A failed backend write is an error:
                    // the account is missing, so it must not count.
                    let account = match parsed {
                        Ok(account) => account,
                        Err(error) => {
                            return futures::future::Either::Left(futures::future::ready(Ok(
                                SubscribedEventType::AccountSkipped(error),
                            )));
                        }
                    };
                    futures::future::Either::Right(
                        hopr_utils::runtime::prelude::spawn_blocking(move || {
                            graph.write().add_node(account.key_id);
                            let stored = mapper.backend.insert_account(account.clone());
                            // Caches are written after the backend, serialized per key with the lookups. They are
                            // filled even when the backend write failed, so the mapping is not lost.
                            cache::put(&mapper.key_to_id, &account.public_key, account.key_id);
                            cache::put(&mapper.id_to_key, &account.key_id, account.public_key);
                            cache::put(&chain_to_packet, &account.chain_addr, account.public_key);
                            cache::put(&packet_to_chain, &account.public_key, account.chain_addr);
                            let old = match stored {
                                Ok(old) => old,
                                Err(error) => return Err(ConnectorError::backend(error)),
                            };
                            accounts::update_announced(&announced, &account, old.as_ref(), &me);
                            if let Some(old_account) = &old {
                                if old_account.chain_addr != account.chain_addr {
                                    cache::invalidate(&chain_to_packet, &old_account.chain_addr);
                                }
                                if old_account.public_key != account.public_key {
                                    cache::invalidate(&packet_to_chain, &old_account.public_key);
                                }
                            }
                            Ok(SubscribedEventType::Account((account, old)))
                        })
                        .map_err(ConnectorError::backend)
                        .map(|res| res.and_then(|res| res)),
                    )
                })
                .map_err(|error| SubscriptionError::new("accounts", error))
                .fuse();

            // Stream of channel graph updates. It starts over from a full snapshot when an entry fails conversion or
            // the stream ends, because the client's resume cursor never resends an entry it has handed out.
            let graph_health = std::sync::Arc::new(parking_lot::Mutex::new(
                subscription_health
                    .iter()
                    .find(|handle| handle.subscription().name() == GRAPH_SUBSCRIPTION)
                    .cloned()
                    .unwrap_or_else(|| SubscriptionHealthHandle::untracked(GRAPH_SUBSCRIPTION)),
            ));
            // Cleared when a graph write fails, and read when a snapshot completes.
            let stored_ok = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
            let channel_stream =
                graph_stream::resyncing_graph_stream(client.as_ref(), channel_stream, graph_health.clone())
                    .and_then(move |update| match update {
                        // The channels missing from the snapshot are read right here, before the next entry of the
                        // stream is handled. Entries that follow are newer than the snapshot.
                        graph_stream::GraphUpdate::SnapshotComplete { seen, all_converted } => {
                            let all_stored = all_converted && stored_ok.swap(true, AtomicOrdering::SeqCst);
                            let graph = graph.clone();
                            let backend = backend.clone();
                            futures::future::Either::Left(
                                hopr_utils::runtime::prelude::spawn_blocking(move || {
                                    reconcile::missing_from_snapshot(backend.as_ref(), &graph, &seen)
                                })
                                .map_ok(move |missing| SubscribedEventType::SnapshotComplete { missing, all_stored })
                                .map_err(ConnectorError::backend),
                            )
                        }
                        graph_stream::GraphUpdate::Entry((src, dst, channel)) => {
                            let graph = graph.clone();
                            let backend = backend.clone();
                            let channel_by_id = channel_by_id.clone();
                            let channel_by_parties = channel_by_parties.clone();
                            let stored_ok = stored_ok.clone();
                            futures::future::Either::Right(
                                hopr_utils::runtime::prelude::spawn_blocking(move || {
                                    reconcile::upsert_channel(
                                        backend.as_ref(),
                                        &graph,
                                        &channel_by_id,
                                        &channel_by_parties,
                                        (src.key_id, dst.key_id),
                                        channel,
                                        false,
                                    )
                                    .map(|upsert| match upsert {
                                        reconcile::Upsert::Written(old) => (channel, old.map(|old| old.diff(&channel))),
                                        reconcile::Upsert::Skipped { .. } => (channel, None),
                                    })
                                })
                                .map(move |joined| {
                                    let res = joined
                                        .map_err(ConnectorError::backend)
                                        .and_then(|res| res.map_err(ConnectorError::backend));
                                    if res.is_err() {
                                        stored_ok.store(false, AtomicOrdering::SeqCst);
                                    }
                                    res.map(SubscribedEventType::Channel)
                                }),
                            )
                        }
                    })
                    .map_err(|error| SubscriptionError::new("graph", error))
                    .fuse();

            // Stream of ticket parameter updates (ticket price, minimum winning probability)
            let ticket_params_stream = ticket_params_stream
                .map_err(ConnectorError::from)
                .inspect_ok(|entry| tracing::trace!(?entry, "new ticket params"))
                .try_filter_map(|ticket_value_event| {
                    futures::future::ready(model_to_ticket_params(ticket_value_event).map(Some))
                })
                .inspect_ok(|(new_ticket_price, new_win_prob)| {
                    // This cannot block, because there are no other concurrent writers/upgradeable readers
                    let tv = ticket_values.upgradable_read();
                    if let Some((current_win_prob, current_ticket_price)) = tv.as_ref().copied() {
                        if &current_ticket_price != new_ticket_price && !current_win_prob.approx_eq(new_win_prob) {
                            parking_lot::RwLockUpgradableReadGuard::upgrade(tv)
                                .replace((*new_win_prob, *new_ticket_price));
                        } else if &current_ticket_price != new_ticket_price {
                            parking_lot::RwLockUpgradableReadGuard::upgrade(tv)
                                .replace((current_win_prob, *new_ticket_price));
                        } else if !current_win_prob.approx_eq(new_win_prob) {
                            parking_lot::RwLockUpgradableReadGuard::upgrade(tv)
                                .replace((*new_win_prob, current_ticket_price));
                        }
                    }
                })
                .and_then(|(new_ticket_price, new_win_prob)| {
                    let values_cache = values_cache.clone();
                    async move {
                        let mut events = Vec::<SubscribedEventType>::new();
                        values_cache
                            .entry(CHAIN_INFO_CACHE_KEY)
                            .and_compute_with(|cached_entry| {
                                futures::future::ready(match cached_entry {
                                    Some(chain_info) => {
                                        let mut chain_info = chain_info.into_value();
                                        if chain_info.ticket_price != new_ticket_price {
                                            events.push(SubscribedEventType::TicketPrice((
                                                new_ticket_price,
                                                Some(chain_info.ticket_price),
                                            )));
                                            chain_info.ticket_price = new_ticket_price;
                                        }
                                        if !chain_info.ticket_win_prob.approx_eq(&new_win_prob) {
                                            events.push(SubscribedEventType::WinningProbability((
                                                new_win_prob,
                                                Some(chain_info.ticket_win_prob),
                                            )));
                                            chain_info.ticket_win_prob = new_win_prob;
                                        }

                                        if !events.is_empty() {
                                            moka::ops::compute::Op::Put(chain_info)
                                        } else {
                                            moka::ops::compute::Op::Nop
                                        }
                                    }
                                    None => {
                                        tracing::warn!(
                                            "chain info not present in the cache before ticket params update"
                                        );
                                        events.push(SubscribedEventType::TicketPrice((new_ticket_price, None)));
                                        events.push(SubscribedEventType::WinningProbability((new_win_prob, None)));
                                        moka::ops::compute::Op::Nop
                                    }
                                })
                            })
                            .await;
                        Ok(futures::stream::iter(events).map(Ok::<_, ConnectorError>))
                    }
                })
                .try_flatten()
                .map_err(|error| SubscriptionError::new("ticket_params", error))
                .fuse();

            // Stream of service registry entry changes (registrations, updates, deregistrations)
            let service_stream = service_stream
                .map_err(ConnectorError::from)
                .inspect_ok(|update| tracing::trace!(?update, "new service registry event"))
                .and_then(|update| futures::future::ready(service_update_to_event(update)))
                // Drop the replay of an entry that already existed when this connection was
                // established, so a delivered registration always means it happened afterwards.
                .try_filter(move |event| futures::future::ready(!replayed_services.consumes(event)))
                .map_ok(SubscribedEventType::Service)
                .map_err(|error| SubscriptionError::new("services", error))
                .fuse();

            // Stream of service type and registry-wide configuration changes
            let service_type_stream = service_type_stream
                .map_err(ConnectorError::from)
                .inspect_ok(|update| tracing::trace!(?update, "new service type event"))
                // Registry-wide changes are consumed from the dedicated complete-state stream.
                .try_filter(|update| futures::future::ready(update.registry_config.is_none()))
                .and_then(|update| futures::future::ready(service_type_update_to_event(update)))
                // As above, for a type that was already registered when this connection was
                // established.
                .try_filter(move |event| futures::future::ready(!replayed_service_types.consumes(event)))
                .map_ok(SubscribedEventType::Service)
                .map_err(|error| SubscriptionError::new("service_types", error))
                .fuse();

            // The first configuration initializes both registry-wide values. Later complete-state
            // items are diffed locally so unchanged fields do not create duplicate ChainEvents.
            let service_registry_config_stream = service_registry_config_stream
                .map_err(ConnectorError::from)
                .and_then(|config| futures::future::ready(model_to_service_registry_config(config)))
                .scan((None, true), |(previous, initial), config| {
                    let events = config.map(|current| {
                        let events = if *initial {
                            Vec::new()
                        } else {
                            service_registry_config_to_events(current, previous.as_ref())
                                .into_iter()
                                .map(SubscribedEventType::Service)
                                .collect::<Vec<_>>()
                        };
                        *previous = Some(current);
                        *initial = false;
                        events
                    });
                    futures::future::ready(Some(events))
                })
                .map_ok(|events| futures::stream::iter(events).map(Ok::<_, ConnectorError>))
                .try_flatten()
                .map_err(|error| SubscriptionError::new("service_registry_config", error))
                .fuse();

            // Allowance updates of the node's Safe; without a Safe there is nothing to subscribe to.
            let safe_allowance_stream = match safe_allowance {
                Some((safe, approvals)) => futures::future::Either::Left(with_subscription_end(
                    approvals
                        .map_err(ConnectorError::from)
                        .and_then(move |approval| {
                            futures::future::ready(
                                approval
                                    .allowance
                                    .0
                                    .parse()
                                    .map(|allowance| SubscribedEventType::SafeAllowance(safe, allowance))
                                    .map_err(|_| {
                                        ConnectorError::TypeConversion(format!(
                                            "invalid safe allowance: {}",
                                            approval.allowance.0
                                        ))
                                    }),
                            )
                        })
                        .map_err(|error| SubscriptionError::new("safe_allowance", error))
                        .fuse(),
                    "safe_allowance",
                    health.clone(),
                )),
                None => futures::future::Either::Right(futures::stream::pending()),
            };

            let mut account_counter = 0;
            let mut open_channels = OpenChannelCounter::default();
            let mut channel_counter = 0;
            // Set once the graph snapshot has been delivered completely. A channel that closed after the open
            // channels were counted is never part of the snapshot, so counting alone could not reach the total.
            let mut snapshot_delivered = false;
            if min_accounts == 0 && min_channels == 0 {
                tracing::info!(account_counter, channel_counter, time = ?sync_started.elapsed(), "on-chain graph has been synced");
                let _ = connection_ready_tx.take().unwrap().send(Ok(()));
                let _ = first_reconcile_tx.take().map(|tx| tx.send(()));
            }

            let health_checks =
                futures_time::stream::interval(futures_time::time::Duration::from(SUBSCRIPTION_HEALTH_CHECK_INTERVAL))
                    .map(|_| Ok::<_, SubscriptionError>(SubscribedEventType::HealthCheck));
            // The first pass runs once the connection is ready (if it never is, the task is aborted and the
            // sender dropped), the following ones at a fixed interval.
            let reconcile_ticks = futures::stream::select(
                first_reconcile_rx
                    .into_stream()
                    .filter_map(|ready| futures::future::ready(ready.ok()))
                    .map(|_| Ok::<_, SubscriptionError>(SubscribedEventType::ReconcileChannels)),
                futures::stream::unfold((), |_| async {
                    futures_time::task::sleep(futures_time::time::Duration::from(CHANNEL_RECONCILE_INTERVAL)).await;
                    Some((Ok::<_, SubscriptionError>(SubscribedEventType::ReconcileChannels), ()))
                }),
            );
            let health_checks = futures::stream::select(health_checks, reconcile_ticks);
            let head_poll_interval = head_health.poll_interval();
            let head_ticks = futures_time::stream::interval(futures_time::time::Duration::from(head_poll_interval))
                .map(|_| Ok::<_, SubscriptionError>(SubscribedEventType::HeadCheck));
            let health_checks = futures::stream::select(health_checks, head_ticks);
            let head_client = client.clone();
            // Guards against piling up concurrent reads when one takes longer than `head_poll_interval`
            // (bounded independently by `HEAD_READ_TIMEOUT`, see `poll_chain_head`).
            let head_poll_in_flight = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            #[cfg(feature = "telemetry")]
            let health_checks = (
                health_checks,
                futures_time::stream::interval(futures_time::time::Duration::from(CHAIN_GAUGE_REFRESH_INTERVAL))
                    .map(|_| Ok::<_, SubscriptionError>(SubscribedEventType::MetricsRefresh)),
            )
                .merge();
            let mut previous_health = vec![None; subscription_health.len()];
            let checked_health = health.clone();
            let subscriptions = (
                with_subscription_end(account_stream, "accounts", health.clone()),
                with_subscription_end(channel_stream, "graph", health.clone()),
                with_subscription_end(ticket_params_stream, "ticket_params", health.clone()),
                with_subscription_end(service_stream, "services", health.clone()),
                with_subscription_end(service_type_stream, "service_types", health.clone()),
                with_subscription_end(
                    service_registry_config_stream,
                    "service_registry_config",
                    health.clone(),
                ),
                safe_allowance_stream,
            )
                .merge();
            futures::stream::Abortable::new(with_health_checks(subscriptions, health_checks), abort_reg)
            .inspect_ok(move |event_type| {
                if connection_ready_tx.is_some() && matches!(event_type, SubscribedEventType::HealthCheck) {
                    tracing::info!(
                        accounts = format!("{account_counter}/{min_accounts}"),
                        open_channels = format!("{channel_counter}/{min_channels}"),
                        elapsed = ?sync_started.elapsed(),
                        "on-chain graph sync in progress"
                    );
                }
                if connection_ready_tx.is_some() && !event_type.is_tick() {
                    match event_type {
                        SubscribedEventType::Account(_) | SubscribedEventType::AccountSkipped(_) => account_counter += 1,
                        SubscribedEventType::Channel((channel, _)) => channel_counter = open_channels.observe(channel),
                        SubscribedEventType::SnapshotComplete { all_stored, .. } => snapshot_delivered |= *all_stored,
                        // Service registry events deliberately do not count towards the connection
                        // quota: a node with no services must still reach the Ready state.
                        _ => {}
                    }
                    task_sync_progress.0.store(account_counter, AtomicOrdering::Relaxed);
                    task_sync_progress.1.store(channel_counter, AtomicOrdering::Relaxed);

                    let pct_synced =
                        ((account_counter + channel_counter) * 100 / (min_accounts + min_channels).max(1)).clamp(0, 100);
                    tracing::debug!(
                        pct_synced,
                        sync_quota,
                        account_counter,
                        channel_counter,
                        "percentage of connection quota synced"
                    );

                    // Send the completion notification
                    // once we reach the expected number of accounts and channels with
                    // the given tolerance
                    if account_counter >= min_accounts && (channel_counter >= min_channels || snapshot_delivered) {
                        tracing::info!(account_counter, channel_counter, time = ?sync_started.elapsed(), "on-chain graph has been synced");
                        let _ = connection_ready_tx.take().unwrap().send(Ok(()));
                        let _ = first_reconcile_tx.take().map(|tx| tx.send(()));
                    }
                }
            })
            .for_each(move |event_type| {
                if matches!(event_type, Ok(SubscribedEventType::HealthCheck)) {
                    // The graph subscription may have been restarted, which gives it a new health handle.
                    let mut current = subscription_health.clone();
                    if let Some(handle) = current
                        .iter_mut()
                        .find(|handle| handle.subscription().name() == GRAPH_SUBSCRIPTION)
                    {
                        *handle = graph_health.lock().clone();
                    }
                    update_chain_health(&checked_health, &current, &mut previous_health);
                }
                // The head read must not hold up the subscription stream either, and it has its own
                // deadline. Disabled, there is nothing worth reading for.
                if matches!(event_type, Ok(SubscribedEventType::HeadCheck)) && head_health.is_enabled() {
                    // A single read stuck in flight can itself run longer than the stall threshold,
                    // so the transition is re-evaluated on every tick regardless of whether a new
                    // read is about to be issued: otherwise nothing notices the stall until that one
                    // read finally concludes, successfully or not.
                    head_health.record_unreadable();
                    // In flight, this tick is skipped rather than piling another read on top of one
                    // still running.
                    if head_poll_in_flight
                        .compare_exchange(false, true, AtomicOrdering::AcqRel, AtomicOrdering::Acquire)
                        .is_ok()
                    {
                        let head_poll_in_flight = head_poll_in_flight.clone();
                        let head_client = head_client.clone();
                        let head_health = head_health.clone();
                        hopr_utils::runtime::prelude::spawn(async move {
                            poll_chain_head(head_client, head_health).await;
                            head_poll_in_flight.store(false, AtomicOrdering::Release);
                        });
                    }
                }
                // The gauge refresh reads the chain and must not hold up the subscription stream.
                #[cfg(feature = "telemetry")]
                if matches!(event_type, Ok(SubscribedEventType::MetricsRefresh)) {
                    hopr_utils::runtime::prelude::spawn(crate::metrics::refresh_chain_gauges(
                        gauge_client.clone(),
                        gauge_backend.clone(),
                        gauge_graph.clone(),
                        me,
                        gauge_freshness.clone(),
                    ));
                }
                let event_tx = event_tx.clone();
                let reconciler = reconciler.clone();
                async move {
                    match event_type {
                        Ok(SubscribedEventType::Account((new_account, old_account))) => {
                            tracing::debug!(%new_account, "account inserted");
                            // We only track public accounts as events and also
                            // broadcast announcements of already existing accounts (old_account == None).
                            if new_account.has_announced_with_routing_info()
                                && old_account.is_none_or(|a| !a.has_announced_with_routing_info())
                            {
                                tracing::debug!(account = %new_account, "new announcement");
                                let _ = event_tx
                                    .broadcast_direct(ChainEvent::Announcement(new_account.clone()))
                                    .await;
                            }
                        }
                        Ok(SubscribedEventType::AccountSkipped(error)) => {
                            tracing::error!(%error, "account event was rejected and skipped");
                        }
                        Ok(SubscribedEventType::Channel((new_channel, Some(changes)))) => {
                            tracing::debug!(
                                id = %new_channel.get_id(),
                                src = %new_channel.source, dst = %new_channel.destination,
                                num_changes = changes.len(),
                                "channel updated"
                            );
                            process_channel_changes_into_events(new_channel, changes, &me, &event_tx).await;
                        }
                        Ok(SubscribedEventType::Channel((new_channel, None))) => {
                            tracing::debug!(
                                id = %new_channel.get_id(),
                                src = %new_channel.source, dst = %new_channel.destination,
                                "channel opened"
                            );
                            if let Some(event) = event_for_first_seen_channel(new_channel) {
                                let _ = event_tx.broadcast_direct(event).await;
                            }
                        }
                        Ok(SubscribedEventType::WinningProbability((new, old))) => {
                            let old = old.unwrap_or_default();
                            match new.approx_cmp(&old) {
                                Ordering::Less => {
                                    tracing::debug!(%new, %old, "winning probability decreased");
                                    let _ = event_tx
                                        .broadcast_direct(ChainEvent::WinningProbabilityDecreased(new))
                                        .await;
                                }
                                Ordering::Greater => {
                                    tracing::debug!(%new, %old, "winning probability increased");
                                    let _ = event_tx
                                        .broadcast_direct(ChainEvent::WinningProbabilityIncreased(new))
                                        .await;
                                }
                                Ordering::Equal => {}
                            }
                        }
                        Ok(SubscribedEventType::TicketPrice((new, old))) => {
                            tracing::debug!(%new, ?old, "ticket price changed");
                            let _ = event_tx.broadcast_direct(ChainEvent::TicketPriceChanged(new)).await;
                        }
                        Ok(SubscribedEventType::Service(event)) => {
                            let event = ChainEvent::from(event);
                            tracing::debug!(%event, "service registry changed");
                            let _ = event_tx.broadcast_direct(event).await;
                        }
                        Ok(SubscribedEventType::SafeAllowance(safe, allowance)) => {
                            tracing::debug!(%safe, %allowance, "safe allowance changed");
                            let _ = event_tx
                                .broadcast_direct(ChainEvent::SafeAllowanceChanged(safe, allowance))
                                .await;
                        }
                        Ok(SubscribedEventType::HealthCheck | SubscribedEventType::HeadCheck) => {}
                        Ok(SubscribedEventType::ReconcileChannels) => {
                            reconciler.spawn_pass();
                        }
                        Ok(SubscribedEventType::SnapshotComplete { missing, .. }) => {
                            tracing::debug!(missing = missing.len(), "graph snapshot delivered");
                            if !missing.is_empty() {
                                reconciler.spawn_sweep(missing);
                            }
                        }
                        #[cfg(feature = "telemetry")]
                        Ok(SubscribedEventType::MetricsRefresh) => {}
                        Err(SubscriptionError { subscription, error }) => {
                            tracing::error!(subscription, %error, "error in chain subscription");
                        }
                    }
                }
            })
            .await;

            // Do not overwrite connection failures or a dropped connector when the task is aborted.
            set_subscription_health(&health, false, true);
        });

        connection_ready_rx
            .timeout(futures_time::time::Duration::from(timeout))
            .map(|res| match res {
                Ok(Ok(Ok(_))) => Ok(abort_handle),
                Ok(Ok(Err(error))) => {
                    abort_handle.abort();
                    Err(ConnectorError::from(error))
                }
                Ok(Err(_)) => {
                    abort_handle.abort();
                    Err(ConnectorError::InvalidState("failed to determine connection state"))
                }
                Err(_) => {
                    abort_handle.abort();
                    tracing::error!(
                        accounts = format!("{}/{min_accounts}", sync_progress.0.load(AtomicOrdering::Relaxed)),
                        open_channels = format!("{}/{min_channels}", sync_progress.1.load(AtomicOrdering::Relaxed)),
                        ?timeout,
                        "timed out syncing the on-chain graph from Blokli"
                    );
                    Err(ConnectorError::ConnectionTimeout)
                }
            })
            .await
    }

    /// Connects to the chain using the underlying client, syncs all on-chain data,
    /// and subscribes for all future updates.
    ///
    /// If the connection does not finish within
    /// [`BlockchainConnectorConfig::connection_timeout`](BlockchainConnectorConfig)
    /// the [`ConnectorError::ConnectionTimeout`] error is returned.
    ///
    /// Most of the operations with the Connector will fail if it is not connected first.
    ///
    /// There are some notable exceptions that DO NOT require a prior call to `connect`:
    /// - all the [`ChainValues`](hopr_api::chain::ChainValues) methods,
    /// - all the [`ChainReadSafeOperations`](hopr_api::chain::ChainReadSafeOperations) methods,
    /// - all the [`ChainWriteSafeOperations`](hopr_api::chain::ChainWriteSafeOperations) methods,
    /// - [`me`](hopr_api::chain::ChainReadChannelOperations::me)
    ///
    /// If you wish to only call operations from the above Chain APIs, consider constructing
    /// the [`HoprBlockchainReader`](crate::HoprBlockchainReader) instead.
    pub async fn connect(&mut self) -> Result<(), ConnectorError> {
        if self
            .connection_handle
            .as_ref()
            .filter(|handle| !handle.is_aborted())
            .is_some()
        {
            return Err(ConnectorError::InvalidState("connector is already connected"));
        }

        self.health.store(ChainHealthState::Connecting, AtomicOrdering::Relaxed);

        let abort_handle = match self
            .do_connect(self.cfg.connection_sync_timeout.max(MIN_CONNECTION_TIMEOUT))
            .await
        {
            Ok(handle) => handle,
            Err(e @ ConnectorError::ServerNotHealthy) => {
                self.health
                    .store(ChainHealthState::ServerNotHealthy, AtomicOrdering::Relaxed);
                return Err(e);
            }
            Err(e @ ConnectorError::ConnectionTimeout) => {
                self.health
                    .store(ChainHealthState::SyncTimedOut, AtomicOrdering::Relaxed);
                return Err(e);
            }
            Err(e) => {
                self.health
                    .store(ChainHealthState::ConnectionFailed, AtomicOrdering::Relaxed);
                return Err(e);
            }
        };

        self.connection_handle = Some(abort_handle);
        self.head_health.start();
        // Only transition to Ready if still Connecting — the subscription task
        // may have already set SubscriptionEnded in a race.
        let _ = self.health.compare_exchange(
            ChainHealthState::Connecting,
            ChainHealthState::Ready,
            AtomicOrdering::Relaxed,
            AtomicOrdering::Relaxed,
        );

        tracing::info!(node = %self.chain_key.public().to_address(), "connected to chain as node");
        Ok(())
    }

    /// Runs one chain state gauge refresh, outside the periodic tick.
    ///
    /// A test hook: the gauges normally refresh every 60 seconds from the connected workflow, which
    /// a test cannot wait for. Requires the `telemetry` feature.
    #[cfg(all(feature = "testing", feature = "telemetry"))]
    pub async fn refresh_chain_state_metrics(&self)
    where
        C: BlokliQueryClient + BlokliSubscriptionClient + Send + Sync + 'static,
        B: Backend + Send + Sync + 'static,
    {
        crate::metrics::refresh_chain_gauges(
            self.client.clone(),
            self.backend.clone(),
            self.graph.clone(),
            self.chain_key.public().to_address(),
            std::sync::Arc::new(crate::metrics::InfoFreshness::default()),
        )
        .await;
    }

    /// Returns the reference to the underlying client.
    pub fn client(&self) -> &C {
        self.client.as_ref()
    }

    /// Checks if the connector is [connected](HoprBlockchainConnector::connect) to the chain.
    pub fn is_connected(&self) -> bool {
        self.check_connection_state().is_ok()
    }
}

impl<B, C, P> HoprBlockchainConnector<C, B, P, P::TxRequest>
where
    C: BlokliTransactionClient + BlokliQueryClient + Send + Sync + 'static,
    P: PayloadGenerator + Send + Sync,
    P::TxRequest: Send + Sync,
{
    async fn send_tx<'a>(
        &'a self,
        tx_req: P::TxRequest,
        custom_tx_multiplier: Option<u32>,
        custom_signer: Option<ChainKeypair>,
        operation: &'static str,
    ) -> Result<impl Future<Output = Result<ChainReceipt, ConnectorError>> + Send + 'a, ConnectorError> {
        let chain_info = self.query_cached_chain_info().await?;
        let tx_timeout = tx_confirm_timeout(
            custom_tx_multiplier.unwrap_or(self.cfg.tx_timeout_multiplier),
            chain_info.finality,
            chain_info.expected_block_time,
            self.cfg.tx_timeout_floor,
        );
        // `ComponentStatus` has no way to say "probing" without a breaking change, so a stalled write
        // path is gated here: once reported healthy again, only one write goes out until it resolves.
        // Checked right before handing the write to the sequencer, which releases or re-checks this
        // admission at every later point where it could otherwise be lost or go stale.
        let Some(admission) = self.write_health.try_admit() else {
            return Err(ConnectorError::InvalidState(
                "the write path is probing after a stall; wait for the outstanding write to resolve",
            ));
        };
        Ok(self
            .sequencer
            .enqueue_transaction(tx_req, tx_timeout, custom_signer, operation, admission)
            .await?
            .and_then(move |tx| {
                // A confirmed transaction can still have reverted inside its Safe execution, so the
                // outcome is recorded here, where that result is known.
                record_tx_outcome(
                    operation,
                    PHASE_TRACK,
                    sequencer::confirmed_outcome(tx.safe_execution.as_ref().map(|exec| exec.success)),
                );
                if let Some(tx_exec) = tx.safe_execution
                    && !tx_exec.success
                {
                    return futures::future::err(ConnectorError::InnerTxFailed(
                        tx_exec.revert_reason.unwrap_or("n/a".into()),
                    ));
                }
                futures::future::ready(
                    ChainReceipt::from_str(&tx.transaction_hash.0)
                        .map_err(|_| ConnectorError::TypeConversion("invalid tx hash".into())),
                )
            }))
    }
}

impl<C, B, P, R> HoprBlockchainConnector<C, B, P, R> {
    /// Current operational state of the connector's live chain workflow.
    ///
    /// `Running` means the required subscriptions are operational, writes get an answer, and the chain
    /// head keeps advancing. `Degraded` covers startup, incomplete synchronization, subscription
    /// retries, a chain head that stopped advancing (see [`HeadStallConfig`]) or a stalled write path
    /// (see [`WriteStallConfig`]). `Failed` means a required subscription ended or the connection
    /// workflow cannot run. Reconnection is required after terminal failure. Metadata and cached reads
    /// may remain available in that state.
    ///
    /// This reads the existing atomic lifecycle; diagnostic collection errors do not change it.
    /// [`component_status`](hopr_api::node::ComponentStatusReporter::component_status) retains the
    /// more detailed status and reason for existing callers.
    pub fn component_state(&self) -> hopr_api::ComponentState {
        match self.health.load(AtomicOrdering::Relaxed).into() {
            hopr_api::ComponentState::Running
                if self.head_health.stall().is_some() || self.write_health.is_stalled() =>
            {
                hopr_api::ComponentState::Degraded
            }
            state => state,
        }
    }
}

impl<B, C, P, R> hopr_api::node::ComponentStatusReporter for HoprBlockchainConnector<C, B, P, R> {
    fn component_status(&self) -> hopr_api::node::ComponentStatus {
        match self.health.load(AtomicOrdering::Relaxed).into() {
            // The head comes first: a chain that does not move explains why its writes are not confirmed.
            hopr_api::node::ComponentStatus::Ready => match self.head_health.stall() {
                Some(HeadStall::Stuck(block)) => hopr_api::node::ComponentStatus::Degraded(
                    format!("the indexed chain head is not advancing (stuck at block {block})").into(),
                ),
                Some(HeadStall::Unreadable) => {
                    hopr_api::node::ComponentStatus::Degraded("the indexed chain head cannot be read".into())
                }
                None if self.write_health.is_stalled() => {
                    hopr_api::node::ComponentStatus::Degraded("chain writes are not being confirmed".into())
                }
                None => hopr_api::node::ComponentStatus::Ready,
            },
            status => status,
        }
    }
}

impl<B, C, P, R> HoprBlockchainConnector<C, R, B, P> {
    #[inline]
    pub(crate) fn check_connection_state(&self) -> Result<(), ConnectorError> {
        self.connection_handle
            .as_ref()
            .filter(|handle| !handle.is_aborted()) // Do a safety check
            .ok_or_else(|| ConnectorError::InvalidState("connector is not connected"))
            .map(|_| ())
    }

    /// Invalidates all cached on-chain data.
    pub fn invalidate_caches(&self) {
        self.channel_by_parties.invalidate_all();
        self.channel_by_id.invalidate_all();
        self.packet_to_chain.invalidate_all();
        self.chain_to_packet.invalidate_all();
        self.values.invalidate_all();
    }
}

impl<B, C, P, R> Drop for HoprBlockchainConnector<C, R, B, P> {
    fn drop(&mut self) {
        self.health.store(ChainHealthState::Dropped, AtomicOrdering::Relaxed);
        self.events.0.close();
        if let Some(abort_handle) = self.connection_handle.take() {
            abort_handle.abort();
        }
    }
}

impl<B, C, P, R> HoprBlockchainConnector<C, B, P, R>
where
    B: Backend + Send + Sync + 'static,
    C: Send + Sync,
    P: Send + Sync,
    R: Send + Sync,
{
    /// Returns a [`PathAddressResolver`] using this connector.
    pub fn as_path_resolver(&self) -> ChainPathResolver<'_, Self> {
        self.into()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use blokli_client::BlokliTestState;
    use hex_literal::hex;
    use hopr_api::{chain::ChainWriteTicketOperations, types::chain::contract_addresses_for_network};
    use rstest::rstest;

    use super::*;
    use crate::{
        InMemoryBackend,
        testing::{BlokliTestStateBuilder, ChainMutator, FullStateEmulator},
    };

    pub const PRIVATE_KEY_1: [u8; 32] = hex!("c14b8faa0a9b8a5fa4453664996f23a7e7de606d42297d723fc4a794f375e260");
    pub const PRIVATE_KEY_2: [u8; 32] = hex!("492057cf93e99b31d2a85bc5e98a9c3aa0021feec52c227cc8170e8f7d047775");
    pub const MODULE_ADDR: [u8; 20] = hex!("1111111111111111111111111111111111111111");

    #[test]
    fn default_config_should_fit_gnosis_chain_timeouts() {
        let cfg = BlockchainConnectorConfig::default();
        // Gnosis Chain: 5 s blocks. Blokli's unmined timeout is 45 s by default.
        let blokli_unmined_timeout = Duration::from_secs(45);
        assert_eq!(4, cfg.tx_timeout_multiplier);
        assert_eq!(Duration::from_mins(1), cfg.tx_timeout_floor);
        // The wait stays above Blokli's unmined timeout for every finality, from 1 block upwards.
        for finality in 1..=10 {
            assert!(
                tx_confirm_timeout(
                    cfg.tx_timeout_multiplier,
                    finality,
                    Duration::from_secs(5),
                    cfg.tx_timeout_floor
                ) > blokli_unmined_timeout,
                "finality {finality}"
            );
        }
        assert_eq!(Duration::from_mins(2), cfg.nonce_gap_tolerance);
        assert!(cfg.nonce_gap_tolerance > blokli_unmined_timeout);
    }

    #[tokio::test]
    async fn poll_chain_head_should_ignore_a_negative_block_number_instead_of_recording_block_zero() {
        let client = BlokliTestStateBuilder::default().build_static_client();
        client.hidden_state_update(|state| state.chain_info.block_number = -1);

        // `stall_after` has a floor of 1 second (`head_health::MIN_STALL_AFTER`).
        let head_health = std::sync::Arc::new(HeadHealth::new(HeadStallConfig {
            poll_interval: Duration::from_millis(10),
            stall_after: Some(Duration::from_secs(1)),
        }));
        head_health.start();

        poll_chain_head(std::sync::Arc::new(client), head_health.clone()).await;
        tokio::time::sleep(Duration::from_millis(1100)).await;

        assert_eq!(
            head_health.stall(),
            Some(HeadStall::Unreadable),
            "a negative block number must count as a failed read, not block zero"
        );
    }

    #[rstest]
    #[case::finality_one_is_raised_to_the_floor(4, 1, 5, 60, 60)]
    #[case::finality_three_already_reaches_the_floor(4, 3, 5, 60, 60)]
    #[case::a_long_finality_is_not_capped(4, 84, 5, 60, 1680)]
    #[case::the_channel_multiplier_applies(8, 3, 5, 60, 120)]
    #[case::a_zero_multiplier_counts_as_one(0, 1, 5, 0, 5)]
    #[case::the_floor_can_be_lowered_for_fast_test_chains(4, 1, 1, 0, 4)]
    #[case::never_below_the_minimum_confirm_timeout(1, 1, 0, 0, 1)]
    fn tx_confirm_timeout_should_not_drop_below_the_floor(
        #[case] multiplier: u32,
        #[case] finality: u32,
        #[case] block_secs: u64,
        #[case] floor_secs: u64,
        #[case] expected_secs: u64,
    ) {
        assert_eq!(
            Duration::from_secs(expected_secs),
            tx_confirm_timeout(
                multiplier,
                finality,
                Duration::from_secs(block_secs),
                Duration::from_secs(floor_secs)
            )
        );
    }

    pub type TestConnector<C> = HoprBlockchainConnector<
        C,
        InMemoryBackend,
        SafePayloadGenerator,
        <SafePayloadGenerator as PayloadGenerator>::TxRequest,
    >;

    pub fn create_connector<C>(blokli_client: C) -> anyhow::Result<TestConnector<C>>
    where
        C: BlokliQueryClient + BlokliTransactionClient + BlokliSubscriptionClient + Send + Sync + 'static,
    {
        let ckp = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;

        Ok(HoprBlockchainConnector::new(
            ckp.clone(),
            Default::default(),
            blokli_client,
            InMemoryBackend::default(),
            SafePayloadGenerator::new(
                &ckp,
                contract_addresses_for_network("piz-palu-staging").unwrap().1,
                MODULE_ADDR.into(),
            ),
        ))
    }

    #[tokio::test]
    async fn connector_should_connect() -> anyhow::Result<()> {
        let blokli_client = BlokliTestStateBuilder::default().build_static_client();

        let mut connector = create_connector(blokli_client)?;
        connector.connect().await?;

        assert!(connector.is_connected());

        Ok(())
    }

    #[tokio::test]
    async fn connector_should_not_connect_when_blokli_not_healthy() -> anyhow::Result<()> {
        let state = BlokliTestState {
            health: "DOWN".into(),
            ..Default::default()
        };

        let blokli_client = BlokliTestStateBuilder::from(state).build_static_client();

        let mut connector = create_connector(blokli_client)?;

        let res = connector.connect().await;

        assert!(matches!(res, Err(ConnectorError::ServerNotHealthy)));
        assert!(!connector.is_connected());

        Ok(())
    }

    #[tokio::test]
    async fn connector_should_handle_inner_tx_failure_during_redemption() -> anyhow::Result<()> {
        let offchain_key_1 = OffchainKeypair::from_secret(&hex!(
            "60741b83b99e36aa0c1331578156e16b8e21166d01834abb6c64b103f885734d"
        ))?;
        let account_1 = AccountEntry {
            public_key: *offchain_key_1.public(),
            chain_addr: ChainKeypair::from_secret(&PRIVATE_KEY_1)?.public().to_address(),
            entry_type: AccountType::NotAnnounced,
            safe_address: Some([1u8; Address::SIZE].into()),
            key_id: 1.into(),
        };
        let offchain_key_2 = OffchainKeypair::from_secret(&hex!(
            "71bf1f42ebbfcd89c3e197a3fd7cda79b92499e509b6fefa0fe44d02821d146a"
        ))?;
        let account_2 = AccountEntry {
            public_key: *offchain_key_2.public(),
            chain_addr: ChainKeypair::from_secret(&PRIVATE_KEY_2)?.public().to_address(),
            entry_type: AccountType::NotAnnounced,
            safe_address: Some([2u8; Address::SIZE].into()),
            key_id: 2.into(),
        };

        let channel_1 = ChannelEntry::builder()
            .between(
                &ChainKeypair::from_secret(&PRIVATE_KEY_2)?,
                &ChainKeypair::from_secret(&PRIVATE_KEY_1)?,
            )
            .amount(10)
            .ticket_index(1)
            .status(ChannelStatus::Open)
            .epoch(1)
            .build()?;

        let blokli_client = BlokliTestStateBuilder::default()
            .with_accounts([
                (account_1, HoprBalance::new_base(100), XDaiBalance::new_base(1)),
                (account_2, HoprBalance::new_base(100), XDaiBalance::new_base(1)),
            ])
            .with_channels([channel_1])
            .with_hopr_network_chain_info("piz-palu-staging")
            .build_dynamic_client_with_mutator(ChainMutator::new(
                move |_: &[u8], state: &mut BlokliTestState| -> Result<(), blokli_client::errors::BlokliClientError> {
                    // Update the channel ticket index, without the client noticing the change
                    // This will cause the transaction to be rejected in the Emulator, and
                    // not by the checks performed by the Connector before the redemption.
                    if let Some(c) = state.get_channel_by_id_mut(&(*channel_1.get_id()).into()) {
                        c.ticket_index = blokli_client::api::types::Uint64("2".into());
                        Ok(())
                    } else {
                        Err(blokli_client::errors::ErrorKind::MockClientError(anyhow::anyhow!(
                            "channel unexpectedly not found"
                        ))
                        .into())
                    }
                },
                FullStateEmulator::new(MODULE_ADDR.into()),
            ))
            .with_tx_simulation_delay(Duration::from_millis(100))
            .with_use_internal_txs(true);

        let mut connector = create_connector(blokli_client.clone())?;
        connector.connect().await?;

        let hkc1 = ChainKeypair::from_secret(&hex!(
            "e17fe86ce6e99f4806715b0c9412f8dad89334bf07f72d5834207a9d8f19d7f8"
        ))?;
        let hkc2 = ChainKeypair::from_secret(&hex!(
            "492057cf93e99b31d2a85bc5e98a9c3aa0021feec52c227cc8170e8f7d047775"
        ))?;

        let ticket = TicketBuilder::default()
            .counterparty(&ChainKeypair::from_secret(&PRIVATE_KEY_1)?)
            .amount(1)
            .index(1)
            .channel_epoch(1)
            .eth_challenge(
                Challenge::from_hint_and_share(
                    &HalfKeyChallenge::new(hkc1.public().as_ref()),
                    &HalfKeyChallenge::new(hkc2.public().as_ref()),
                )?
                .to_ethereum_challenge(),
            )
            .build_signed(&ChainKeypair::from_secret(&PRIVATE_KEY_2)?, &Hash::default())?
            .into_acknowledged(Response::from_half_keys(
                &HalfKey::try_from(hkc1.secret().as_ref())?,
                &HalfKey::try_from(hkc2.secret().as_ref())?,
            )?)
            .into_redeemable(&ChainKeypair::from_secret(&PRIVATE_KEY_1)?, &Hash::default())?;

        let res = connector.redeem_ticket(ticket).await?;
        let err = res.await;
        assert!(matches!(err, Err(hopr_api::chain::TicketRedeemError::Rejected(_, _))));

        Ok(())
    }

    #[test]
    fn shared_component_states_follow_the_live_chain_lifecycle() {
        use hopr_api::ComponentState;
        for (lifecycle, expected) in [
            (ChainHealthState::Ready, ComponentState::Running),
            (ChainHealthState::WaitingForConnection, ComponentState::Degraded),
            (ChainHealthState::Connecting, ComponentState::Degraded),
            (ChainHealthState::SyncTimedOut, ComponentState::Degraded),
            (ChainHealthState::SubscriptionDegraded, ComponentState::Degraded),
            (ChainHealthState::SubscriptionEnded, ComponentState::Failed),
            (ChainHealthState::ServerNotHealthy, ComponentState::Failed),
            (ChainHealthState::ConnectionFailed, ComponentState::Failed),
            (ChainHealthState::Dropped, ComponentState::Failed),
        ] {
            assert_eq!(ComponentState::from(lifecycle), expected);
        }
    }

    #[tokio::test]
    async fn component_state_observes_existing_lifecycle_transitions_and_recovery() -> anyhow::Result<()> {
        use hopr_api::ComponentState;
        let client = BlokliTestStateBuilder::default().build_static_client();
        let mut connector = create_connector(client)?;
        assert_eq!(connector.component_state(), ComponentState::Degraded);
        connector.connect().await?;
        assert_eq!(connector.component_state(), ComponentState::Running);
        connector
            .health
            .store(ChainHealthState::SubscriptionDegraded, AtomicOrdering::Relaxed);
        assert_eq!(connector.component_state(), ComponentState::Degraded);
        set_subscription_health(&connector.health, false, false);
        assert_eq!(connector.component_state(), ComponentState::Running);
        set_subscription_health(&connector.health, false, true);
        assert_eq!(connector.component_state(), ComponentState::Failed);
        set_subscription_health(&connector.health, false, false);
        assert_eq!(
            connector.component_state(),
            ComponentState::Failed,
            "an ended subscription needs reconnecting"
        );
        Ok(())
    }

    #[cfg(feature = "serde")]
    #[tokio::test]
    async fn opaque_chain_dumps_include_operational_state_independently_of_read_coverage() -> anyhow::Result<()> {
        use hopr_api::ComponentState;
        async fn snapshot<T: hopr_api::StateDump>(source: T) -> anyhow::Result<serde_json::Value> {
            Ok(serde_json::to_value(source.dump().await?)?)
        }
        let client = BlokliTestStateBuilder::default().build_static_client();
        let mut connector = create_connector(client)?;
        let safe = Address::from([99; 20]);
        let degraded = snapshot(connector.state_view(safe, None)).await?;
        assert_eq!(
            degraded["state"]["component_state"],
            serde_json::to_value(ComponentState::Degraded)?
        );
        assert_eq!(degraded["reason"], "chain_component_degraded");
        assert_eq!(degraded["analysis_required"], true);
        connector.connect().await?;
        let running = snapshot(connector.state_view(safe, None)).await?;
        assert_eq!(
            running["state"]["component_state"],
            serde_json::to_value(ComponentState::Running)?
        );
        set_subscription_health(&connector.health, false, true);
        let failed = snapshot(connector.state_view(safe, None)).await?;
        assert_eq!(
            failed["state"]["component_state"],
            serde_json::to_value(ComponentState::Failed)?
        );
        assert_eq!(failed["reason"], "chain_component_failed");
        assert_eq!(failed["analysis_required"], true);
        Ok(())
    }

    #[test]
    fn chain_health_all_variants_convert_to_component_status() {
        use hopr_api::node::ComponentStatus;
        let variants = [
            ChainHealthState::Ready,
            ChainHealthState::WaitingForConnection,
            ChainHealthState::Connecting,
            ChainHealthState::SubscriptionEnded,
            ChainHealthState::SyncTimedOut,
            ChainHealthState::ServerNotHealthy,
            ChainHealthState::ConnectionFailed,
            ChainHealthState::Dropped,
            ChainHealthState::SubscriptionDegraded,
        ];
        for state in variants {
            let _: ComponentStatus = state.into();
        }
    }

    #[test]
    fn chain_health_ready_maps_to_component_ready() {
        use hopr_api::node::ComponentStatus;
        let status: ComponentStatus = ChainHealthState::Ready.into();
        assert!(status.is_ready());
    }

    fn subscription_health(status: SubscriptionStatus) -> SubscriptionHealth {
        SubscriptionHealth {
            status,
            status_since: std::time::Instant::now(),
            last_transport_activity: None,
            last_update: None,
            failures: 0,
            last_problem: None,
            connections: 0,
        }
    }

    #[test]
    fn only_stalled_rejected_or_ended_subscriptions_count_as_failing() {
        use blokli_client::SubscriptionEnd;

        let failing = [
            SubscriptionStatus::Stalled,
            SubscriptionStatus::Rejected,
            SubscriptionStatus::Ended(SubscriptionEnd::Completed),
            SubscriptionStatus::Ended(SubscriptionEnd::Failed),
        ];
        for status in failing {
            assert!(
                subscription_is_failing(&subscription_health(status.clone())),
                "{status:?}"
            );
        }

        // A short outage is retried by the client and must not flip the chain health back and forth.
        let working = [
            SubscriptionStatus::Connecting,
            SubscriptionStatus::Healthy,
            SubscriptionStatus::Degraded,
            SubscriptionStatus::Recovered {
                outage: Duration::from_secs(3),
            },
            SubscriptionStatus::Untracked,
        ];
        for status in working {
            assert!(
                !subscription_is_failing(&subscription_health(status.clone())),
                "{status:?}"
            );
        }
    }

    #[test]
    fn a_failing_subscription_degrades_a_ready_chain_and_recovery_restores_it() {
        assert_eq!(
            chain_health_after_check(ChainHealthState::Ready, true, false),
            Some(ChainHealthState::SubscriptionDegraded)
        );
        assert_eq!(
            chain_health_after_check(ChainHealthState::SubscriptionDegraded, false, false),
            Some(ChainHealthState::Ready)
        );
        assert_eq!(chain_health_after_check(ChainHealthState::Ready, false, false), None);
        assert_eq!(
            chain_health_after_check(ChainHealthState::SubscriptionDegraded, true, false),
            None
        );
    }

    #[test]
    fn subscription_health_never_overrides_the_connection_state() {
        let connection_states = [
            ChainHealthState::WaitingForConnection,
            ChainHealthState::Connecting,
            ChainHealthState::SubscriptionEnded,
            ChainHealthState::SyncTimedOut,
            ChainHealthState::ServerNotHealthy,
            ChainHealthState::ConnectionFailed,
            ChainHealthState::Dropped,
        ];
        for state in connection_states {
            assert_eq!(chain_health_after_check(state, true, false), None, "{state:?}");
            assert_eq!(chain_health_after_check(state, false, false), None, "{state:?}");
        }
    }

    #[test]
    fn untracked_subscriptions_restore_a_degraded_chain() {
        let subscriptions = [
            SubscriptionHealthHandle::untracked("accounts"),
            SubscriptionHealthHandle::untracked("graph"),
        ];

        let health = AtomicChainHealthState::new(ChainHealthState::SubscriptionDegraded);
        update_chain_health(&health, &subscriptions, &mut [None, None]);
        assert_eq!(health.load(AtomicOrdering::Relaxed), ChainHealthState::Ready);

        update_chain_health(&health, &subscriptions, &mut [None, None]);
        assert_eq!(health.load(AtomicOrdering::Relaxed), ChainHealthState::Ready);
    }

    #[tokio::test]
    async fn untracked_streams_end_without_waiting_for_health_checks() {
        #[derive(Debug, PartialEq)]
        enum Event {
            Update,
            Check,
        }
        let handles = [SubscriptionHealthHandle::untracked("accounts")];
        let health = std::sync::Arc::new(AtomicChainHealthState::new(ChainHealthState::Ready));
        let (tx, rx) = futures::channel::mpsc::unbounded::<Result<Event, ()>>();
        let events = with_health_checks(
            with_subscription_end(rx, "accounts", health.clone()),
            futures::stream::repeat_with(|| Ok(Event::Check)),
        );
        futures::pin_mut!(events);

        // The health checks run while a subscription is idle.
        assert_eq!(events.next().await, Some(Ok(Event::Check)));
        update_chain_health(&health, &handles, &mut [None]);
        assert_eq!(health.load(AtomicOrdering::Relaxed), ChainHealthState::Ready);
        tx.unbounded_send(Ok(Event::Update)).unwrap();
        drop(tx);

        tokio::time::timeout(Duration::from_secs(1), async {
            let mut updates = 0;
            while let Some(event) = events.next().await {
                // A broken completion path would otherwise spin on ready ticks and starve the timeout.
                tokio::task::yield_now().await;
                match event.unwrap() {
                    Event::Update => updates += 1,
                    Event::Check => update_chain_health(&health, &handles, &mut [None]),
                }
            }
            assert_eq!(updates, 1);
        })
        .await
        .expect("health checks must not keep ended subscriptions alive");
        assert_eq!(
            health.load(AtomicOrdering::Relaxed),
            ChainHealthState::SubscriptionEnded
        );
        assert!(matches!(handles[0].get().status, SubscriptionStatus::Untracked));
    }

    #[tokio::test]
    async fn untracked_streams_can_end_at_different_times() {
        let health = std::sync::Arc::new(AtomicChainHealthState::new(ChainHealthState::Ready));
        let (accounts_tx, accounts) = futures::channel::mpsc::unbounded::<Result<&str, ()>>();
        let (graph_tx, graph) = futures::channel::mpsc::unbounded::<Result<&str, ()>>();
        let handles = [
            SubscriptionHealthHandle::untracked("accounts"),
            SubscriptionHealthHandle::untracked("graph"),
        ];
        let streams = (
            with_subscription_end(accounts, "accounts", health.clone()),
            with_subscription_end(graph, "graph", health.clone()),
        )
            .merge();
        let events = with_health_checks(streams, futures::stream::pending());
        futures::pin_mut!(events);
        drop(accounts_tx);
        assert!(events.next().now_or_never().is_none());
        assert_eq!(
            health.load(AtomicOrdering::Relaxed),
            ChainHealthState::SubscriptionEnded
        );
        update_chain_health(&health, &handles, &mut [None, None]);
        assert_eq!(
            health.load(AtomicOrdering::Relaxed),
            ChainHealthState::SubscriptionEnded
        );
        graph_tx.unbounded_send(Ok("last graph update")).unwrap();
        drop(graph_tx);
        tokio::time::timeout(Duration::from_secs(1), async {
            assert_eq!(events.next().await, Some(Ok("last graph update")));
            assert_eq!(events.next().await, None);
        })
        .await
        .expect("all ended streams must complete without a timer tick");
    }

    #[tokio::test]
    async fn one_ended_stream_is_unavailable_while_another_remains_open() {
        let health = std::sync::Arc::new(AtomicChainHealthState::new(ChainHealthState::Ready));
        let (tx, rx) = futures::channel::mpsc::unbounded::<Result<&str, ()>>();
        let subscriptions = (
            with_subscription_end(futures::stream::empty(), "graph", health.clone()),
            with_subscription_end(rx, "accounts", health.clone()),
        )
            .merge();
        let events = with_health_checks(subscriptions, futures::stream::pending());
        futures::pin_mut!(events);
        // Polling observes the ended graph even though accounts is still pending.
        assert!(events.next().now_or_never().is_none());
        let status: hopr_api::node::ComponentStatus = health.load(AtomicOrdering::Relaxed).into();
        assert!(status.is_unavailable());

        // A healthy/untracked check cannot revive a permanently ended feed.
        update_chain_health(&health, &[SubscriptionHealthHandle::untracked("accounts")], &mut [None]);
        assert_eq!(
            health.load(AtomicOrdering::Relaxed),
            ChainHealthState::SubscriptionEnded
        );
        tx.unbounded_send(Ok("account update")).unwrap();
        assert_eq!(events.next().await, Some(Ok("account update")));
        assert!(events.next().now_or_never().is_none());
    }

    #[test]
    fn subscription_logs_include_additional_failures_and_individual_recovery() {
        use std::sync::{Arc, Mutex};

        use tracing::{Event, Metadata, Subscriber, field::Visit, span};

        #[derive(Clone, Default)]
        struct Logs(Arc<Mutex<Vec<String>>>);
        impl Subscriber for Logs {
            fn enabled(&self, _: &Metadata<'_>) -> bool {
                true
            }

            fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
                span::Id::from_u64(1)
            }

            fn record(&self, _: &span::Id, _: &span::Record<'_>) {}

            fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

            fn enter(&self, _: &span::Id) {}

            fn exit(&self, _: &span::Id) {}

            fn event(&self, event: &Event<'_>) {
                struct Fields(String);
                impl Visit for Fields {
                    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                        use std::fmt::Write;
                        write!(&mut self.0, "{}={value:?} ", field.name()).unwrap();
                    }
                }
                let mut fields = Fields(String::new());
                event.record(&mut fields);
                self.0.lock().unwrap().push(fields.0);
            }
        }
        let logs = Logs::default();
        tracing::subscriber::with_default(logs.clone(), || {
            let health = AtomicChainHealthState::new(ChainHealthState::Ready);
            let mut previous = [None, None];
            let mut check = |accounts, graph| {
                update_chain_health_from_snapshots(
                    &health,
                    [
                        ("accounts", subscription_health(accounts)),
                        ("graph", subscription_health(graph)),
                    ],
                    &mut previous,
                );
                health.load(AtomicOrdering::Relaxed)
            };
            assert_eq!(
                check(SubscriptionStatus::Stalled, SubscriptionStatus::Healthy),
                ChainHealthState::SubscriptionDegraded
            );
            // Both feeds are inspected even when the first is already failing.
            assert_eq!(
                check(SubscriptionStatus::Stalled, SubscriptionStatus::Rejected),
                ChainHealthState::SubscriptionDegraded
            );
            assert_eq!(
                check(SubscriptionStatus::Stalled, SubscriptionStatus::Rejected),
                ChainHealthState::SubscriptionDegraded
            );
            // Individual recovery is logged while the other feed keeps the chain degraded.
            assert_eq!(
                check(SubscriptionStatus::Healthy, SubscriptionStatus::Rejected),
                ChainHealthState::SubscriptionDegraded
            );
            assert_eq!(
                check(SubscriptionStatus::Healthy, SubscriptionStatus::Healthy),
                ChainHealthState::Ready
            );
        });
        let entries = logs.0.lock().unwrap();
        assert_eq!(
            entries.len(),
            4,
            "unchanged failures must not repeat warnings: {entries:?}"
        );
        assert!(entries[0].contains("accounts") && entries[0].contains("Stalled"));
        assert!(entries[1].contains("graph") && entries[1].contains("Rejected"));
        assert!(entries[2].contains("accounts") && entries[2].contains("recovering"));
        assert!(entries[3].contains("graph") && entries[3].contains("recovering"));
    }

    #[test]
    fn ended_subscriptions_preserve_connection_errors_and_prevent_recovery() {
        for state in [
            ChainHealthState::Connecting,
            ChainHealthState::Ready,
            ChainHealthState::SubscriptionDegraded,
        ] {
            let health = AtomicChainHealthState::new(state);
            set_subscription_health(&health, false, true);
            assert_eq!(
                health.load(AtomicOrdering::Relaxed),
                ChainHealthState::SubscriptionEnded
            );
            set_subscription_health(&health, false, false);
            assert_eq!(
                health.load(AtomicOrdering::Relaxed),
                ChainHealthState::SubscriptionEnded
            );
        }
        for state in [
            ChainHealthState::WaitingForConnection,
            ChainHealthState::SyncTimedOut,
            ChainHealthState::ServerNotHealthy,
            ChainHealthState::ConnectionFailed,
            ChainHealthState::Dropped,
        ] {
            let health = AtomicChainHealthState::new(state);
            set_subscription_health(&health, true, true);
            assert_eq!(health.load(AtomicOrdering::Relaxed), state);
        }
    }

    #[test]
    fn chain_health_degraded_states() {
        use hopr_api::node::ComponentStatus;
        let s: ComponentStatus = ChainHealthState::SubscriptionDegraded.into();
        assert!(s.is_degraded());
        let s: ComponentStatus = ChainHealthState::SyncTimedOut.into();
        assert!(s.is_degraded());
    }

    #[test]
    fn chain_health_unavailable_states() {
        use hopr_api::node::ComponentStatus;
        let s: ComponentStatus = ChainHealthState::SubscriptionEnded.into();
        assert!(s.is_unavailable());
        let s: ComponentStatus = ChainHealthState::ServerNotHealthy.into();
        assert!(s.is_unavailable());
        let s: ComponentStatus = ChainHealthState::ConnectionFailed.into();
        assert!(s.is_unavailable());
        let s: ComponentStatus = ChainHealthState::Dropped.into();
        assert!(s.is_unavailable());
    }

    #[test]
    fn chain_health_initializing_states() {
        use hopr_api::node::ComponentStatus;
        let s: ComponentStatus = ChainHealthState::WaitingForConnection.into();
        assert!(s.is_initializing());
        let s: ComponentStatus = ChainHealthState::Connecting.into();
        assert!(s.is_initializing());
    }

    #[tokio::test]
    async fn connector_health_starts_as_initializing() -> anyhow::Result<()> {
        use hopr_api::node::ComponentStatusReporter;
        let blokli_client = BlokliTestStateBuilder::default().build_static_client();
        let connector = create_connector(blokli_client)?;
        assert!(connector.component_status().is_initializing());
        Ok(())
    }

    /// The gauge refresh reads the chain on its own; it must not touch the reported chain state.
    #[cfg(feature = "telemetry")]
    #[tokio::test]
    async fn a_gauge_refresh_leaves_the_chain_component_status_untouched() -> anyhow::Result<()> {
        use hopr_api::{ComponentState, node::ComponentStatusReporter};

        let client = BlokliTestStateBuilder::default()
            .with_hopr_network_chain_info("piz-palu-staging")
            .build_static_client();
        let mut connector = create_connector(client.clone())?;
        connector.connect().await?;
        assert_eq!(ComponentState::Running, connector.component_state());
        assert!(matches!(
            connector.component_status(),
            hopr_api::node::ComponentStatus::Ready
        ));

        crate::metrics::refresh_chain_gauges(
            std::sync::Arc::new(client),
            connector.backend.clone(),
            connector.graph.clone(),
            connector.chain_key.public().to_address(),
            std::sync::Arc::new(crate::metrics::InfoFreshness::default()),
        )
        .await;

        assert_eq!(
            ComponentState::Running,
            connector.component_state(),
            "a gauge refresh does not degrade the chain"
        );
        assert!(matches!(
            connector.component_status(),
            hopr_api::node::ComponentStatus::Ready
        ));

        // A dead subscription is still reported after a refresh.
        set_subscription_health(&connector.health, false, true);
        assert_eq!(ComponentState::Failed, connector.component_state());
        assert!(matches!(
            connector.component_status(),
            hopr_api::node::ComponentStatus::Unavailable(_)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn connector_health_ready_after_connect() -> anyhow::Result<()> {
        use hopr_api::node::ComponentStatusReporter;
        let blokli_client = BlokliTestStateBuilder::default().build_static_client();
        let mut connector = create_connector(blokli_client)?;
        connector.connect().await?;
        assert!(connector.component_status().is_ready());
        Ok(())
    }

    #[tokio::test]
    async fn connector_health_unavailable_when_server_not_healthy() -> anyhow::Result<()> {
        use hopr_api::node::ComponentStatusReporter;
        let state = BlokliTestState {
            health: "DOWN".into(),
            ..Default::default()
        };
        let blokli_client = BlokliTestStateBuilder::from(state).build_static_client();
        let mut connector = create_connector(blokli_client)?;
        let _ = connector.connect().await;
        assert!(connector.component_status().is_unavailable());
        assert_eq!(connector.component_state(), hopr_api::ComponentState::Failed);
        Ok(())
    }

    #[test]
    fn health_cas_ready_only_from_connecting() {
        let health = AtomicChainHealthState::new(ChainHealthState::Connecting);
        let result = health.compare_exchange(
            ChainHealthState::Connecting,
            ChainHealthState::Ready,
            AtomicOrdering::Relaxed,
            AtomicOrdering::Relaxed,
        );
        assert!(result.is_ok());
        assert_eq!(health.load(AtomicOrdering::Relaxed), ChainHealthState::Ready);
    }

    #[test]
    fn health_cas_ready_fails_from_subscription_ended() {
        let health = AtomicChainHealthState::new(ChainHealthState::SubscriptionEnded);
        let result = health.compare_exchange(
            ChainHealthState::Connecting,
            ChainHealthState::Ready,
            AtomicOrdering::Relaxed,
            AtomicOrdering::Relaxed,
        );
        assert!(result.is_err());
        assert_eq!(
            health.load(AtomicOrdering::Relaxed),
            ChainHealthState::SubscriptionEnded
        );
    }

    #[test]
    fn health_subscription_ended_preserves_terminal_state() {
        let health = AtomicChainHealthState::new(ChainHealthState::ServerNotHealthy);
        let current = health.load(AtomicOrdering::Relaxed);
        // ServerNotHealthy is a terminal state — should NOT transition to SubscriptionEnded
        assert!(!matches!(
            current,
            ChainHealthState::Connecting | ChainHealthState::Ready
        ));
        // The conditional store would skip this
    }

    #[test]
    fn health_subscription_ended_from_ready() {
        let health = AtomicChainHealthState::new(ChainHealthState::Ready);
        let current = health.load(AtomicOrdering::Relaxed);
        if matches!(current, ChainHealthState::Connecting | ChainHealthState::Ready) {
            let _ = health.compare_exchange(
                current,
                ChainHealthState::SubscriptionEnded,
                AtomicOrdering::Relaxed,
                AtomicOrdering::Relaxed,
            );
        }
        assert_eq!(
            health.load(AtomicOrdering::Relaxed),
            ChainHealthState::SubscriptionEnded
        );
    }

    #[test]
    fn health_drop_overwrites_any_state() {
        for initial in [
            ChainHealthState::Ready,
            ChainHealthState::Connecting,
            ChainHealthState::SubscriptionEnded,
        ] {
            let health = AtomicChainHealthState::new(initial);
            health.store(ChainHealthState::Dropped, AtomicOrdering::Relaxed);
            assert_eq!(health.load(AtomicOrdering::Relaxed), ChainHealthState::Dropped);
        }
    }
    #[tokio::test]
    async fn live_ticket_parameters_update_values_events_and_recover_after_cache_invalidation() -> anyhow::Result<()> {
        use hopr_api::chain::{ChainEvents, ChainValues};
        let client = BlokliTestStateBuilder::default()
            .with_ticket_price(HoprBalance::new_base(1))
            .build_static_client();
        client.hidden_state_update(|state| state.chain_info.min_ticket_winning_probability = 0.5);
        let mut connector = create_connector(client.clone())?;
        connector.connect().await?;
        assert!(matches!(
            connector.connect().await,
            Err(ConnectorError::InvalidState(_))
        ));
        let mut events = Box::pin(connector.subscribe()?);
        for (price, probability, expected_price, expected_probability, count) in [
            (Some(2u32), Some(0.75), 2u32, 0.75, 2),
            (Some(3u32), None, 3u32, 0.75, 1),
            (None, Some(0.25), 3u32, 0.25, 1),
        ] {
            client.update_price_and_win_prob(
                price.map(|p| blokli_client::api::types::TokenValueString(HoprBalance::new_base(p).to_string())),
                probability,
            );
            for _ in 0..count {
                let event = events
                    .next()
                    .timeout(futures_time::time::Duration::from_secs(2))
                    .await?
                    .expect("chain event stream is open");
                assert!(matches!(
                    event,
                    hopr_api::chain::ChainEvent::TicketPriceChanged(_)
                        | hopr_api::chain::ChainEvent::WinningProbabilityIncreased(_)
                        | hopr_api::chain::ChainEvent::WinningProbabilityDecreased(_)
                ));
            }
            assert_eq!(
                connector.minimum_ticket_price().await?,
                HoprBalance::new_base(expected_price)
            );
            assert!(
                connector
                    .minimum_incoming_ticket_win_prob()
                    .await?
                    .approx_eq(&WinningProbability::try_from_f64(expected_probability)?)
            );
        }
        connector.invalidate_caches();
        client.update_price_and_win_prob(
            Some(blokli_client::api::types::TokenValueString(
                HoprBalance::new_base(4).to_string(),
            )),
            Some(0.5),
        );
        for _ in 0..2 {
            assert!(
                events
                    .next()
                    .timeout(futures_time::time::Duration::from_secs(2))
                    .await?
                    .is_some()
            );
        }
        assert_eq!(connector.minimum_ticket_price().await?, HoprBalance::new_base(4));
        assert!(
            connector
                .minimum_incoming_ticket_win_prob()
                .await?
                .approx_eq(&WinningProbability::try_from_f64(0.5)?)
        );
        Ok(())
    }
}
