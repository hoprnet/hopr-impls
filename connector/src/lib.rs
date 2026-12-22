mod backend;
mod connector;
/// Optional chain-owned diagnostic collection.
#[cfg(feature = "serde")]
mod diagnostics;
pub mod errors;
mod metrics;
mod reader;
#[cfg(any(test, feature = "testing"))]
pub use hopr_utils::testing::blokli as testing;

pub(crate) mod utils;

pub use backend::{Backend, InMemoryBackend, TempDbBackend, TempDbError};
pub use connector::{BlockchainConnectorConfig, HoprBlockchainConnector};
pub use hopr_api::{
    chain as api,
    types::chain::payload::{BasicPayloadGenerator, SafePayloadGenerator},
};
pub use reader::HoprBlockchainReader;

/// Re-exports of the `blokli_client` crate.
pub mod blokli_client {
    pub use blokli_client::{
        BlokliClient, BlokliClientConfig, BlokliDnsOverride,
        api::{BlokliQueryClient, BlokliSubscriptionClient, BlokliTransactionClient, types},
        exports::Url,
    };
}

/// Default value of [`HoprBlokliClientConfig::request_timeout`].
pub const DEFAULT_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Configuration for creating a [`blokli_client::BlokliClient`] via [`create_blokli_client`].
///
/// The connector applies its own opinionated defaults for reconnection behaviour; `url`,
/// `dns_override`, `request_timeout` and `interface` are caller-controlled.
///
/// # Examples
///
/// Basic usage — no DNS override:
/// ```ignore
/// let client = create_blokli_client(HoprBlokliClientConfig::new(url));
/// ```
///
/// With DNS override (useful when system DNS is unavailable):
/// ```ignore
/// let client = create_blokli_client(HoprBlokliClientConfig {
///     url,
///     dns_override: Some((ip, Some(8545))),
///     request_timeout: DEFAULT_REQUEST_TIMEOUT,
/// });
/// ```
///
/// With a longer request timeout, for links where the default is too tight:
/// ```ignore
/// let client = create_blokli_client(
///     HoprBlokliClientConfig::new(url).with_request_timeout(Duration::from_secs(10)),
/// );
/// ```
#[derive(Clone, Debug, validator::Validate)]
pub struct HoprBlokliClientConfig {
    /// Blokli service URL.
    pub url: blokli_client::Url,
    /// Optional DNS override: an IP address (and optional port) to use instead of resolving
    /// [`Self::url`]'s host via DNS.
    ///
    /// When `None` (the default) system DNS is used. When set, the connection goes directly to
    /// the given IP, while the original host is kept for the `Host` header and TLS SNI.
    /// `port` defaults to the URL's port when `None`.
    pub dns_override: Option<(std::net::IpAddr, Option<u16>)>,
    /// Timeout for a single non-streaming request, and for SSE connection establishment.
    pub request_timeout: std::time::Duration,
    /// Interface the client's sockets are bound to, e.g. `en0`; `None` follows the routing table.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub interface: Option<String>,
}

impl HoprBlokliClientConfig {
    /// Creates a config with the given URL, no DNS override and the default request timeout.
    pub fn new(url: blokli_client::Url) -> Self {
        Self {
            url,
            dns_override: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            interface: None,
        }
    }

    /// Sets the request timeout, replacing any previously configured one.
    pub fn with_request_timeout(mut self, request_timeout: std::time::Duration) -> Self {
        self.request_timeout = request_timeout;
        self
    }
}

/// Creates a [`blokli_client::BlokliClient`] with the connector's opinionated defaults.
///
/// Applies a 30 s SSE reconnect timeout. Callers that need DNS pinning set
/// [`HoprBlokliClientConfig::dns_override`] and callers on slow links raise
/// [`HoprBlokliClientConfig::request_timeout`]; all other settings are fixed.
pub fn create_blokli_client(cfg: HoprBlokliClientConfig) -> blokli_client::BlokliClient {
    blokli_client::BlokliClient::new(
        cfg.url,
        blokli_client::BlokliClientConfig {
            timeout: cfg.request_timeout,
            stream_reconnect_timeout: std::time::Duration::from_secs(30),
            dns_override: cfg
                .dns_override
                .map(|(ip, port)| ::blokli_client::BlokliDnsOverride { ip, port }),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            interface: cfg.interface,
            ..Default::default()
        },
    )
}

#[doc(hidden)]
pub mod reexports {
    pub use hopr_api::types::chain;
}

use hopr_api::types::crypto::prelude::Keypair;
pub use hopr_api::types::{
    chain::prelude::{ContractAddresses, PayloadGenerator},
    crypto::prelude::ChainKeypair,
    primitive::prelude::Address,
};

/// Connector to HOPR on-chain contracts that uses multisig Safe as a signer and [`TempDbBackend`].
pub type HoprBlockchainSafeConnector<C> = HoprBlockchainConnector<
    C,
    TempDbBackend,
    SafePayloadGenerator,
    <SafePayloadGenerator as PayloadGenerator>::TxRequest,
>;

/// Connector to HOPR on-chain contracts that uses standard EOA as a signer and [`TempDbBackend`].
pub type HoprBlockchainBasicConnector<C> = HoprBlockchainConnector<
    C,
    TempDbBackend,
    BasicPayloadGenerator,
    <BasicPayloadGenerator as PayloadGenerator>::TxRequest,
>;

/// Convenience function to create [`HoprBlockchainConnector`] with own contract addresses.
///
/// The returned instance uses [`TempDbBackend`] and
/// `SafePayloadGenerator`
pub fn create_trustless_hopr_blokli_connector<C>(
    chain_key: &ChainKeypair,
    cfg: BlockchainConnectorConfig,
    client: C,
    module_address: Address,
    contracts: ContractAddresses,
) -> Result<HoprBlockchainSafeConnector<C>, errors::ConnectorError>
where
    C: blokli_client::BlokliSubscriptionClient
        + blokli_client::BlokliQueryClient
        + blokli_client::BlokliTransactionClient
        + Send
        + Sync
        + 'static,
{
    let payload_gen = SafePayloadGenerator::new(chain_key, contracts, module_address);

    Ok(HoprBlockchainConnector::new(
        chain_key.clone(),
        cfg,
        client,
        TempDbBackend::new().map_err(errors::ConnectorError::backend)?,
        payload_gen,
    ))
}

/// Convenience function to create [`HoprBlockchainConnector`] with own contract addresses.
///
/// The transactions generated using this Connector are simply signed using the `chain_key` EOA.
///
/// The returned instance uses [`TempDbBackend`] and [`BasicPayloadGenerator`]
pub fn create_trustless_safeless_hopr_blokli_connector<C>(
    chain_key: &ChainKeypair,
    cfg: BlockchainConnectorConfig,
    client: C,
    contracts: ContractAddresses,
) -> Result<HoprBlockchainBasicConnector<C>, errors::ConnectorError>
where
    C: blokli_client::BlokliSubscriptionClient
        + blokli_client::BlokliQueryClient
        + blokli_client::BlokliTransactionClient
        + Send
        + Sync
        + 'static,
{
    let payload_gen = BasicPayloadGenerator::new(chain_key.public().to_address(), contracts);

    Ok(HoprBlockchainConnector::new(
        chain_key.clone(),
        cfg,
        client,
        TempDbBackend::new().map_err(errors::ConnectorError::backend)?,
        payload_gen,
    ))
}

/// Convenience function to create [`HoprBlockchainConnector`] with contract addresses retrieved from the given
/// `client`.
///
/// This instantiation explicitly trusts the contract address information retrieved from the
/// [`blokli_client::BlokliClient`].
/// If you wish to provide your own deployment information, use the [`create_trustless_hopr_blokli_connector`] function.
///
/// The returned instance uses [`TempDbBackend`] and [`SafePayloadGenerator`].
pub async fn create_trustful_hopr_blokli_connector<C>(
    chain_key: &ChainKeypair,
    cfg: BlockchainConnectorConfig,
    client: C,
    module_address: Address,
) -> Result<HoprBlockchainSafeConnector<C>, errors::ConnectorError>
where
    C: blokli_client::BlokliSubscriptionClient
        + blokli_client::BlokliQueryClient
        + blokli_client::BlokliTransactionClient
        + Send
        + Sync
        + 'static,
{
    let info = client.query_chain_info().await?;
    let contract_addrs = utils::parse_contract_addresses(&info.contract_addresses.0)
        .map_err(|e| errors::ConnectorError::TypeConversion(format!("contract addresses not a valid JSON: {e}")))?;

    let payload_gen = SafePayloadGenerator::new(chain_key, contract_addrs, module_address);

    Ok(HoprBlockchainConnector::new(
        chain_key.clone(),
        cfg,
        client,
        TempDbBackend::new().map_err(errors::ConnectorError::backend)?,
        payload_gen,
    ))
}

/// Convenience function to create [`HoprBlockchainConnector`] with contract addresses retrieved from the given
/// `client`.
///
/// The transactions generated using this Connector are simply signed using the `chain_key` EOA.
///
/// This instantiation explicitly trusts the contract address information retrieved from the
/// [`blokli_client::BlokliClient`].
/// If you wish to provide your own deployment information, use the [`create_trustless_safeless_hopr_blokli_connector`]
/// function.
///
/// The returned instance uses [`TempDbBackend`] and [`BasicPayloadGenerator`].
pub async fn create_trustful_safeless_hopr_blokli_connector<C>(
    chain_key: &ChainKeypair,
    cfg: BlockchainConnectorConfig,
    client: C,
) -> Result<HoprBlockchainBasicConnector<C>, errors::ConnectorError>
where
    C: blokli_client::BlokliSubscriptionClient
        + blokli_client::BlokliQueryClient
        + blokli_client::BlokliTransactionClient
        + Send
        + Sync
        + 'static,
{
    let info = client.query_chain_info().await?;
    let contract_addrs = utils::parse_contract_addresses(&info.contract_addresses.0)
        .map_err(|e| errors::ConnectorError::TypeConversion(format!("contract addresses not a valid JSON: {e}")))?;

    let payload_gen = BasicPayloadGenerator::new(chain_key.public().to_address(), contract_addrs);

    Ok(HoprBlockchainConnector::new(
        chain_key.clone(),
        cfg,
        client,
        TempDbBackend::new().map_err(errors::ConnectorError::backend)?,
        payload_gen,
    ))
}

/// Connector to HOPR on-chain contracts that uses a Safe as a signer and [`InMemoryBackend`].
pub type HoprBlockchainSafeInMemoryConnector<C> = HoprBlockchainConnector<
    C,
    InMemoryBackend,
    SafePayloadGenerator,
    <SafePayloadGenerator as PayloadGenerator>::TxRequest,
>;

/// Connector to HOPR on-chain contracts that uses standard EOA as a signer and [`InMemoryBackend`].
pub type HoprBlockchainBasicInMemoryConnector<C> = HoprBlockchainConnector<
    C,
    InMemoryBackend,
    BasicPayloadGenerator,
    <BasicPayloadGenerator as PayloadGenerator>::TxRequest,
>;

/// Same as [`create_trustless_hopr_blokli_connector`], but the returned instance uses [`InMemoryBackend`].
///
/// Syncing a large chain state is much faster than with [`TempDbBackend`], at the cost of keeping all
/// accounts and channels in memory.
pub fn create_trustless_hopr_blokli_connector_in_memory<C>(
    chain_key: &ChainKeypair,
    cfg: BlockchainConnectorConfig,
    client: C,
    module_address: Address,
    contracts: ContractAddresses,
) -> HoprBlockchainSafeInMemoryConnector<C>
where
    C: blokli_client::BlokliSubscriptionClient
        + blokli_client::BlokliQueryClient
        + blokli_client::BlokliTransactionClient
        + Send
        + Sync
        + 'static,
{
    let payload_gen = SafePayloadGenerator::new(chain_key, contracts, module_address);

    HoprBlockchainConnector::new(chain_key.clone(), cfg, client, InMemoryBackend::new(), payload_gen)
}

/// Same as [`create_trustless_safeless_hopr_blokli_connector`], but the returned instance uses
/// [`InMemoryBackend`].
pub fn create_trustless_safeless_hopr_blokli_connector_in_memory<C>(
    chain_key: &ChainKeypair,
    cfg: BlockchainConnectorConfig,
    client: C,
    contracts: ContractAddresses,
) -> HoprBlockchainBasicInMemoryConnector<C>
where
    C: blokli_client::BlokliSubscriptionClient
        + blokli_client::BlokliQueryClient
        + blokli_client::BlokliTransactionClient
        + Send
        + Sync
        + 'static,
{
    let payload_gen = BasicPayloadGenerator::new(chain_key.public().to_address(), contracts);

    HoprBlockchainConnector::new(chain_key.clone(), cfg, client, InMemoryBackend::new(), payload_gen)
}

/// Same as [`create_trustful_hopr_blokli_connector`], but the returned instance uses [`InMemoryBackend`].
pub async fn create_trustful_hopr_blokli_connector_in_memory<C>(
    chain_key: &ChainKeypair,
    cfg: BlockchainConnectorConfig,
    client: C,
    module_address: Address,
) -> Result<HoprBlockchainSafeInMemoryConnector<C>, errors::ConnectorError>
where
    C: blokli_client::BlokliSubscriptionClient
        + blokli_client::BlokliQueryClient
        + blokli_client::BlokliTransactionClient
        + Send
        + Sync
        + 'static,
{
    let info = client.query_chain_info().await?;
    let contract_addrs = utils::parse_contract_addresses(&info.contract_addresses.0)
        .map_err(|e| errors::ConnectorError::TypeConversion(format!("contract addresses not a valid JSON: {e}")))?;

    let payload_gen = SafePayloadGenerator::new(chain_key, contract_addrs, module_address);

    Ok(HoprBlockchainConnector::new(
        chain_key.clone(),
        cfg,
        client,
        InMemoryBackend::new(),
        payload_gen,
    ))
}

/// Same as [`create_trustful_safeless_hopr_blokli_connector`], but the returned instance uses
/// [`InMemoryBackend`].
pub async fn create_trustful_safeless_hopr_blokli_connector_in_memory<C>(
    chain_key: &ChainKeypair,
    cfg: BlockchainConnectorConfig,
    client: C,
) -> Result<HoprBlockchainBasicInMemoryConnector<C>, errors::ConnectorError>
where
    C: blokli_client::BlokliSubscriptionClient
        + blokli_client::BlokliQueryClient
        + blokli_client::BlokliTransactionClient
        + Send
        + Sync
        + 'static,
{
    let info = client.query_chain_info().await?;
    let contract_addrs = utils::parse_contract_addresses(&info.contract_addresses.0)
        .map_err(|e| errors::ConnectorError::TypeConversion(format!("contract addresses not a valid JSON: {e}")))?;

    let payload_gen = BasicPayloadGenerator::new(chain_key.public().to_address(), contract_addrs);

    Ok(HoprBlockchainConnector::new(
        chain_key.clone(),
        cfg,
        client,
        InMemoryBackend::new(),
        payload_gen,
    ))
}

#[cfg(test)]
mod blokli_client_tests {
    use std::time::Duration;

    use super::*;

    fn url() -> blokli_client::Url {
        "https://blokli.example.com/".parse().expect("valid URL")
    }

    #[test]
    fn new_defaults_to_the_connector_request_timeout() {
        assert_eq!(
            HoprBlokliClientConfig::new(url()).request_timeout,
            DEFAULT_REQUEST_TIMEOUT
        );
    }

    #[test]
    fn create_blokli_client_applies_the_default_request_timeout() {
        let client = create_blokli_client(HoprBlokliClientConfig::new(url()));

        assert_eq!(client.config().timeout, DEFAULT_REQUEST_TIMEOUT);
    }

    #[test]
    fn create_blokli_client_applies_a_caller_supplied_request_timeout() {
        let cfg = HoprBlokliClientConfig::new(url()).with_request_timeout(Duration::from_secs(10));

        let client = create_blokli_client(cfg);

        assert_eq!(client.config().timeout, Duration::from_secs(10));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn create_blokli_client_applies_a_caller_supplied_interface() {
        let cfg = HoprBlokliClientConfig {
            interface: Some("lo".to_string()),
            ..HoprBlokliClientConfig::new(url())
        };
        let client = create_blokli_client(cfg);

        assert_eq!(client.config().interface.as_deref(), Some("lo"));
    }

    #[test]
    fn with_request_timeout_keeps_the_other_settings() {
        let dns_override = (std::net::IpAddr::from([10, 1, 2, 1]), Some(3002));
        let cfg = HoprBlokliClientConfig {
            url: url(),
            dns_override: Some(dns_override),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            interface: None,
        }
        .with_request_timeout(Duration::from_secs(10));

        assert_eq!(cfg.url, url());
        assert_eq!(cfg.dns_override, Some(dns_override));
    }
}

#[cfg(feature = "serde")]
mod state_reporting;

#[cfg(test)]
mod factory_tests {
    use hopr_api::chain::ChainReadChannelOperations;

    use super::*;

    #[tokio::test]
    async fn trustful_and_explicit_factories_connect_with_safe_and_eoa_signers() -> anyhow::Result<()> {
        let key = ChainKeypair::from_secret(&[31; 32])?;
        let contracts = hopr_api::types::chain::contract_addresses_for_network("piz-palu-staging")
            .unwrap()
            .1;
        let client = testing::BlokliTestStateBuilder::default().build_static_client();
        let mut explicit_safe = create_trustless_hopr_blokli_connector(
            &key,
            Default::default(),
            client.clone(),
            Address::from([7; 20]),
            contracts,
        )?;
        let mut explicit_eoa =
            create_trustless_safeless_hopr_blokli_connector(&key, Default::default(), client.clone(), contracts)?;
        let mut discovered_safe =
            create_trustful_hopr_blokli_connector(&key, Default::default(), client.clone(), Address::from([7; 20]))
                .await?;
        let mut discovered_eoa =
            create_trustful_safeless_hopr_blokli_connector(&key, Default::default(), client).await?;
        explicit_safe.connect().await?;
        explicit_eoa.connect().await?;
        discovered_safe.connect().await?;
        discovered_eoa.connect().await?;
        for (address, state) in [
            (*explicit_safe.me(), explicit_safe.component_state()),
            (*explicit_eoa.me(), explicit_eoa.component_state()),
            (*discovered_safe.me(), discovered_safe.component_state()),
            (*discovered_eoa.me(), discovered_eoa.component_state()),
        ] {
            assert_eq!(address, key.public().to_address());
            assert_eq!(state, hopr_api::ComponentState::Running);
        }
        Ok(())
    }
}
