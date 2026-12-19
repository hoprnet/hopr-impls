use blokli_client::api::{BlokliQueryClient, BlokliTransactionClient};
use futures::{FutureExt, TryFutureExt, future::BoxFuture};
use hopr_api::{
    chain::{ChainReceipt, TicketRedeemError},
    types::{chain::prelude::*, crypto::prelude::*, internal::prelude::*, primitive::prelude::HoprBalance},
};

use crate::{
    backend::Backend,
    connector::{HoprBlockchainConnector, TICKET_CUSTOM_TIMEOUT_MULTIPLIER},
    errors::ConnectorError,
};

impl<B, C, P, R> hopr_api::chain::ChainReadTicketOperations for HoprBlockchainConnector<C, B, P, R> {
    type Error = ConnectorError;

    fn incoming_ticket_values(&self) -> Result<(WinningProbability, HoprBalance), Self::Error> {
        self.check_connection_state()?;

        // Does not block unless Blokli constantly pushes updated winning probability or ticket price update
        self.ticket_values
            .read()
            .as_ref()
            .copied()
            .ok_or_else(|| ConnectorError::InvalidState("connector is not connected"))
    }
}

impl<B, C, P> HoprBlockchainConnector<C, B, P, P::TxRequest>
where
    B: Backend + Send + Sync + 'static,
    C: BlokliTransactionClient + BlokliQueryClient + Send + Sync + 'static,
    P: PayloadGenerator + Send + Sync + 'static,
    P::TxRequest: Send + Sync + 'static,
{
    async fn prepare_ticket_redeem_payload(&self, ticket: RedeemableTicket) -> Result<P::TxRequest, ConnectorError> {
        self.check_connection_state()?;

        let channel_id = *ticket.ticket.channel_id();
        if generate_channel_id(ticket.ticket.verified_issuer(), self.chain_key.public().as_ref()) != channel_id {
            tracing::error!(%channel_id, "redeemed ticket is not ours");
            return Err(ConnectorError::InvalidTicket);
        }

        // Do a fresh Blokli query to ensure the channel is not closed.
        let channel = self
            .client
            .query_channels(blokli_client::api::ChannelSelector {
                filter: Some(blokli_client::api::ChannelFilter::ChannelId(
                    ticket.ticket.channel_id().into(),
                )),
                status: None,
                ..Default::default()
            })
            .await?
            .channels
            .first()
            .cloned()
            .ok_or_else(|| {
                tracing::error!(%channel_id, "trying to redeem a ticket on a channel that does not exist");
                ConnectorError::ChannelDoesNotExist(channel_id)
            })?;

        if channel.status == blokli_client::api::types::ChannelStatus::Closed {
            tracing::error!(%channel_id, "trying to redeem a ticket on a closed channel");
            return Err(ConnectorError::ChannelClosed(channel_id));
        }

        if channel.epoch as u32 != ticket.verified_ticket().channel_epoch {
            tracing::error!(
                channel_epoch = channel.epoch,
                ticket_epoch = ticket.verified_ticket().channel_epoch,
                "invalid redeemed ticket epoch"
            );
            return Err(ConnectorError::InvalidTicket);
        }

        let channel_index: u64 = channel
            .ticket_index
            .0
            .parse()
            .map_err(|e| ConnectorError::TypeConversion(format!("unparseable channel index at redemption: {e}")))?;

        if channel_index > ticket.verified_ticket().index {
            tracing::error!(
                channel_index,
                ticket_index = ticket.verified_ticket().index,
                "invalid redeemed ticket index"
            );
            return Err(ConnectorError::InvalidTicket);
        }

        let channel_stake: HoprBalance = channel
            .balance
            .0
            .parse()
            .map_err(|e| ConnectorError::TypeConversion(format!("unparseable channel stake at redemption: {e}")))?;

        if channel_stake < ticket.verified_ticket().amount {
            tracing::error!(
                %channel_stake,
                ticket_amount = %ticket.verified_ticket().amount,
                "insufficient stake in channel to redeem ticket"
            );
            return Err(ConnectorError::InvalidTicket);
        }

        Ok(self.payload_generator.redeem_ticket(ticket)?)
    }
}

#[async_trait::async_trait]
impl<B, C, P> hopr_api::chain::ChainWriteTicketOperations for HoprBlockchainConnector<C, B, P, P::TxRequest>
where
    B: Backend + Send + Sync + 'static,
    C: BlokliTransactionClient + BlokliQueryClient + Send + Sync + 'static,
    P: PayloadGenerator + Send + Sync + 'static,
    P::TxRequest: Send + Sync + 'static,
{
    type Error = ConnectorError;

    async fn redeem_ticket<'a>(
        &'a self,
        ticket: RedeemableTicket,
    ) -> Result<
        BoxFuture<'a, Result<(VerifiedTicket, ChainReceipt), TicketRedeemError<Self::Error>>>,
        TicketRedeemError<Self::Error>,
    > {
        match self.prepare_ticket_redeem_payload(ticket).await {
            Ok(tx_req) => {
                Ok(self
                    .send_tx(tx_req, Some(TICKET_CUSTOM_TIMEOUT_MULTIPLIER), None, "redeem_ticket")
                    .await
                    .map_err(|e| TicketRedeemError::ProcessingError(ticket.ticket, e))?
                    .map_err(move |tx_tracking_error|
                        // For ticket redemption, certain errors are to be handled differently
                        if let ConnectorError::InnerTxFailed(reason) = tx_tracking_error {
                            TicketRedeemError::Rejected(ticket.ticket, format!("inner transaction rejected: {reason}"))
                        } else if let Some((operation, reason)) = tx_tracking_error.as_hopr_action_rejection() {
                            // Blokli refused the redemption as deterministically invalid against
                            // the indexed chain state: retrying it can never succeed.
                            TicketRedeemError::Rejected(
                                ticket.ticket,
                                format!("blokli rejected the {operation} action: {reason}"),
                            )
                        } else {
                            // This includes a throttled redemption, which may be retried later.
                            TicketRedeemError::ProcessingError(ticket.ticket, tx_tracking_error)
                        })
                    .and_then(move |receipt| futures::future::ok((ticket.ticket, receipt)))
                    .boxed())
            }
            Err(e @ ConnectorError::InvalidTicket)
            | Err(e @ ConnectorError::ChannelDoesNotExist(_))
            | Err(e @ ConnectorError::ChannelClosed(_)) => {
                Err(TicketRedeemError::Rejected(ticket.ticket, e.to_string()))
            }
            Err(e) => Err(TicketRedeemError::ProcessingError(ticket.ticket, e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use blokli_client::{BlokliTestClient, SimulatedPolicyOutcome};
    use hex_literal::hex;
    use hopr_api::{
        chain::{ChainValues, ChainWriteChannelOperations, ChainWriteTicketOperations},
        types::primitive::prelude::*,
    };

    use super::*;
    use crate::{
        connector::tests::*,
        testing::{BlokliTestStateBuilder, FullStateEmulator},
    };

    fn prepare_client() -> anyhow::Result<BlokliTestClient<FullStateEmulator>> {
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

        Ok(BlokliTestStateBuilder::default()
            .with_accounts([
                (account_1, HoprBalance::new_base(100), XDaiBalance::new_base(1)),
                (account_2, HoprBalance::new_base(100), XDaiBalance::new_base(1)),
            ])
            .with_channels([channel_1])
            .with_hopr_network_chain_info("piz-palu-staging")
            .build_dynamic_client(MODULE_ADDR.into())
            .with_tx_simulation_delay(Duration::from_millis(100)))
    }

    #[tokio::test]
    async fn connector_should_redeem_ticket() -> anyhow::Result<()> {
        let blokli_client = prepare_client()?;

        let mut connector = create_connector(blokli_client)?;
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

        connector.redeem_ticket(ticket).await?.await?;

        insta::assert_yaml_snapshot!(*connector.client().snapshot());

        Ok(())
    }

    #[tokio::test]
    async fn connector_should_redeem_ticket_and_increase_redeemed_stats() -> anyhow::Result<()> {
        let blokli_client = prepare_client()?;

        let mut connector = create_connector(blokli_client)?;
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

        connector.redeem_ticket(ticket).await?.await?;

        let ticket = TicketBuilder::default()
            .counterparty(&ChainKeypair::from_secret(&PRIVATE_KEY_1)?)
            .amount(1)
            .index(2)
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

        connector.redeem_ticket(ticket).await?.await?;

        insta::assert_yaml_snapshot!(*connector.client().snapshot());

        let stats = connector.redemption_stats([1u8; Address::SIZE]).await?;
        assert_eq!(2, stats.redeemed_count);
        assert_eq!(HoprBalance::from(2), stats.redeemed_value);

        Ok(())
    }

    #[tokio::test]
    async fn connector_should_not_redeem_ticket_on_non_existing_channel() -> anyhow::Result<()> {
        let blokli_client = prepare_client()?;

        let mut connector = create_connector(blokli_client)?;
        connector.connect().await?;

        let hkc1 = ChainKeypair::from_secret(&hex!(
            "e17fe86ce6e99f4806715b0c9412f8dad89334bf07f72d5834207a9d8f19d7f8"
        ))?;
        let hkc2 = ChainKeypair::from_secret(&hex!(
            "492057cf93e99b31d2a85bc5e98a9c3aa0021feec52c227cc8170e8f7d047775"
        ))?;

        let ticket = TicketBuilder::default()
            .counterparty(&ChainKeypair::from_secret(&PRIVATE_KEY_2)?)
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
            .build_signed(&ChainKeypair::from_secret(&PRIVATE_KEY_1)?, &Hash::default())?
            .into_acknowledged(Response::from_half_keys(
                &HalfKey::try_from(hkc1.secret().as_ref())?,
                &HalfKey::try_from(hkc2.secret().as_ref())?,
            )?)
            .into_redeemable(&ChainKeypair::from_secret(&PRIVATE_KEY_2)?, &Hash::default())?;

        assert!(matches!(
            connector.redeem_ticket(ticket).await,
            Err(TicketRedeemError::Rejected(_, _))
        ));

        insta::assert_yaml_snapshot!(*connector.client().snapshot());

        Ok(())
    }

    #[tokio::test]
    async fn connector_should_not_redeem_ticket_on_closed_channel() -> anyhow::Result<()> {
        let blokli_client = prepare_client()?;

        let mut connector = create_connector(blokli_client)?;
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

        // Close the channel from the incoming side
        connector.close_channel(ticket.ticket.channel_id()).await?.await?;

        assert!(matches!(
            connector.redeem_ticket(ticket).await,
            Err(TicketRedeemError::Rejected(_, _))
        ));

        insta::assert_yaml_snapshot!(*connector.client().snapshot());

        Ok(())
    }

    #[tokio::test]
    async fn connector_should_not_redeem_ticket_with_old_index() -> anyhow::Result<()> {
        let blokli_client = prepare_client()?;

        let mut connector = create_connector(blokli_client)?;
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
            .index(0)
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

        assert!(matches!(
            connector.redeem_ticket(ticket).await,
            Err(TicketRedeemError::Rejected(_, _))
        ));

        insta::assert_yaml_snapshot!(*connector.client().snapshot());

        Ok(())
    }

    #[tokio::test]
    async fn connector_should_not_redeem_ticket_with_amount_higher_than_channel_stake() -> anyhow::Result<()> {
        let blokli_client = prepare_client()?;

        let mut connector = create_connector(blokli_client)?;
        connector.connect().await?;

        let hkc1 = ChainKeypair::from_secret(&hex!(
            "e17fe86ce6e99f4806715b0c9412f8dad89334bf07f72d5834207a9d8f19d7f8"
        ))?;
        let hkc2 = ChainKeypair::from_secret(&hex!(
            "492057cf93e99b31d2a85bc5e98a9c3aa0021feec52c227cc8170e8f7d047775"
        ))?;

        let ticket = TicketBuilder::default()
            .counterparty(&ChainKeypair::from_secret(&PRIVATE_KEY_1)?)
            .amount(100000)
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

        assert!(matches!(
            connector.redeem_ticket(ticket).await,
            Err(TicketRedeemError::Rejected(_, _))
        ));

        insta::assert_yaml_snapshot!(*connector.client().snapshot());

        Ok(())
    }

    #[tokio::test]
    async fn connector_should_not_redeem_ticket_with_previous_epoch() -> anyhow::Result<()> {
        let blokli_client = prepare_client()?;

        let mut connector = create_connector(blokli_client)?;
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
            .channel_epoch(0)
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

        assert!(matches!(
            connector.redeem_ticket(ticket).await,
            Err(TicketRedeemError::Rejected(_, _))
        ));

        insta::assert_yaml_snapshot!(*connector.client().snapshot());

        Ok(())
    }

    fn redeemable_ticket() -> anyhow::Result<RedeemableTicket> {
        let hkc1 = ChainKeypair::from_secret(&hex!(
            "e17fe86ce6e99f4806715b0c9412f8dad89334bf07f72d5834207a9d8f19d7f8"
        ))?;
        let hkc2 = ChainKeypair::from_secret(&hex!(
            "492057cf93e99b31d2a85bc5e98a9c3aa0021feec52c227cc8170e8f7d047775"
        ))?;

        Ok(TicketBuilder::default()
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
            .into_redeemable(&ChainKeypair::from_secret(&PRIVATE_KEY_1)?, &Hash::default())?)
    }

    #[tokio::test]
    async fn connector_should_reject_ticket_when_blokli_rejects_the_redemption() -> anyhow::Result<()> {
        let blokli_client = prepare_client()?.with_policy_outcome(Some(SimulatedPolicyOutcome::Rejected {
            operation: "redeem_ticket".into(),
            reason: "ticket_index_already_redeemed".into(),
        }));

        let mut connector = create_connector(blokli_client)?;
        connector.connect().await?;

        let res = connector.redeem_ticket(redeemable_ticket()?).await?.await;
        assert!(
            matches!(&res, Err(TicketRedeemError::Rejected(_, reason)) if reason.contains("ticket_index_already_redeemed")),
            "unexpected result: {res:?}"
        );

        Ok(())
    }

    #[tokio::test]
    async fn connector_should_not_reject_ticket_when_blokli_throttles_the_redemption() -> anyhow::Result<()> {
        let blokli_client = prepare_client()?.with_policy_outcome(Some(SimulatedPolicyOutcome::Throttled {
            operation: "redeem_ticket".into(),
            reason: "ticket_index_already_redeemed".into(),
            retry_after: Duration::from_secs(30),
        }));

        let mut connector = create_connector(blokli_client)?;
        connector.connect().await?;

        let res = connector.redeem_ticket(redeemable_ticket()?).await?.await;
        match res {
            Err(TicketRedeemError::ProcessingError(_, error)) => {
                assert_eq!(Some(Duration::from_secs(30)), error.retry_after());
                assert!(error.as_hopr_action_rejection().is_none());
            }
            other => anyhow::bail!("unexpected result: {other:?}"),
        }

        Ok(())
    }

    #[tokio::test]
    async fn a_redemption_held_back_while_a_probe_is_outstanding_is_retryable_not_rejected() -> anyhow::Result<()> {
        let ckp = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
        // The hold has a floor of 1 second (`write_health::MIN_HOLD`), so this is the shortest the
        // connector accepts.
        const HOLD: Duration = Duration::from_secs(1);
        let cfg = crate::BlockchainConnectorConfig {
            write_stall: crate::WriteStallConfig {
                threshold: 1,
                hold: HOLD,
            },
            ..Default::default()
        };
        let mut connector = HoprBlockchainConnector::new(
            ckp.clone(),
            cfg,
            prepare_client()?,
            crate::InMemoryBackend::default(),
            crate::SafePayloadGenerator::new(
                &ckp,
                hopr_api::types::chain::contract_addresses_for_network("piz-palu-staging")
                    .expect("network contracts")
                    .1,
                MODULE_ADDR.into(),
            ),
        );
        connector.connect().await?;

        // One unanswered write past the hold admits a probe; a second write must be held back while
        // that probe is still unresolved.
        connector
            .write_health
            .record_unanswered(crate::connector::write_health::Admission::Clear);
        tokio::time::sleep(HOLD + Duration::from_millis(100)).await;
        assert!(
            matches!(
                connector.write_health.try_admit(),
                Some(crate::connector::write_health::Admission::Probing(_))
            ),
            "the probe itself must be admitted"
        );

        match connector.redeem_ticket(redeemable_ticket()?).await {
            Err(TicketRedeemError::ProcessingError(_, error)) => {
                assert!(
                    !matches!(error, ConnectorError::InnerTxFailed(_)),
                    "a held-back write is not an inner transaction failure"
                );
                assert!(
                    error.as_hopr_action_rejection().is_none(),
                    "a held-back write is not a Blokli action rejection"
                );
            }
            Err(TicketRedeemError::Rejected(_, reason)) => {
                anyhow::bail!("a write held back for probing must stay retryable, not rejected as: {reason}")
            }
            Ok(_) => anyhow::bail!("the gate must have held this write back while the probe is outstanding"),
        }

        Ok(())
    }
}
