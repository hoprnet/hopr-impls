use blokli_client::{
    api::types::TransactionDiagnosis,
    errors::{BlokliClientError, ErrorKind, RefusalCode, TrackingErrorKind},
};
use hopr_api::types::{internal::prelude::ChannelId, primitive::prelude::Address};
use thiserror::Error;

/// Back-off suggested when Blokli reports it is overloaded, as it gives no explicit delay.
pub const BLOKLI_OVERLOADED_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum ConnectorError {
    #[error("invalid arguments: {0}")]
    InvalidArguments(&'static str),

    #[error("invalid state: {0}")]
    InvalidState(&'static str),

    #[error("blokli server is not healthy")]
    ServerNotHealthy,

    #[error("account {0} does not exist")]
    AccountDoesNotExist(String),

    #[error("safe {0} does not exist")]
    SafeDoesNotExist(Address),

    #[error("channel {0} does not exist")]
    ChannelDoesNotExist(ChannelId),

    #[error("ticket is invalid or does not match the channel")]
    InvalidTicket,

    #[error("channel {0} is closed")]
    ChannelClosed(ChannelId),

    #[error("inner safe transaction failed: {0}")]
    InnerTxFailed(String),

    #[error("type conversion error: {0}")]
    TypeConversion(String),

    #[error("timeout while waiting for the graph to be synced")]
    ConnectionTimeout,

    #[error("backend error: {0}")]
    BackendError(#[source] anyhow::Error),

    #[error(transparent)]
    CacheError(#[from] std::sync::Arc<Self>),

    #[error(transparent)]
    ClientError(#[from] blokli_client::errors::BlokliClientError),

    #[error(transparent)]
    GeneralError(#[from] hopr_api::types::primitive::errors::GeneralError),

    #[error(transparent)]
    ChainTypesError(#[from] hopr_api::types::chain::errors::ChainTypesError),

    #[error(transparent)]
    CoreTypesError(#[from] hopr_api::types::internal::errors::CoreTypesError),

    #[error(transparent)]
    IoError(#[from] std::io::Error),

    #[error("undefined error: {0}")]
    OtherError(#[source] anyhow::Error),
}

impl ConnectorError {
    /// Indicates whether this error was caused by the transaction actually being rejected
    /// by the target blockchain and returns the errors.
    pub fn as_transaction_rejection_error(&self) -> Option<&TrackingErrorKind> {
        match self.client_error_kind()? {
            ErrorKind::TrackingError(e @ TrackingErrorKind::Reverted)
            | ErrorKind::TrackingError(e @ TrackingErrorKind::ValidationFailed) => Some(e),
            _ => None,
        }
    }

    /// Returns the decoded `(operation, reason)` if Blokli refused a HOPR action before
    /// broadcasting it, because the indexed chain state contradicts one of its preconditions.
    ///
    /// Such a refusal is permanent: submitting the same action again is futile until the
    /// on-chain state changes. Nothing was broadcast, so no nonce was consumed.
    pub fn as_hopr_action_rejection(&self) -> Option<(&str, &str)> {
        match self.client_error_kind()? {
            ErrorKind::HoprActionRejected { operation, reason, .. } => Some((operation.as_str(), reason.as_str())),
            _ => None,
        }
    }

    /// Returns how long to back off before resubmitting, if Blokli temporarily refused the
    /// transaction without broadcasting it.
    ///
    /// This covers both a throttled HOPR action (repeated invalid submissions from this signer)
    /// and an overloaded Blokli. The latter carries no explicit delay, so
    /// [`BLOKLI_OVERLOADED_RETRY_AFTER`] is returned for it.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        match self.client_error_kind()? {
            ErrorKind::HoprActionThrottled { retry_after, .. } => Some(*retry_after),
            ErrorKind::BlokliError { kind: "overloaded", .. } => Some(BLOKLI_OVERLOADED_RETRY_AFTER),
            _ => None,
        }
    }

    /// Indicates whether Blokli refused the transaction *before* broadcasting it, so that it
    /// did not consume a nonce.
    pub fn is_refused_before_broadcast(&self) -> bool {
        self.as_hopr_action_rejection().is_some()
            || self.retry_after().is_some()
            || matches!(
                self.client_error_kind(),
                Some(ErrorKind::BlokliError {
                    kind: "contract not allowed" | "function not allowed",
                    ..
                })
            )
    }

    /// Whether the client itself gave up waiting, rather than Blokli reporting an outcome.
    pub(crate) fn is_client_timeout(&self) -> bool {
        matches!(self.client_error_kind(), Some(ErrorKind::Timeout))
    }

    /// Whether this error means no response of any kind came back, so it says nothing about
    /// whether Blokli itself is answering.
    ///
    /// A malformed URL never leaves the client. A connection failure (refused, reset, DNS, or a
    /// connect-phase timeout) never reaches a server to answer, with or without a Blokli instance
    /// behind it. blokli-client never calls `error_for_status`, so these are the only reqwest
    /// failures this client can produce with no HTTP response at all; every other failure mode,
    /// including one that arrives disguised as a body read, a decode failure, an empty response,
    /// or a GraphQL-level error, means *something* answered, even if a load balancer or proxy in
    /// front of Blokli did and Blokli itself never saw the request. A repeatedly unhealthy edge in
    /// front of Blokli is exactly the kind of stuck write path this streak exists to catch, so
    /// those stay counted as unanswered rather than going neutral.
    pub(crate) fn is_transport_error(&self) -> bool {
        match self.client_error_kind() {
            Some(ErrorKind::UrlParse(_)) => true,
            Some(ErrorKind::Reqwest(error)) => error.is_connect(),
            _ => false,
        }
    }

    /// Returns how the transaction tracking of this write failed, if it did.
    ///
    /// A tracking timeout is reported as such and is not a chain failure: Blokli stopped
    /// tracking the transaction, the transaction itself may still confirm.
    pub(crate) fn tracking_error(&self) -> Option<TrackingErrorKind> {
        match self.client_error_kind()? {
            ErrorKind::TrackingError(kind) => Some(*kind),
            _ => None,
        }
    }

    /// Returns Blokli's typed classification of a refusal, such as [`RefusalCode::NonceTooLow`] for the RPC
    /// node's refusal to broadcast.
    ///
    /// A code this client version does not know is returned as [`RefusalCode::Unknown`].
    pub fn refusal_code(&self) -> Option<RefusalCode> {
        self.blokli_client_error()?.refusal_code()
    }

    /// Returns Blokli's explanation of why a timed out transaction was not mined, if it gave one.
    ///
    /// Only the timeout of a tracked transaction can carry one, and only when Blokli serves diagnoses.
    /// The transaction was broadcast: this is no refusal, and the nonce it used is not free. See
    /// [`ConnectorError::unmined_retry_after`] for the delay Blokli suggests.
    pub fn unmined_diagnosis(&self) -> Option<&TransactionDiagnosis> {
        self.blokli_client_error()?.unmined_diagnosis()
    }

    /// Returns how long Blokli suggests to wait before checking or retrying a timed out, unmined transaction.
    ///
    /// `None` when Blokli gave no diagnosis or a hint of zero seconds: no hint means no back-off.
    ///
    /// This is deliberately not part of [`ConnectorError::retry_after`]. That one describes a refusal before
    /// broadcast, from which [`ConnectorError::is_refused_before_broadcast`] concludes that the nonce was not
    /// consumed. A timed out transaction was broadcast and may still be mined.
    pub fn unmined_retry_after(&self) -> Option<std::time::Duration> {
        let seconds = self.unmined_diagnosis()?.retry_after_seconds;
        (seconds > 0).then(|| std::time::Duration::from_secs(u64::from(seconds)))
    }

    /// The underlying Blokli client error, looking through cached errors.
    fn blokli_client_error(&self) -> Option<&BlokliClientError> {
        match self {
            ConnectorError::ClientError(client_error) => Some(client_error),
            ConnectorError::CacheError(inner) => inner.blokli_client_error(),
            _ => None,
        }
    }

    /// The underlying Blokli client error kind, looking through cached errors.
    fn client_error_kind(&self) -> Option<&ErrorKind> {
        self.blokli_client_error().map(BlokliClientError::kind)
    }

    pub fn other(e: impl Into<anyhow::Error>) -> Self {
        Self::OtherError(e.into())
    }

    pub fn backend(e: impl Into<anyhow::Error>) -> Self {
        Self::BackendError(e.into())
    }

    pub fn io(e: impl Into<std::io::Error>) -> Self {
        Self::IoError(e.into())
    }
}

pub type Result<T> = std::result::Result<T, ConnectorError>;

/// Builders of connector errors shared by the tests of this crate.
#[cfg(test)]
pub(crate) mod test_support {
    use std::time::Duration;

    use blokli_client::{
        BlokliTestClient, BlokliTestState, NopStateMutator,
        api::{
            BlokliTransactionClient,
            types::{TransactionDiagnosis, TransactionStatus, UnminedReason},
        },
        errors::ErrorKind,
    };

    use super::ConnectorError;

    /// A connector error wrapping a client error of `kind`.
    pub(crate) fn client_error(kind: ErrorKind) -> ConnectorError {
        ConnectorError::ClientError(kind.into())
    }

    /// The error of a tracked transaction that timed out with Blokli's diagnosis `reason` and hint.
    pub(crate) async fn timed_out_error(reason: UnminedReason, retry_after_seconds: u32) -> ConnectorError {
        let client = BlokliTestClient::new(BlokliTestState::default(), NopStateMutator)
            .with_tx_simulation_delay(Duration::from_millis(1));
        let tx_id = client.submit_and_track_transaction(&[0x02]).await.unwrap();
        let client = client.with_unmined_diagnosis(
            tx_id.clone(),
            TransactionDiagnosis {
                reason,
                signed_fees: None,
                recommended_fees: None,
                min_replacement_fees: None,
                retry_after_seconds,
            },
        );
        client.hidden_state_update(|state| {
            state.active_txs.get_mut(&tx_id).expect("tracked").status = TransactionStatus::Timeout;
        });

        ConnectorError::from(
            client
                .track_transaction(tx_id, Duration::from_secs(1))
                .await
                .expect_err("the transaction timed out"),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use blokli_client::api::{BlokliTransactionClient, types::UnminedReason};

    use super::{
        test_support::{client_error, timed_out_error},
        *,
    };

    #[test]
    fn a_malformed_url_never_leaves_the_client() {
        let parse_error = "not a url"
            .parse::<blokli_client::exports::Url>()
            .expect_err("not a valid url");

        assert!(client_error(ErrorKind::UrlParse(parse_error)).is_transport_error());
    }

    #[test]
    fn a_response_however_unusable_is_not_a_transport_error() {
        for kind in [
            ErrorKind::NoData,
            ErrorKind::ParseError,
            ErrorKind::TrackingError(TrackingErrorKind::Timeout),
        ] {
            let description = format!("{kind:?}");
            assert!(
                !client_error(kind).is_transport_error(),
                "{description} means something answered, however unusable"
            );
        }
    }

    #[tokio::test]
    async fn a_genuine_connection_failure_is_a_transport_error() {
        // Nothing listens here: the port is bound and immediately released, so the OS will not hand
        // it to anything else in time, and connecting to it is refused.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("can bind a local port")
            .local_addr()
            .expect("bound address")
            .port();
        let base_url = format!("http://127.0.0.1:{port}")
            .parse::<blokli_client::exports::Url>()
            .expect("valid url");
        let client = blokli_client::BlokliClient::new(base_url, blokli_client::BlokliClientConfig::default());

        let error = ConnectorError::from(
            client
                .submit_and_track_transaction(&[0x02])
                .await
                .expect_err("nothing is listening on this port"),
        );

        assert!(
            error.is_transport_error(),
            "a refused connection never reached anything, got {error:?}"
        );
    }

    #[test]
    fn hopr_action_rejection_is_permanent_and_not_broadcast() {
        let error = client_error(ErrorKind::HoprActionRejected {
            operation: "finalize_channel_closure".into(),
            reason: "closure_time_not_elapsed".into(),
            message: "too early".into(),
        });

        assert_eq!(
            Some(("finalize_channel_closure", "closure_time_not_elapsed")),
            error.as_hopr_action_rejection()
        );
        assert_eq!(None, error.retry_after());
        assert!(error.is_refused_before_broadcast());
        assert!(error.as_transaction_rejection_error().is_none());
    }

    #[test]
    fn hopr_action_throttle_is_transient_and_not_broadcast() {
        let error = client_error(ErrorKind::HoprActionThrottled {
            operation: "finalize_channel_closure".into(),
            reason: "closure_time_not_elapsed".into(),
            retry_after: Duration::from_secs(42),
            message: "slow down".into(),
        });

        assert_eq!(Some(Duration::from_secs(42)), error.retry_after());
        assert!(error.as_hopr_action_rejection().is_none());
        assert!(error.is_refused_before_broadcast());
        assert!(error.as_transaction_rejection_error().is_none());
    }

    #[test]
    fn blokli_overload_is_transient_and_not_broadcast() {
        let error = client_error(ErrorKind::BlokliError {
            kind: "overloaded",
            code: "OVERLOADED".into(),
            message: "too many tracked transactions".into(),
        });

        assert_eq!(Some(BLOKLI_OVERLOADED_RETRY_AFTER), error.retry_after());
        assert!(error.is_refused_before_broadcast());
    }

    #[test]
    fn other_errors_are_not_policy_refusals() {
        let error = client_error(ErrorKind::TrackingError(TrackingErrorKind::Reverted));

        assert!(!error.is_refused_before_broadcast());
        assert!(error.as_transaction_rejection_error().is_some());
        assert!(!ConnectorError::InvalidTicket.is_refused_before_broadcast());
    }

    #[test]
    fn contract_and_function_policy_refusals_are_not_broadcast() {
        for kind in ["contract not allowed", "function not allowed"] {
            let error = client_error(ErrorKind::BlokliError {
                kind,
                code: "NOT_ALLOWED".into(),
                message: "not allowed".into(),
            });

            assert!(error.is_refused_before_broadcast(), "{kind}");
            assert_eq!(None, error.refusal_code(), "{kind}");
        }
    }

    #[test]
    fn rpc_refusal_code_is_seen_through_cached_errors() {
        let error = ConnectorError::CacheError(std::sync::Arc::new(client_error(ErrorKind::BlokliError {
            kind: "rpc error",
            code: "NONCE_TOO_HIGH".into(),
            message: "nonce too high".into(),
        })));

        assert_eq!(Some(RefusalCode::NonceTooHigh), error.refusal_code());
        assert!(!error.is_refused_before_broadcast());
        assert_eq!(None, client_error(ErrorKind::Timeout).refusal_code());
    }

    #[test]
    fn policy_refusals_are_seen_through_cached_errors() {
        let error = ConnectorError::CacheError(std::sync::Arc::new(client_error(ErrorKind::HoprActionRejected {
            operation: "redeem_ticket".into(),
            reason: "ticket_index_already_redeemed".into(),
            message: "already redeemed".into(),
        })));

        assert!(error.as_hopr_action_rejection().is_some());
    }

    #[tokio::test]
    async fn diagnosed_timeout_exposes_its_hint_but_is_not_a_refusal() {
        let error = timed_out_error(UnminedReason::Underpriced, 30).await;

        assert_eq!(Some(Duration::from_secs(30)), error.unmined_retry_after());
        assert!(error.unmined_diagnosis().is_some());
        // the transaction was broadcast: its nonce is consumed and no refusal back-off applies
        assert!(!error.is_refused_before_broadcast());
        assert_eq!(None, error.retry_after());
        assert!(error.as_transaction_rejection_error().is_none());
    }

    #[tokio::test]
    async fn diagnosis_is_seen_through_cached_errors() {
        let error = ConnectorError::CacheError(std::sync::Arc::new(
            timed_out_error(UnminedReason::Underpriced, 12).await,
        ));

        assert_eq!(Some(Duration::from_secs(12)), error.unmined_retry_after());
        assert!(!error.is_refused_before_broadcast());
    }

    #[tokio::test]
    async fn zero_second_hint_means_no_back_off() {
        let error = timed_out_error(UnminedReason::Underpriced, 0).await;

        assert!(error.unmined_diagnosis().is_some());
        assert_eq!(None, error.unmined_retry_after());
    }

    #[test]
    fn timeout_without_diagnosis_has_no_back_off() {
        let error = client_error(ErrorKind::TrackingError(TrackingErrorKind::Timeout));

        assert!(error.unmined_diagnosis().is_none());
        assert_eq!(None, error.unmined_retry_after());
        assert!(!ConnectorError::InvalidTicket.unmined_diagnosis().is_some());
    }
}
