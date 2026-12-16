use std::{
    sync::atomic::AtomicU64,
    time::{Duration, Instant},
};

use blokli_client::{
    api::{BlokliQueryClient, BlokliTransactionClient, TransactionTrackingOutcome},
    errors::{RefusalCode, TrackingErrorKind},
};
use futures::{FutureExt, SinkExt, StreamExt, TryFutureExt};
use hopr_api::{
    Address,
    types::{
        chain::prelude::{GasEstimation, SignableTransaction},
        crypto::prelude::*,
    },
};
use tracing::Instrument;

use crate::{
    connector::write_health::{Admission, WriteHealth},
    errors::{self, ConnectorError},
    metrics::{
        PHASE_SUBMIT, PHASE_TRACK, QueueDepth, elapsed_seconds, record_caller_abandoned, record_nonce,
        record_tx_duration, record_tx_outcome,
    },
    utils::model_to_chain_info,
};

/// A queued chain write: the request, an optional signer, its operation label, the result notifier,
/// and the write-health admission it was granted when enqueued.
type TxRequest<T> = (
    T,
    Option<ChainKeypair>,
    &'static str,
    futures::channel::oneshot::Sender<errors::Result<blokli_client::api::TxId>>,
    Admission,
);

/// Takes care of sequencing transactions, nonce management, and submitting the transactions to the blockchain in-order.
///
/// This object is meant to be a singleton and cannot be cloned.
pub struct TransactionSequencer<C, R> {
    sender: futures::channel::mpsc::Sender<TxRequest<R>>,
    client: std::sync::Arc<C>,
    // Shared with the queue task, to drop the nonce of a signer whose transaction was found dropped
    current_nonce: moka::sync::Cache<Address, std::sync::Arc<AtomicU64>>,
    own_signer: Address,
    queue_depth: std::sync::Arc<QueueDepth>,
    write_health: std::sync::Arc<WriteHealth>,
}

const TX_QUEUE_CAPACITY: usize = 2048;

// How long until nonces for other signers (than node's own) expire
const OTHER_SIGNER_NONCE_EXPIRATION: Duration = Duration::from_mins(5);

// How long a tracking id handed out by Blokli is remembered to detect deduplicated submissions.
// Must outlive the time a transaction can stay in flight, i.e. the longest tracking timeout.
const ISSUED_TX_ID_RETENTION: Duration = Duration::from_mins(5);

struct FixedTti {
    fixed: Address,
    tti: std::time::Duration,
}

impl FixedTti {
    #[inline]
    fn duration_for(&self, key: &Address) -> Option<Duration> {
        if key == &self.fixed {
            None // expiration cleared => never expires by time
        } else {
            Some(self.tti) // standard time-to-idle
        }
    }
}

impl moka::Expiry<Address, std::sync::Arc<AtomicU64>> for FixedTti {
    fn expire_after_create(&self, key: &Address, _: &std::sync::Arc<AtomicU64>, _: Instant) -> Option<Duration> {
        self.duration_for(key)
    }

    fn expire_after_read(
        &self,
        key: &Address,
        _: &std::sync::Arc<AtomicU64>,
        _: Instant,
        _: Option<Duration>,
        _: Instant,
    ) -> Option<Duration> {
        self.duration_for(key)
    }

    fn expire_after_update(
        &self,
        key: &Address,
        _: &std::sync::Arc<AtomicU64>,
        _: Instant,
        _: Option<Duration>,
    ) -> Option<Duration> {
        self.duration_for(key)
    }
}

impl<C, R> TransactionSequencer<C, R>
where
    C: BlokliQueryClient + BlokliTransactionClient + Send + Sync + 'static,
    R: SignableTransaction + Clone + Send + Sync + 'static,
{
    pub(crate) fn new(
        signer: ChainKeypair,
        client: std::sync::Arc<C>,
        nonce_gap_tolerance: Duration,
        write_health: std::sync::Arc<WriteHealth>,
    ) -> Self {
        tracing::debug!(signer = %signer.public().to_address(), "starting transaction sequencer");

        let client_clone = client.clone();
        let signer_addr_own = signer.public().to_address();
        let (sender, receiver) = futures::channel::mpsc::channel::<TxRequest<R>>(TX_QUEUE_CAPACITY);

        // Nonce of our node signer never expires, all other signers expire after a few minutes
        let current_nonce = moka::sync::CacheBuilder::new(1024)
            .expire_after(FixedTti {
                fixed: signer.public().to_address(),
                tti: OTHER_SIGNER_NONCE_EXPIRATION,
            })
            .build();

        let current_nonce_handle = current_nonce.clone();

        // Tracking ids Blokli has already handed out to this sequencer.
        //
        // When Blokli recognizes a submission as a retry of a HOPR action that is still in flight,
        // it does not broadcast it and returns the id of the transaction already tracking that
        // action instead. The client reports this as an ordinary success, but the nonce the retry
        // was signed with was never used: incrementing the local nonce would open a gap that
        // stalls every later transaction of that signer. Since the in-flight transaction was
        // submitted through this sequencer, its id has been seen before, which identifies the
        // deduplication.
        let issued_tx_ids = moka::sync::CacheBuilder::new(4 * TX_QUEUE_CAPACITY as u64)
            .time_to_live(ISSUED_TX_ID_RETENTION)
            .build();

        let nonce_gaps = moka::sync::Cache::new(1024);
        // Alternate signers must not replace the node's nonce samples.
        let node_address = signer.public().to_address();
        let queue_depth = std::sync::Arc::new(QueueDepth::default());
        let dequeued = queue_depth.clone();
        let queue_health = write_health.clone();

        hopr_utils::runtime::prelude::spawn(
            receiver
                .for_each(
                    move |(tx, tx_signer, operation, notifier, admission): (
                        R,
                        Option<ChainKeypair>,
                        &'static str,
                        _,
                        Admission,
                    )| {
                        dequeued.dequeued();
                        let submit_started = Instant::now();
                        let client = client_clone.clone();
                        let signer = tx_signer.unwrap_or_else(|| signer.clone());
                        let signer_addr = signer.public().to_address();
                        let current_nonce = current_nonce.clone();
                        let nonce_gaps = nonce_gaps.clone();
                        let issued_tx_ids = issued_tx_ids.clone();
                        let write_health = queue_health.clone();
                        async move {
                            // The nonce counter the submission selected its nonce from, set once it is read
                            let mut selected_nonce = None;
                            // Outer `Err`: the transaction never reached Blokli, inner: Blokli's outcome
                            let submission = async {
                                // Admission was checked once when this write was enqueued, which can be long
                                // before it reaches the front of this queue. A write with no reservation of
                                // its own must not go out while the path is currently stalled or recovering;
                                // one that holds the probe reservation is exactly the write allowed to,
                                // regardless. Checked again immediately before each signing attempt below:
                                // this one only avoids the gas and nonce reads when already obviously held
                                // back.
                                if held_back(&write_health, admission) {
                                    return Err(write_path_held_back_error());
                                }
                                let (chain_id, gas_estimation) = read_gas_estimation(client.as_ref()).await?;

                                let pending = client
                                    .query_transaction_count(&signer_addr.into())
                                    .map_err(ConnectorError::from)
                                    .await?;
                                let local_nonce =
                                    selected_nonce.insert(current_nonce.entry(signer_addr).or_default().into_value());
                                let nonce =
                                    sync_nonce(local_nonce, &nonce_gaps, signer_addr, pending, nonce_gap_tolerance);
                                if signer_addr == node_address {
                                    record_nonce("local", nonce);
                                    record_nonce("chain_pending", pending);
                                }

                                submit_with_retry(
                                    nonce,
                                    gas_estimation,
                                    pending,
                                    local_nonce,
                                    |nonce, gas_estimation| {
                                        tracing::Span::current().record("nonce", nonce);
                                        let tx = tx.clone();
                                        let client = &client;
                                        let signer = &signer;
                                        let write_health = &write_health;
                                        async move {
                                            // The gas or nonce read above, or an earlier attempt's retry
                                            // delay, can itself take long enough to straddle a stall that
                                            // started, or a recovery that ended, after the check above ran.
                                            // Every attempt, including a retry, is rechecked right before it
                                            // signs.
                                            if held_back(write_health, admission) {
                                                return Err(write_path_held_back_error());
                                            }
                                            let tx = tx
                                                .sign_and_encode_to_eip2718(
                                                    nonce,
                                                    chain_id,
                                                    gas_estimation.into(),
                                                    signer,
                                                )
                                                .await?;
                                            tracing::debug!("submitting transaction");
                                            Ok(client
                                                .submit_and_track_transaction(&tx)
                                                .map_err(ConnectorError::from)
                                                .await)
                                        }
                                    },
                                    || async {
                                        client
                                            .query_transaction_count(&signer_addr.into())
                                            .map_err(ConnectorError::from)
                                            .await
                                    },
                                    || async { read_gas_estimation(&*client).await.map(|(_, gas)| gas) },
                                )
                                .await
                            }
                            .await;

                            let deduplicated = matches!(
                                &submission,
                                Ok(Ok(tx_id)) if !record_issued_tx_id(&issued_tx_ids, tx_id)
                            );
                            match nonce_consumed(&submission, deduplicated) {
                                Some(true) => {
                                    // Counted on the counter the submission selected its nonce from, not on a fresh
                                    // lookup: tracking may have invalidated the entry meanwhile, and a new entry would
                                    // be advanced past the pending count of the chain, which reuses the nonce of
                                    // another transaction. The orphaned counter takes the increment instead, and the
                                    // next submission re-reads the pending count into the new entry.
                                    let prev_nonce = selected_nonce
                                        .as_deref()
                                        .map_or(0, |nonce| nonce.fetch_add(1, std::sync::atomic::Ordering::SeqCst));

                                    tracing::debug!(
                                        prev_nonce,
                                        ?submission,
                                        "nonce incremented due to tx success or rejection"
                                    );
                                }
                                Some(false) => tracing::debug!(deduplicated, ?submission, "nonce not consumed"),
                                None => {
                                    current_nonce.invalidate(&signer_addr);
                                    tracing::warn!(
                                        ?submission,
                                        "unknown whether the nonce was consumed, re-reading it from the chain"
                                    );
                                }
                            }

                            let outcome = submit_outcome(&submission, deduplicated);
                            if submission_counts_as_unanswered(outcome) {
                                write_health.record_unanswered(admission);
                            } else if submission_is_terminal(outcome) {
                                // An accepted or deduplicated submission goes on to tracking, which
                                // resolves a probe slot later; every other outcome is terminal here, so
                                // a probe held for it must be released now.
                                write_health.release_probe(admission);
                            }
                            // Only a submission that reached Blokli has a submit duration worth reporting.
                            let submitted_in = matches!(submission, Ok(Ok(_)))
                                .then(|| elapsed_seconds(submit_started, Instant::now()));
                            (submission.and_then(|res| res), outcome, submitted_in)
                        }
                        .instrument(tracing::debug_span!(
                            "sequence_transaction",
                            signer = %signer_addr,
                            nonce = tracing::field::Empty
                        ))
                        .map(move |(res, outcome, submitted_in)| {
                            if notifier.send(res).is_err() {
                                tracing::debug!(
                                    "failed to notify transaction result - the caller may not want to await the \
                                     result anymore."
                                );
                            }
                            record_tx_outcome(operation, PHASE_SUBMIT, outcome);
                            if let Some(seconds) = submitted_in {
                                record_tx_duration(operation, PHASE_SUBMIT, seconds);
                            }
                        })
                    },
                )
                .inspect(|_| tracing::warn!("transaction sequencer queue stopped")),
        );

        Self {
            sender,
            client,
            current_nonce: current_nonce_handle,
            own_signer: signer_addr_own,
            queue_depth,
            write_health,
        }
    }
}

type Submission = errors::Result<errors::Result<blokli_client::api::TxId>>;

/// Reads the chain id and the fees to sign with from Blokli.
async fn read_gas_estimation<C: BlokliQueryClient + Sync>(client: &C) -> errors::Result<(u64, GasEstimation)> {
    let chain_info = client.query_chain_info().map_err(ConnectorError::from).await?;
    tracing::debug!(chain_id = chain_info.chain_id, "chain info retrieved for tx");

    let parsed_chain_info = model_to_chain_info(chain_info)?;
    let chain_id = parsed_chain_info.info.chain_id;
    let gas_estimation = GasEstimation::from(parsed_chain_info);
    tracing::debug!(?gas_estimation, "gas estimation used for tx");
    Ok((chain_id, gas_estimation))
}

/// Signs and submits a transaction with `nonce` and `gas` through `attempt`, and corrects it once
/// when Blokli's refusal says what was wrong with it.
///
/// - `NONCE_TOO_HIGH`: the nonce was not consumed and the local nonce is ahead of what the chain expects. The chain's
///   pending count is re-read through `read_pending` and adopted as the local nonce. The pending count never goes below
///   `first_pending`, the one read at the start of the submission, and one that does not lie below the refused nonce is
///   not worth a retry.
/// - `NONCE_TOO_LOW`: the nonce was already used and the local nonce is behind. The pending count is re-read and
///   adopted the same way, but only if it lies above the refused nonce.
/// - `FEE_TOO_LOW`: the nonce was not consumed. The fees are read again through `read_gas`, and the transaction is
///   signed at the same nonce only if they are higher than the ones just refused. Blokli caches its estimate for a
///   block, so an unchanged estimate would be refused again.
///
/// The correction happens at most once per submission, whatever the refusal: a second refusal is
/// returned as is. Failing to read the corrected value returns the first refusal.
async fn submit_with_retry<A, AFut, P, PFut, G, GFut>(
    nonce: u64,
    gas: GasEstimation,
    first_pending: u64,
    local: &AtomicU64,
    mut attempt: A,
    read_pending: P,
    read_gas: G,
) -> Submission
where
    A: FnMut(u64, GasEstimation) -> AFut,
    AFut: Future<Output = Submission>,
    P: FnOnce() -> PFut,
    PFut: Future<Output = errors::Result<u64>>,
    G: FnOnce() -> GFut,
    GFut: Future<Output = errors::Result<GasEstimation>>,
{
    let first = attempt(nonce, gas).await;
    let Ok(Err(error)) = &first else {
        return first;
    };

    match error.refusal_code() {
        Some(code @ (RefusalCode::NonceTooHigh | RefusalCode::NonceTooLow)) => match read_pending().await {
            Ok(re_read) => {
                let pending = re_read.max(first_pending);
                let usable = if code == RefusalCode::NonceTooHigh {
                    pending < nonce
                } else {
                    pending > nonce
                };
                if !usable {
                    tracing::warn!(
                        nonce,
                        pending,
                        ?code,
                        "pending count does not correct the refused nonce"
                    );
                    return first;
                }
                tracing::warn!(
                    nonce,
                    pending,
                    ?code,
                    "nonce refused, retrying once with the chain's pending count"
                );
                local.store(pending, std::sync::atomic::Ordering::Relaxed);
                attempt(pending, gas).await
            }
            Err(error) => {
                tracing::warn!(%error, ?code, "failed to re-read the pending count after a refused nonce");
                first
            }
        },
        Some(RefusalCode::FeeTooLow) => match read_gas().await {
            Ok(new_gas)
                if new_gas.max_fee_per_gas > gas.max_fee_per_gas
                    || new_gas.max_priority_fee_per_gas > gas.max_priority_fee_per_gas =>
            {
                tracing::warn!(
                    nonce,
                    old_max_fee = gas.max_fee_per_gas,
                    new_max_fee = new_gas.max_fee_per_gas,
                    "fees refused as too low, retrying once with Blokli's current estimate"
                );
                attempt(nonce, new_gas).await
            }
            Ok(_) => {
                tracing::warn!(nonce, "fees refused as too low, but Blokli's estimate did not increase");
                first
            }
            Err(error) => {
                tracing::warn!(%error, "failed to re-read the fees after they were refused as too low");
                first
            }
        },
        _ => first,
    }
}

/// Whether Blokli found a timed out transaction to leave its nonce unused, so that the local nonce is ahead.
///
/// This is the case when the RPC node dropped the transaction, or an earlier nonce of the signer is missing
/// altogether. Every later transaction of the signer then waits for a nonce that is never mined, until the
/// local nonce is read from the chain again. A transaction that is merely underpriced or queued behind pending
/// ones keeps its nonce, and a replaced one lost it to another transaction.
fn nonce_is_free(error: &ConnectorError) -> bool {
    error
        .unmined_diagnosis()
        .is_some_and(|diagnosis| reason_leaves_nonce_free(&diagnosis.reason))
}

fn reason_leaves_nonce_free(reason: &blokli_client::api::types::UnminedReason) -> bool {
    use blokli_client::api::types::UnminedReason;

    matches!(reason, UnminedReason::Dropped | UnminedReason::NonceGap)
}

/// Records a tracking id returned by Blokli.
///
/// Returns `false` if the id had already been issued before, meaning Blokli deduplicated the
/// submission to a transaction that is already in flight.
fn record_issued_tx_id(
    issued: &moka::sync::Cache<blokli_client::api::TxId, ()>,
    tx_id: &blokli_client::api::TxId,
) -> bool {
    if issued.contains_key(tx_id) {
        false
    } else {
        issued.insert(tx_id.clone(), ());
        true
    }
}

/// Raises `local` to the chain's `pending` count, or lowers it there once it stayed ahead of an
/// unchanging count for `tolerance`: the missing nonce would otherwise block the signer for good.
fn sync_nonce(
    local: &AtomicU64,
    gaps: &moka::sync::Cache<Address, (u64, Instant)>,
    signer: Address,
    pending: u64,
    tolerance: Duration,
) -> u64 {
    let prev_nonce = local.load(std::sync::atomic::Ordering::Relaxed);
    if let Some(gap_age) = nonce_gap_age(gaps, signer, prev_nonce, pending).filter(|age| *age >= tolerance) {
        tracing::warn!(
            prev_nonce,
            pending,
            ?gap_age,
            %signer,
            "local nonce stayed ahead of the chain's pending count, resyncing it"
        );
        local.store(pending, std::sync::atomic::Ordering::Relaxed);
        gaps.invalidate(&signer);
    }
    tracing::debug!(prev_nonce, tx_count = pending, "transaction count retrieved");
    local
        .fetch_max(pending, std::sync::atomic::Ordering::Relaxed)
        .max(pending)
}

/// How long `signer`'s local nonce has stayed ahead of the same pending count, `None` if it is not ahead.
///
/// A pending count that moves means transactions are still being mined, so the gap starts over.
fn nonce_gap_age(
    gaps: &moka::sync::Cache<Address, (u64, Instant)>,
    signer: Address,
    local: u64,
    pending: u64,
) -> Option<Duration> {
    if local <= pending {
        gaps.invalidate(&signer);
        return None;
    }
    match gaps.get(&signer) {
        Some((gap_pending, since)) if gap_pending == pending => Some(since.elapsed()),
        _ => {
            gaps.insert(signer, (pending, Instant::now()));
            Some(Duration::ZERO)
        }
    }
}

/// Records a chain write as abandoned when it is dropped before it produced a result.
///
/// The caller of a chain write can stop waiting after the transaction was submitted, which leaves
/// the write in flight. Counting that as an abandoned caller keeps it visible; the transaction then
/// records no phase outcome, because it has none yet.
struct AbandonGuard<F: FnOnce()> {
    on_abandon: Option<F>,
}

impl<F: FnOnce()> AbandonGuard<F> {
    fn new(on_abandon: F) -> Self {
        Self {
            on_abandon: Some(on_abandon),
        }
    }

    /// Disarms the guard. Call this once the result reached the caller.
    fn complete(mut self) {
        self.on_abandon = None;
    }
}

impl<F: FnOnce()> Drop for AbandonGuard<F> {
    fn drop(&mut self) {
        if let Some(on_abandon) = self.on_abandon.take() {
            on_abandon();
        }
    }
}

/// Outcome of the submit phase of a chain write.
fn submit_outcome(
    submission: &errors::Result<errors::Result<blokli_client::api::TxId>>,
    deduplicated: bool,
) -> &'static str {
    match submission {
        Err(_) => "transport_error",
        Ok(Ok(_)) if deduplicated => "deduplicated",
        Ok(Ok(_)) => "accepted",
        Ok(Err(error)) if error.is_refused_before_broadcast() => "refused_before_broadcast",
        Ok(Err(error)) if error.refusal_code().is_some() => "rpc_rejected",
        // The explicit `Ok(...)` wrap around `submit_and_track_transaction` in the submit closure
        // means a connection failure from that call lands here, in the inner `Err`, rather than in
        // the outer one above. Without this check it would be indistinguishable from an actual
        // submit-phase timeout or 5xx that did reach Blokli.
        Ok(Err(error)) if error.is_transport_error() => "transport_error",
        Ok(Err(_)) => "unknown",
    }
}

/// Whether a submission `outcome` that did not become a tracked transaction counts toward the
/// write-health streak.
///
/// Only a tracked confirmation, revert, or failed validation clears the streak (see
/// [`track_write_health`]), so nothing here ever answers it; the question is only whether it is
/// neither (never reached Blokli's broadcast pipeline, or a recognized refusal from it or from
/// Blokli's policy or read side before broadcast) or unanswered. One submission getting an RPC
/// answer (`rpc_rejected`) says the broadcast pipeline is alive for that submission, not that the
/// write path as a whole is healthy, and other writes can still be stuck in tracking at the same
/// time, so it counts as neither; it is still terminal (see [`submission_is_terminal`]), which
/// releases the probe slot it held without clearing the count. Only a submission Blokli could not
/// resolve to an accept or a recognized refusal (`unknown`: a submit-phase timeout or a 5xx that did
/// reach Blokli) counts as unanswered, or a Blokli whose submit endpoint keeps failing would stay
/// `Ready` forever.
fn submission_counts_as_unanswered(outcome: &str) -> bool {
    outcome == "unknown"
}

/// Whether a submission `outcome` never becomes a tracked transaction, so a write-health probe held
/// for it must be released at once instead of waiting for a track result that will never come.
fn submission_is_terminal(outcome: &str) -> bool {
    !matches!(outcome, "accepted" | "deduplicated")
}

/// Whether a write holding `admission` must be held back right now rather than signed and sent.
///
/// A write with no reservation of its own (`Admission::Clear`) must not go out while the path is
/// stalled, nor during the gap between the hold ending and the one admitted probe resolving:
/// `is_stalled` alone clears the instant the hold ends, before that probe's own outcome is known,
/// so both checks are needed together. A write holding the probe reservation is exactly the one
/// allowed to go out in either case.
fn held_back(write_health: &WriteHealth, admission: Admission) -> bool {
    (write_health.is_stalled() || write_health.has_outstanding_probe()) && matches!(admission, Admission::Clear)
}

/// The retryable error returned to a caller whose write was held back by [`held_back`].
fn write_path_held_back_error() -> ConnectorError {
    ConnectorError::InvalidState("the write path is probing after a stall; wait for the outstanding write to resolve")
}

/// Outcome of a chain write whose tracking failed.
///
/// A tracking timeout is its own outcome: the transaction may still confirm, so reporting it as a
/// failure hides writes that are alive and makes a caller's retry look like a chain fault. The
/// tracking deadline is this connector's own timer, so a client timeout that ran out the whole
/// deadline is that outcome; a shorter one is a transport fault.
fn track_failure_outcome(
    error: &ConnectorError,
    waited: std::time::Duration,
    deadline: std::time::Duration,
) -> &'static str {
    match error.tracking_error() {
        Some(blokli_client::errors::TrackingErrorKind::Timeout) => "tracking_timeout",
        Some(blokli_client::errors::TrackingErrorKind::Reverted) => "reverted",
        Some(blokli_client::errors::TrackingErrorKind::ValidationFailed) => "validation_failed",
        Some(blokli_client::errors::TrackingErrorKind::SubmissionFailed) => "submission_failed",
        None if error.is_client_timeout() && waited >= deadline => "tracking_timeout",
        None => "transport_error",
    }
}

/// Whether a failed tracking `outcome` (from [`track_failure_outcome`]) is Blokli's conclusive
/// answer about the write, so the write-health streak should clear.
///
/// A revert or a failed validation is conclusive. A submission that reached Blokli but failed to
/// land (`submission_failed`) can still get mined, so it is unanswered the same as a timeout or a
/// transport fault; matched explicitly, with every other outcome unanswered by default, so an
/// outcome this match does not yet know about cannot silently clear the count.
fn track_write_health(outcome: &str) -> bool {
    matches!(outcome, "reverted" | "validation_failed")
}

/// Outcome of a chain write that confirmed.
///
/// A Safe-wrapped transaction can confirm while the action inside it reverted, which the caller
/// receives as `InnerTxFailed`. Reporting that as `confirmed` would count a failed write as a
/// success.
pub(crate) fn confirmed_outcome(safe_execution_succeeded: Option<bool>) -> &'static str {
    match safe_execution_succeeded {
        Some(false) => "inner_failed",
        _ => "confirmed",
    }
}

/// Whether the nonce the transaction was signed with is now used up, by it or by another
/// transaction. `None` when the result does not tell.
fn nonce_consumed(
    submission: &errors::Result<errors::Result<blokli_client::api::TxId>>,
    deduplicated: bool,
) -> Option<bool> {
    let error = match submission {
        Err(_) => return Some(false),
        Ok(Ok(_)) => return Some(!deduplicated),
        Ok(Err(error)) => error,
    };
    if error.is_refused_before_broadcast() {
        return Some(false);
    }
    match error.refusal_code() {
        // a transaction already holds this nonce, mined or pending: it is consumed whatever the cache says
        Some(RefusalCode::ReplacementUnderpriced) => Some(true),
        Some(RefusalCode::FeeTooLow | RefusalCode::InsufficientFunds) => Some(false),
        // NONCE_TOO_LOW or NONCE_TOO_HIGH refused again after their correction, unverified ALREADY_KNOWN,
        // unclassified RPC errors, transport failures
        _ => None,
    }
}

impl<C, R> TransactionSequencer<C, R>
where
    C: BlokliTransactionClient + Send + Sync + 'static,
{
    /// Adds the transaction to the [`TransactionSequencer`] queue.
    ///
    /// The `timeout_until_finalized` is a total time until the TX is submitted and either confirmed or rejected.
    /// The `operation` is the metric label of the write, such as `open_channel`. The `admission` is the
    /// caller's own write-health [`Admission`] from `try_admit`, carried along so whichever phase
    /// settles this write's outcome can resolve or release the exact reservation it holds, not a
    /// different write's.
    pub async fn enqueue_transaction(
        &self,
        transaction: R,
        timeout_until_finalized: std::time::Duration,
        custom_signer: Option<ChainKeypair>,
        operation: &'static str,
        admission: Admission,
    ) -> errors::Result<impl Future<Output = errors::Result<blokli_client::api::types::Transaction>>> {
        let (notifier_tx, notifier_rx) = futures::channel::oneshot::channel();
        let signer_addr = custom_signer
            .as_ref()
            .map_or(self.own_signer, |signer| signer.public().to_address());
        let current_nonce = self.current_nonce.clone();

        self.queue_depth.enqueued();
        // Released if this call is cancelled before the request reaches the queue: nothing else would
        // ever resolve or release the reservation this write holds in that case. Disarmed once the
        // request is queued, handing responsibility for it to the worker and, past submission, to the
        // guard below.
        let pre_queue_guard = {
            let write_health = self.write_health.clone();
            AbandonGuard::new(move || write_health.release_probe(admission))
        };
        self.sender
            .clone()
            .send((transaction, custom_signer, operation, notifier_tx, admission))
            .await
            .map_err(|_| {
                self.queue_depth.dequeued();
                ConnectorError::InvalidState("transaction queue dropped")
            })?;
        pre_queue_guard.complete();

        // Created before the future exists, so dropping it unpolled still counts the abandonment.
        // The write is alive on chain in that case: counting a failure would misreport it, but a
        // probe slot it held must still be released, or it would lock out every later write.
        let write_health = self.write_health.clone();
        let abandoned = AbandonGuard::new(move || {
            record_caller_abandoned(operation);
            write_health.release_probe(admission);
        });
        Ok(async move {
            let result = async {
                let tx_id = notifier_rx
                    .await
                    .map_err(|_| ConnectorError::InvalidState("transaction notifier dropped"))??;
                tracing::debug!(?tx_id, "transaction tracking id received");

                let tracking_started = Instant::now();
                let tracked = self
                    .client
                    .track_transaction(tx_id, timeout_until_finalized)
                    .await
                    .map_err(ConnectorError::from)
                    .and_then(|outcome| match outcome {
                        TransactionTrackingOutcome::Confirmed(tx) => Ok(tx),
                        // The client deadline elapsed without a terminal status. This was reported as a
                        // timeout before the client distinguished the two, and is kept that way here.
                        TransactionTrackingOutcome::StatusUnknown { .. } => {
                            Err(ConnectorError::from(blokli_client::errors::BlokliClientError::from(
                                blokli_client::errors::ErrorKind::TrackingError(TrackingErrorKind::Timeout),
                            )))
                        }
                    });
                tracing::debug!(?tracked, "transaction tracking done");
                let waited = tracking_started.elapsed();
                // A confirmed transaction is classified where the Safe execution result is known.
                if let Err(error) = &tracked {
                    if nonce_is_free(error) {
                        tracing::warn!(
                            %signer_addr,
                            diagnosis = ?error.unmined_diagnosis(),
                            "transaction left unmined with its nonce unused, re-reading the nonce from the chain"
                        );
                        current_nonce.invalidate(&signer_addr);
                    }
                    let outcome = track_failure_outcome(error, waited, timeout_until_finalized);
                    record_tx_outcome(operation, PHASE_TRACK, outcome);
                    if track_write_health(outcome) {
                        self.write_health.record_answered();
                    } else {
                        self.write_health.record_unanswered(admission);
                    }
                } else {
                    self.write_health.record_answered();
                }
                record_tx_duration(
                    operation,
                    PHASE_TRACK,
                    elapsed_seconds(tracking_started, Instant::now()),
                );
                tracked
            }
            .await;
            abandoned.complete();
            result
        })
    }
}

impl<C, R> Drop for TransactionSequencer<C, R> {
    fn drop(&mut self) {
        // Causes the internally spawned task that drives the queue to terminate
        self.sender.close_channel();
    }
}

#[cfg(test)]
mod tests {
    use blokli_client::errors::{ErrorKind, TrackingErrorKind};

    use super::*;

    fn failed(kind: ErrorKind) -> errors::Result<errors::Result<blokli_client::api::TxId>> {
        Ok(Err(errors::test_support::client_error(kind)))
    }

    fn rpc_refusal(code: &str) -> errors::Result<errors::Result<blokli_client::api::TxId>> {
        failed(ErrorKind::BlokliError {
            kind: "rpc error",
            code: code.into(),
            message: "refused by the rpc node".into(),
        })
    }

    #[test]
    fn nonce_is_consumed_by_a_broadcast_tx_or_a_competing_one() {
        assert_eq!(Some(true), nonce_consumed(&Ok(Ok("tx-1".into())), false));
        assert_eq!(
            Some(true),
            nonce_consumed(&rpc_refusal("REPLACEMENT_UNDERPRICED"), false)
        );
    }

    #[test]
    fn nonce_is_not_consumed_when_nothing_got_into_the_mempool() {
        assert_eq!(
            Some(false),
            nonce_consumed(&Ok(Ok("tx-1".into())), true),
            "deduplicated"
        );
        assert_eq!(
            Some(false),
            nonce_consumed(&Err(ConnectorError::ServerNotHealthy), false),
            "failed before submission"
        );
        assert_eq!(Some(false), nonce_consumed(&rpc_refusal("FEE_TOO_LOW"), false));
        assert_eq!(Some(false), nonce_consumed(&rpc_refusal("INSUFFICIENT_FUNDS"), false));
        let overloaded = failed(ErrorKind::BlokliError {
            kind: "overloaded",
            code: "OVERLOADED".into(),
            message: "too many tracked transactions".into(),
        });
        assert_eq!(Some(false), nonce_consumed(&overloaded, false));
    }

    #[test]
    fn a_dropped_future_counts_as_an_abandoned_caller() {
        let abandoned = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = {
            let abandoned = abandoned.clone();
            move || {
                abandoned.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        };

        {
            let _guard = AbandonGuard::new(count.clone());
        }
        assert_eq!(1, abandoned.load(std::sync::atomic::Ordering::SeqCst));

        let completed = AbandonGuard::new(count);
        completed.complete();
        assert_eq!(
            1,
            abandoned.load(std::sync::atomic::Ordering::SeqCst),
            "a caller that received the result is not abandoned"
        );
    }

    #[test]
    fn an_unpolled_future_still_counts_the_caller_as_abandoned() {
        let abandoned = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = {
            let abandoned = abandoned.clone();
            move || {
                abandoned.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        };

        let guard = AbandonGuard::new(count);
        let future = async move {
            guard.complete();
        };
        drop(future);

        assert_eq!(
            1,
            abandoned.load(std::sync::atomic::Ordering::SeqCst),
            "the guard is created before the future is built, so dropping it unpolled counts"
        );
    }

    #[test]
    fn nonce_consumption_is_unknown_when_the_result_does_not_tell() {
        // the nonce codes reach here only after their single correction was refused as well
        for code in ["NONCE_TOO_HIGH", "NONCE_TOO_LOW", "ALREADY_KNOWN", "RPC_ERROR"] {
            assert_eq!(None, nonce_consumed(&rpc_refusal(code), false), "{code}");
        }
        assert_eq!(None, nonce_consumed(&failed(ErrorKind::Timeout), false), "transport");
    }

    const LOW_FEE: u128 = 1_000;
    const HIGH_FEE: u128 = 5_000;

    fn gas(max_fee_per_gas: u128) -> GasEstimation {
        GasEstimation {
            max_fee_per_gas,
            ..GasEstimation::default()
        }
    }

    /// What a run of [`submit_with_retry`] did.
    struct Run {
        /// Nonce and max fee of every attempt, in order.
        attempts: Vec<(u64, u128)>,
        /// The local nonce after the run.
        local: u64,
        result: Submission,
        pending_reads: usize,
        gas_reads: usize,
    }

    /// Setup of a run: the nonce, the pending counts and the fees Blokli returns, and the attempt results.
    struct Setup {
        nonce: u64,
        first_pending: u64,
        pending: errors::Result<u64>,
        new_gas: errors::Result<GasEstimation>,
        outcomes: Vec<Submission>,
    }

    impl Setup {
        fn new(nonce: u64, pending: u64, outcomes: Vec<Submission>) -> Self {
            Self {
                nonce,
                first_pending: pending,
                pending: Ok(pending),
                new_gas: Ok(gas(HIGH_FEE)),
                outcomes,
            }
        }

        async fn run(self) -> Run {
            let attempts = std::sync::Mutex::new(Vec::new());
            let outcomes = std::sync::Mutex::new(self.outcomes.into_iter());
            let local = AtomicU64::new(self.nonce);
            let reads = std::sync::Mutex::new((0usize, 0usize));
            let result = submit_with_retry(
                self.nonce,
                gas(LOW_FEE),
                self.first_pending,
                &local,
                |nonce, gas| {
                    attempts.lock().unwrap().push((nonce, gas.max_fee_per_gas));
                    let outcome = outcomes.lock().unwrap().next().expect("unexpected extra attempt");
                    async move { outcome }
                },
                || {
                    reads.lock().unwrap().0 += 1;
                    async { self.pending }
                },
                || {
                    reads.lock().unwrap().1 += 1;
                    async { self.new_gas }
                },
            )
            .await;
            let (pending_reads, gas_reads) = reads.into_inner().unwrap();
            Run {
                attempts: attempts.into_inner().unwrap(),
                local: local.load(std::sync::atomic::Ordering::Relaxed),
                result,
                pending_reads,
                gas_reads,
            }
        }
    }

    fn ok() -> Submission {
        Ok(Ok("tx-1".into()))
    }

    #[tokio::test]
    async fn too_high_nonce_is_resubmitted_once_with_the_pending_count() {
        let run = Setup::new(9, 5, vec![rpc_refusal("NONCE_TOO_HIGH"), ok()]).run().await;

        assert_eq!(
            vec![(9, LOW_FEE), (5, LOW_FEE)],
            run.attempts,
            "re-signed with the re-read nonce"
        );
        assert_eq!(5, run.local, "pending count adopted as the local nonce");
        assert_eq!(Some(true), nonce_consumed(&run.result, false));
        assert_eq!(0, run.gas_reads, "the fees are not read for a nonce refusal");
    }

    #[tokio::test]
    async fn too_high_nonce_never_retries_below_the_first_pending_count() {
        let mut setup = Setup::new(9, 7, vec![rpc_refusal("NONCE_TOO_HIGH"), ok()]);
        setup.pending = Ok(5);
        let run = setup.run().await;

        assert_eq!(vec![9, 7], run.attempts.iter().map(|a| a.0).collect::<Vec<_>>());
        assert_eq!(7, run.local, "the lower re-read count is not adopted");
    }

    #[tokio::test]
    async fn too_high_nonce_is_not_resigned_when_pending_reaches_it() {
        let mut setup = Setup::new(9, 9, vec![rpc_refusal("NONCE_TOO_HIGH")]);
        setup.pending = Ok(5);
        let run = setup.run().await;

        assert_eq!(1, run.attempts.len(), "same nonce is not signed again");
        assert_eq!(9, run.local);
        assert_eq!(None, nonce_consumed(&run.result, false));
    }

    #[tokio::test]
    async fn too_low_nonce_is_resubmitted_once_with_the_pending_count() {
        let mut setup = Setup::new(5, 5, vec![rpc_refusal("NONCE_TOO_LOW"), ok()]);
        setup.pending = Ok(8);
        let run = setup.run().await;

        assert_eq!(vec![(5, LOW_FEE), (8, LOW_FEE)], run.attempts);
        assert_eq!(8, run.local, "pending count adopted as the local nonce");
        assert_eq!(Some(true), nonce_consumed(&run.result, false));
        assert_eq!(0, run.gas_reads);
    }

    #[tokio::test]
    async fn too_low_nonce_is_not_resigned_when_pending_does_not_pass_it() {
        let run = Setup::new(5, 5, vec![rpc_refusal("NONCE_TOO_LOW")]).run().await;

        assert_eq!(1, run.attempts.len());
        assert_eq!(5, run.local);
        assert_eq!(None, nonce_consumed(&run.result, false), "left for a re-read");
    }

    #[tokio::test]
    async fn nonce_refusals_are_not_retried_twice() {
        for (code, pending) in [("NONCE_TOO_HIGH", 5), ("NONCE_TOO_LOW", 12)] {
            let mut setup = Setup::new(9, 5, vec![rpc_refusal(code), rpc_refusal(code)]);
            setup.pending = Ok(pending);
            let run = setup.run().await;

            assert_eq!(2, run.attempts.len(), "{code}");
            assert_eq!(None, nonce_consumed(&run.result, false), "{code}: left for a re-read");
        }
    }

    #[tokio::test]
    async fn nonce_refusals_are_returned_when_the_pending_count_cannot_be_read() {
        for code in ["NONCE_TOO_HIGH", "NONCE_TOO_LOW"] {
            let mut setup = Setup::new(9, 5, vec![rpc_refusal(code)]);
            setup.pending = Err(ConnectorError::ServerNotHealthy);
            let run = setup.run().await;

            assert_eq!(1, run.attempts.len(), "{code}");
            assert_eq!(9, run.local, "{code}");
            assert_eq!(None, nonce_consumed(&run.result, false), "{code}");
        }
    }

    #[tokio::test]
    async fn too_low_fees_are_resubmitted_once_at_the_same_nonce_with_the_current_estimate() {
        let run = Setup::new(9, 5, vec![rpc_refusal("FEE_TOO_LOW"), ok()]).run().await;

        assert_eq!(
            vec![(9, LOW_FEE), (9, HIGH_FEE)],
            run.attempts,
            "same nonce, higher fees"
        );
        assert_eq!(9, run.local, "the nonce did not move");
        assert_eq!(Some(true), nonce_consumed(&run.result, false));
        assert_eq!(0, run.pending_reads, "the pending count is not read for a fee refusal");
    }

    #[tokio::test]
    async fn too_low_fees_are_not_resigned_when_the_estimate_did_not_increase() {
        for new_gas in [gas(LOW_FEE), gas(LOW_FEE - 1)] {
            let mut setup = Setup::new(9, 5, vec![rpc_refusal("FEE_TOO_LOW")]);
            setup.new_gas = Ok(new_gas);
            let run = setup.run().await;

            assert_eq!(1, run.attempts.len());
            assert_eq!(Some(false), nonce_consumed(&run.result, false), "nonce stays free");
        }
    }

    #[tokio::test]
    async fn too_low_fees_are_returned_when_the_estimate_cannot_be_read() {
        let mut setup = Setup::new(9, 5, vec![rpc_refusal("FEE_TOO_LOW")]);
        setup.new_gas = Err(ConnectorError::ServerNotHealthy);
        let run = setup.run().await;

        assert_eq!(1, run.attempts.len());
        assert_eq!(Some(false), nonce_consumed(&run.result, false));
    }

    #[tokio::test]
    async fn too_low_fees_are_not_retried_twice() {
        let run = Setup::new(9, 5, vec![rpc_refusal("FEE_TOO_LOW"), rpc_refusal("FEE_TOO_LOW")])
            .run()
            .await;

        assert_eq!(2, run.attempts.len());
        assert_eq!(1, run.gas_reads);
        assert_eq!(Some(false), nonce_consumed(&run.result, false));
    }

    #[tokio::test]
    async fn other_refusals_and_successes_are_not_resubmitted() {
        for code in [
            "REPLACEMENT_UNDERPRICED",
            "INSUFFICIENT_FUNDS",
            "ALREADY_KNOWN",
            "RPC_ERROR",
        ] {
            let run = Setup::new(9, 5, vec![rpc_refusal(code)]).run().await;
            assert_eq!(vec![(9, LOW_FEE)], run.attempts, "{code}");
            assert_eq!(9, run.local, "{code}");
            assert_eq!((0, 0), (run.pending_reads, run.gas_reads), "{code}: nothing is read");
        }
        let run = Setup::new(9, 5, vec![ok()]).run().await;
        assert_eq!((vec![(9, LOW_FEE)], 9), (run.attempts, run.local));
    }

    #[test]
    fn nonce_is_free_only_for_a_dropped_transaction_or_a_missing_earlier_nonce() {
        use blokli_client::api::types::UnminedReason;

        for (reason, free) in [
            (UnminedReason::Dropped, true),
            (UnminedReason::NonceGap, true),
            (UnminedReason::Underpriced, false),
            (UnminedReason::Queued, false),
            (UnminedReason::Replaced, false),
            (UnminedReason::Undetermined, false),
            (UnminedReason::Unknown("FUTURE".into()), false),
        ] {
            assert_eq!(free, reason_leaves_nonce_free(&reason), "{reason:?}");
        }
    }

    #[tokio::test]
    async fn a_diagnosed_dropped_timeout_frees_the_nonce_and_a_plain_timeout_does_not() {
        use blokli_client::api::types::UnminedReason;

        let dropped = errors::test_support::timed_out_error(UnminedReason::Dropped, 0).await;
        let underpriced = errors::test_support::timed_out_error(UnminedReason::Underpriced, 0).await;
        let plain = errors::test_support::client_error(ErrorKind::TrackingError(TrackingErrorKind::Timeout));

        assert!(nonce_is_free(&dropped));
        assert!(!nonce_is_free(&underpriced));
        assert!(!nonce_is_free(&plain));
    }

    #[test]
    fn submit_outcomes_are_distinct_per_submission_result() {
        assert_eq!("accepted", submit_outcome(&Ok(Ok("tx-1".into())), false));
        assert_eq!("deduplicated", submit_outcome(&Ok(Ok("tx-1".into())), true));
        assert_eq!(
            "refused_before_broadcast",
            submit_outcome(
                &failed(ErrorKind::HoprActionRejected {
                    operation: "finalize_channel_closure".into(),
                    reason: "closure_time_not_elapsed".into(),
                    message: "too early".into(),
                }),
                false
            )
        );
        assert_eq!("rpc_rejected", submit_outcome(&rpc_refusal("NONCE_TOO_LOW"), false));
        assert_eq!(
            "transport_error",
            submit_outcome(&Err(ConnectorError::ServerNotHealthy), false)
        );
        assert_eq!("unknown", submit_outcome(&failed(ErrorKind::Timeout), false));
    }

    #[test]
    fn a_malformed_url_is_transport_error_but_an_unusable_response_is_unknown() {
        // `submit_and_track_transaction` is wrapped in `Ok(...)` in the submit closure, so a failure
        // from that specific call lands in the inner `Err`, not the outer one.
        let url_error = "not a url"
            .parse::<blokli_client::exports::Url>()
            .expect_err("not a valid url");
        let outcome = submit_outcome(&failed(ErrorKind::UrlParse(url_error)), false);
        assert_eq!("transport_error", outcome, "never left the client");
        assert!(!submission_counts_as_unanswered(outcome));

        // A decoded-but-unusable or empty response means something answered, however unusable, so
        // these stay `unknown` and count as unanswered rather than going neutral.
        for kind in [ErrorKind::NoData, ErrorKind::ParseError] {
            let description = format!("{kind:?}");
            let outcome = submit_outcome(&failed(kind), false);
            assert_eq!("unknown", outcome, "{description}");
            assert!(submission_counts_as_unanswered(outcome), "{description}");
        }

        // An application-level Blokli error that isn't a recognized refusal did reach Blokli too, so
        // it also stays `unknown` and counts as unanswered.
        let unrecognized = submit_outcome(
            &failed(ErrorKind::BlokliError {
                kind: "internal error",
                code: "SOME_NEW_CODE".into(),
                message: "m".into(),
            }),
            false,
        );
        assert_eq!("unknown", unrecognized);
        assert!(submission_counts_as_unanswered(unrecognized));
    }

    /// A plain-text 5xx response against the real client, exercising `is_transport_error` through
    /// the actual HTTP error mapping instead of a synthetic `ErrorKind`: `blokli-client` never calls
    /// `error_for_status`, so this decodes as `Serialization` with the status discarded, which must
    /// stay `unknown`, not `transport_error`. A future change to that mapping would otherwise be
    /// able to silently regress this without any test noticing.
    #[tokio::test]
    async fn a_plain_text_5xx_response_counts_as_unanswered_not_transport_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("can bind a local port");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("bound address").port();
        let server = tokio::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
            let (mut socket, _) = listener.accept().await.expect("accepted a connection");
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let body = b"service unavailable";
            let response = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            socket
                .write_all(response.as_bytes())
                .await
                .expect("wrote the status line");
            socket.write_all(body).await.expect("wrote the body");
        });

        let base_url = format!("http://127.0.0.1:{port}")
            .parse::<blokli_client::exports::Url>()
            .expect("valid url");
        let client = blokli_client::BlokliClient::new(base_url, blokli_client::BlokliClientConfig::default());
        let submission: errors::Result<errors::Result<blokli_client::api::TxId>> = Ok(client
            .submit_and_track_transaction(&[0x02])
            .await
            .map_err(ConnectorError::from));
        server.await.expect("server task");

        let outcome = submit_outcome(&submission, false);
        assert_eq!(
            "unknown", outcome,
            "a plain-text 5xx means something answered badly, not that nothing answered"
        );
        assert!(submission_counts_as_unanswered(outcome));
    }

    #[test]
    fn only_tracking_clears_the_streak_a_submit_phase_rpc_rejection_only_releases_the_probe() {
        let refused_before_broadcast = failed(ErrorKind::HoprActionRejected {
            operation: "open_channel".into(),
            reason: "not_allowed".into(),
            message: "refused".into(),
        });

        assert!(
            !submission_counts_as_unanswered(submit_outcome(&refused_before_broadcast, false)),
            "Blokli's policy and read side keep working even while confirmations are stalled"
        );
        let rpc_rejected = submit_outcome(&rpc_refusal("NONCE_TOO_LOW"), false);
        assert!(
            !submission_counts_as_unanswered(rpc_rejected),
            "one submission's RPC answer does not mean the write path as a whole is healthy"
        );
        assert!(
            submission_is_terminal(rpc_rejected),
            "still releases the probe slot it held, instead of waiting for a track result that never comes"
        );
        assert!(
            !submission_counts_as_unanswered(submit_outcome(&Err(ConnectorError::ServerNotHealthy), false)),
            "a gas or nonce read that failed never reached Blokli"
        );
        assert!(
            !submission_counts_as_unanswered(submit_outcome(&Ok(Ok("tx-1".into())), false)),
            "accepted, not yet confirmed"
        );
        assert!(
            submission_counts_as_unanswered(submit_outcome(&failed(ErrorKind::Timeout), false)),
            "a submit-phase timeout or 5xx resolved to neither an accept nor a recognized refusal"
        );
    }

    #[test]
    fn only_a_revert_or_a_failed_validation_clears_the_write_health_streak() {
        for (kind, answered) in [
            (TrackingErrorKind::Reverted, true),
            (TrackingErrorKind::ValidationFailed, true),
            (TrackingErrorKind::SubmissionFailed, false),
            (TrackingErrorKind::Timeout, false),
        ] {
            let error = ConnectorError::ClientError(ErrorKind::TrackingError(kind).into());
            let outcome = track_failure_outcome(&error, deadline(), deadline());
            assert_eq!(answered, track_write_health(outcome), "{kind:?}");
        }
    }

    fn deadline() -> std::time::Duration {
        std::time::Duration::from_secs(60)
    }

    #[test]
    fn a_tracking_timeout_is_its_own_outcome_and_never_a_revert() {
        let timeout = ConnectorError::ClientError(ErrorKind::TrackingError(TrackingErrorKind::Timeout).into());

        assert_eq!(
            "tracking_timeout",
            track_failure_outcome(&timeout, deadline(), deadline())
        );
        assert_ne!("reverted", track_failure_outcome(&timeout, deadline(), deadline()));
        assert_ne!(
            "transport_error",
            track_failure_outcome(&timeout, deadline(), deadline())
        );
    }

    #[test]
    fn track_outcomes_follow_the_tracking_failure_kind() {
        for (kind, outcome) in [
            (TrackingErrorKind::Reverted, "reverted"),
            (TrackingErrorKind::ValidationFailed, "validation_failed"),
            (TrackingErrorKind::SubmissionFailed, "submission_failed"),
        ] {
            let error = ConnectorError::ClientError(ErrorKind::TrackingError(kind).into());
            assert_eq!(
                outcome,
                track_failure_outcome(&error, deadline(), deadline()),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn only_a_client_timeout_that_ran_out_the_deadline_is_a_tracking_timeout() {
        let client_timeout = ConnectorError::ClientError(ErrorKind::Timeout.into());

        assert_eq!(
            "tracking_timeout",
            track_failure_outcome(&client_timeout, deadline(), deadline()),
            "the tracking deadline is the connector's own timer"
        );
        assert_eq!(
            "transport_error",
            track_failure_outcome(&client_timeout, std::time::Duration::from_secs(3), deadline()),
            "a request timeout inside the deadline is a transport fault"
        );
    }

    #[test]
    fn a_confirmed_transaction_with_a_reverted_safe_execution_is_a_failure() {
        assert_eq!("confirmed", confirmed_outcome(None), "no Safe execution");
        assert_eq!("confirmed", confirmed_outcome(Some(true)));
        assert_eq!("inner_failed", confirmed_outcome(Some(false)));
    }

    #[test]
    fn nonce_follows_pending_up_but_drops_to_it_only_after_the_tolerance() {
        let gaps = moka::sync::Cache::new(16);
        let signer: Address = [1u8; 20].into();
        let local = AtomicU64::new(3);

        assert_eq!(5, sync_nonce(&local, &gaps, signer, 5, Duration::from_mins(5)));

        local.store(8, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            8,
            sync_nonce(&local, &gaps, signer, 5, Duration::from_mins(5)),
            "gap tolerated"
        );
        assert_eq!(5, sync_nonce(&local, &gaps, signer, 5, Duration::ZERO), "gap outlived");
        assert_eq!(5, local.load(std::sync::atomic::Ordering::Relaxed));
        assert!(gaps.get(&signer).is_none());
    }

    #[test]
    fn nonce_gaps_of_signers_age_independently() {
        let gaps = moka::sync::Cache::new(16);
        let (a, b): (Address, Address) = ([1u8; 20].into(), [2u8; 20].into());

        assert_eq!(Some(Duration::ZERO), nonce_gap_age(&gaps, a, 8, 7));
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(Some(Duration::ZERO), nonce_gap_age(&gaps, b, 8, 7));
        assert!(nonce_gap_age(&gaps, a, 8, 7).is_some_and(|age| age >= Duration::from_millis(20)));
    }

    #[test]
    fn already_issued_tx_id_is_detected_as_deduplicated() {
        let issued = moka::sync::Cache::new(16);

        assert!(record_issued_tx_id(&issued, &"tx-1".to_string()));
        assert!(record_issued_tx_id(&issued, &"tx-2".to_string()));
        assert!(!record_issued_tx_id(&issued, &"tx-1".to_string()));
    }

    #[test]
    fn nonce_gap_ages_only_while_the_pending_count_stays_put() {
        let gaps = moka::sync::Cache::new(16);
        let signer: Address = [1u8; 20].into();

        assert_eq!(Some(Duration::ZERO), nonce_gap_age(&gaps, signer, 8, 7));
        std::thread::sleep(Duration::from_millis(20));
        assert!(nonce_gap_age(&gaps, signer, 9, 7).is_some_and(|age| age >= Duration::from_millis(20)));

        assert_eq!(
            Some(Duration::ZERO),
            nonce_gap_age(&gaps, signer, 9, 8),
            "pending moved"
        );
        assert_eq!(None, nonce_gap_age(&gaps, signer, 8, 8), "caught up");
        assert!(gaps.get(&signer).is_none());
    }

    /// A transaction whose "signed" bytes are the nonce it was signed with.
    #[derive(Clone)]
    struct NonceTx;

    #[async_trait::async_trait]
    impl SignableTransaction for NonceTx {
        async fn sign_and_encode_to_eip2718(
            self,
            nonce: u64,
            _chain_id: u64,
            _max_gas: Option<GasEstimation>,
            _chain_keypair: &ChainKeypair,
        ) -> hopr_api::types::chain::errors::Result<Box<[u8]>> {
            Ok(Box::from(nonce.to_be_bytes()))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nonce_is_counted_on_the_counter_that_selected_it_when_tracking_invalidates_the_entry() {
        use std::sync::{Arc, Mutex, mpsc};

        let signer = ChainKeypair::random();
        let signer_addr = signer.public().to_address();

        // The nonces the chain was asked to include, and the hold on the first submission signed with nonce 1.
        let submitted = Arc::new(Mutex::new(Vec::<u64>::new()));
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let entered_tx = Mutex::new(entered_tx);
        let release_rx = Mutex::new(release_rx);
        let mutator = {
            let submitted = submitted.clone();
            let held = std::sync::atomic::AtomicBool::new(false);
            move |signed_tx: &[u8], _: &mut blokli_client::BlokliTestState| {
                let nonce = u64::from_be_bytes(signed_tx.try_into().expect("nonce bytes"));
                submitted.lock().unwrap().push(nonce);
                if nonce == 1 && !held.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    entered_tx.lock().unwrap().send(()).unwrap();
                    release_rx.lock().unwrap().recv().unwrap();
                }
                Ok(())
            }
        };
        // The chain's pending count of the signer stays 0 throughout.
        let client = Arc::new(
            blokli_client::BlokliTestClient::new(blokli_client::BlokliTestState::default(), mutator)
                .with_tx_simulation_delay(Duration::ZERO),
        );
        let sequencer = TransactionSequencer::<_, NonceTx>::new(
            signer.clone(),
            client,
            Duration::from_hours(1),
            std::sync::Arc::new(WriteHealth::new(Default::default())),
        );
        let wait = Duration::from_secs(10);
        let submitted_count = |count: usize| {
            let submitted = submitted.clone();
            async move {
                tokio::time::timeout(wait, async {
                    while submitted.lock().unwrap().len() < count {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("submissions did not arrive");
            }
        };

        // A takes nonce 0
        let _a = sequencer
            .enqueue_transaction(NonceTx, wait, None, "test", Admission::Clear)
            .await
            .unwrap();
        submitted_count(1).await;

        // B takes nonce 1 and stays in flight
        let _b = sequencer
            .enqueue_transaction(NonceTx, wait, None, "test", Admission::Clear)
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || entered_rx.recv_timeout(wait))
            .await
            .unwrap()
            .expect("B reached the chain");

        // Tracking of A finds it dropped and invalidates the nonce of the signer, as the tracking future does
        sequencer.current_nonce.invalidate(&signer_addr);

        // C waits behind B, and B then succeeds
        let _c = sequencer
            .enqueue_transaction(NonceTx, wait, None, "test", Admission::Clear)
            .await
            .unwrap();
        release_tx.send(()).unwrap();
        submitted_count(3).await;

        assert_eq!(
            vec![0, 1, 0],
            *submitted.lock().unwrap(),
            "C is signed with the nonce of the chain's pending count, not with the one B used"
        );
    }

    #[tokio::test]
    async fn a_write_admitted_before_a_stall_is_held_back_but_the_probe_still_goes_out() {
        use crate::connector::write_health::WriteStallConfig;

        let signer = ChainKeypair::random();
        let client = std::sync::Arc::new(blokli_client::BlokliTestClient::new(
            blokli_client::BlokliTestState::default(),
            |_: &[u8], _: &mut blokli_client::BlokliTestState| Ok(()),
        ));
        let write_health = std::sync::Arc::new(WriteHealth::new(WriteStallConfig {
            threshold: 1,
            hold: Duration::from_secs(1), // the shortest the connector accepts
        }));
        let sequencer =
            TransactionSequencer::<_, NonceTx>::new(signer, client, Duration::from_hours(1), write_health.clone());
        let wait = Duration::from_secs(10);

        // One unanswered write past the hold admits the probe.
        write_health.record_unanswered(Admission::Clear);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let probe = write_health.try_admit().expect("admitted as the probe");
        assert!(matches!(probe, Admission::Probing(_)));

        // An unrelated write with no reservation of its own resolves unanswered right now, which
        // would make `is_stalled()` true again without touching the probe's own reservation.
        write_health.record_unanswered(Admission::Clear);
        assert!(write_health.is_stalled());

        // A write that was admitted while healthy, long before this stall, reaches the front of the
        // queue only now: it holds no reservation, so it must not go out while the path is stalled.
        let held_back = sequencer
            .enqueue_transaction(NonceTx, wait, None, "test", Admission::Clear)
            .await
            .expect("enqueued")
            .await;
        assert!(
            matches!(held_back, Err(ConnectorError::InvalidState(_))),
            "a write with no reservation must be held back while the path is stalled, got {held_back:?}"
        );

        // The write holding the current probe reservation goes out regardless.
        sequencer
            .enqueue_transaction(NonceTx, wait, None, "test", probe)
            .await
            .expect("enqueued")
            .await
            .expect("the probe itself must still be allowed to go out");
    }
}
