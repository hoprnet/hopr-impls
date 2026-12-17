use std::sync::atomic::{AtomicBool, AtomicU64};

use hopr_api::{
    chain::{ChannelId, HoprBalance},
    types::internal::prelude::TicketBuilder,
};

use crate::{OutgoingIndexStore, TicketManagerError};
#[cfg(feature = "manager")]
use crate::{TicketQueue, backend::ValueCachedQueue};

/// Tracks outgoing ticket indices for a channel, starting from 0.
#[derive(Debug)]
struct OutgoingIndexEntry {
    index: AtomicU64,
    is_dirty: AtomicBool,
}

impl Default for OutgoingIndexEntry {
    fn default() -> Self {
        Self::new(0)
    }
}

impl OutgoingIndexEntry {
    /// Creates a new index entry and marks it as dirty.
    fn new(index: u64) -> Self {
        OutgoingIndexEntry {
            index: AtomicU64::new(index),
            is_dirty: AtomicBool::new(true),
        }
    }

    /// Takes the next index that is at least `min` and marks it as dirty if within bounds.
    ///
    /// Every returned value comes from a single increment of the counter, so concurrent callers never
    /// receive the same index, even when some of them have to lift the counter to `min`.
    ///
    /// The value returned saturates at [`TicketBuilder::MAX_TICKET_INDEX`].
    fn increment_at_least(&self, min: u64) -> u64 {
        let mut v = self.index.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if v < min {
            // The counter never decreases, so once it is lifted to `min`, the next increment
            // yields at least `min`. The value taken above is below `min` and therefore skipped.
            self.index.fetch_max(min, std::sync::atomic::Ordering::Relaxed);
            v = self.index.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if v <= TicketBuilder::MAX_TICKET_INDEX {
            self.is_dirty.store(true, std::sync::atomic::Ordering::Release);
        }
        v.min(TicketBuilder::MAX_TICKET_INDEX)
    }

    /// Sets the index to the maximum of `new_value` and the current index value.
    ///
    /// Marks the index as dirty if the value was increased.
    ///
    /// Returns the new value of the index, saturating at [`TicketBuilder::MAX_TICKET_INDEX`].
    fn set(&self, new_value: u64) -> u64 {
        let current = self.index.fetch_max(new_value, std::sync::atomic::Ordering::Relaxed);
        if current < new_value {
            self.is_dirty.store(true, std::sync::atomic::Ordering::Release);
        }
        new_value.max(current).min(TicketBuilder::MAX_TICKET_INDEX)
    }

    /// Checks if the index is marked as dirty.
    fn is_dirty(&self) -> bool {
        self.is_dirty.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Marks the index as clean.
    fn mark_clean(&self) {
        self.is_dirty.store(false, std::sync::atomic::Ordering::Release);
    }

    /// Gets the index.
    ///
    /// The returned value will always be less than [`TicketBuilder::MAX_TICKET_INDEX`].
    fn get(&self) -> u64 {
        self.index
            .load(std::sync::atomic::Ordering::Relaxed)
            .min(TicketBuilder::MAX_TICKET_INDEX)
    }
}

#[derive(Debug, Default)]
pub struct OutgoingIndexCache {
    cache: dashmap::DashMap<(ChannelId, u32), std::sync::Arc<OutgoingIndexEntry>>,
    removed: dashmap::DashSet<(ChannelId, u32)>,
}

impl OutgoingIndexCache {
    /// Returns the next outgoing index for the given channel and epoch that is at least `min`.
    ///
    /// The returned index is consumed, so it is never returned again for the same channel and epoch.
    pub fn next_at_least(&self, channel_id: &ChannelId, epoch: u32, min: u64) -> u64 {
        self.cache
            .entry((*channel_id, epoch))
            .or_default()
            .increment_at_least(min)
    }

    /// Inserts the index for the given channel and `epoch`, or updates
    /// the existing value if it is less than the provided `index`.
    ///
    /// Returns the index value that is either:
    ///  - equal to `index` if no index for the given channel and epoch existed and the value was inserted, or
    ///  - equal to the existing index value, if the provided `index` is less than the existing index value, or
    ///  - equal to the provided `index` value if it is greater than the existing index value and the value is updated.
    pub fn upsert(&self, channel_id: &ChannelId, epoch: u32, index: u64) -> u64 {
        self.cache
            .entry((*channel_id, epoch))
            .or_insert_with(|| std::sync::Arc::new(OutgoingIndexEntry::new(index)))
            .set(index)
    }

    /// Removes the index for the given channel and `epoch` if it exists.
    ///
    /// Returns `true` if the index was removed, `false` otherwise.
    pub fn remove(&self, channel_id: &ChannelId, epoch: u32) -> bool {
        if let Some(((id, ep), _)) = self.cache.remove(&(*channel_id, epoch)) {
            self.removed.insert((id, ep));
            true
        } else {
            false
        }
    }

    /// Synchronizes the current state with the provided store.
    ///
    /// Saves only those values that were changed since the last save operation.
    pub fn save<S: OutgoingIndexStore + Send + Sync + 'static>(
        &self,
        store: std::sync::Arc<parking_lot::RwLock<S>>,
    ) -> Result<(), anyhow::Error> {
        // Clone entries so that we do not hold any locks
        let cache = self.cache.clone();
        let removed = self.removed.clone();
        let mut failed = 0;

        for entry in cache.iter().filter(|e| e.value().is_dirty()) {
            let (channel_id, epoch) = entry.key();
            let index = entry.value().get();
            if let Err(error) = store.write().save_outgoing_index(channel_id, *epoch, index) {
                tracing::error!(%error, %channel_id, epoch, "failed to save outgoing index");
                failed += 1;
            } else {
                tracing::trace!(%channel_id, epoch, index, "saved outgoing index");
                entry.value().mark_clean();
            }
        }

        for (channel_id, channel_epoch) in removed.iter().map(|e| (e.0, e.1)) {
            if let Err(error) = store.write().delete_outgoing_index(&channel_id, channel_epoch) {
                tracing::error!(%error, %channel_id, %channel_epoch, "failed to remove outgoing index");
                failed += 1;
            } else {
                tracing::trace!(%channel_id, %channel_epoch, "removed outgoing index");
                self.removed.remove(&(channel_id, channel_epoch));
            }
        }

        if failed > 0 {
            anyhow::bail!("failed to save {} outgoing index entries", failed);
        }
        Ok(())
    }
}

#[cfg(feature = "manager")]
#[derive(Debug)]
pub struct CachedQueueMap<Q>(
    pub(crate) dashmap::DashMap<ChannelId, ChannelTicketQueue<ValueCachedQueue<Q>>, ahash::RandomState>,
);

#[cfg(feature = "manager")]
impl<Q> Default for CachedQueueMap<Q> {
    fn default() -> Self {
        Self(dashmap::DashMap::with_hasher(ahash::RandomState::default()))
    }
}

pub trait UnrealizedValue {
    /// Compute the total value of tickets in the channel with the given `channel_id`,
    /// and optionally only starting from the given first ticket index.
    fn unrealized_value(
        &self,
        _channel_id: &ChannelId,
        _min_index: Option<u64>,
    ) -> Result<Option<HoprBalance>, TicketManagerError> {
        Ok(None)
    }
}
impl UnrealizedValue for () {}

#[cfg(feature = "manager")]
impl<Q: TicketQueue> UnrealizedValue for CachedQueueMap<Q> {
    /// Returns the total value of the tickets in the given queue, or `None` if no such ticket queue exists.
    fn unrealized_value(
        &self,
        channel_id: &ChannelId,
        min_index: Option<u64>,
    ) -> Result<Option<HoprBalance>, TicketManagerError> {
        if min_index.is_none() {
            // Fast path: read the value published by `ValueCachedQueue` without taking the queue lock,
            // because that lock is held for the whole duration of a (fsync-ing) push or pop.
            // Only the shard read lock and the cell's mutex are held, both for a few instructions.
            return Ok(self.0.get(channel_id).map(|q| *q.unrealized_value.lock()));
        }

        if let Some(ticket_queue) = self.0.get(channel_id) {
            // There is low contention on this read lock, because write locks are acquired only
            // when a new winning ticket has been added, redeemed or neglected, all of which are fairly rare operations.
            let queue = ticket_queue.queue.read();

            // Slow path: a minimum index was given, so we must peek to learn the current epoch
            // and then do a full scan via total_value.
            //
            // Get the epoch of the first extractable ticket in the queue.
            // The ticket insertion takes care that there are no tickets
            // with epochs other than the current epoch.
            if let Some(epoch) = queue
                .0
                .peek()
                .map_err(TicketManagerError::store)?
                .map(|t| t.verified_ticket().channel_epoch)
            {
                Ok(Some(
                    queue
                        .0
                        .total_value(epoch, min_index)
                        .map_err(TicketManagerError::store)?,
                ))
            } else {
                // No tickets in the queue, so the unrealized value is zero.
                Ok(Some(HoprBalance::zero()))
            }
        } else {
            Ok(None)
        }
    }
}

#[cfg(feature = "manager")]
#[derive(Debug)]
pub struct ChannelTicketQueue<Q> {
    pub(crate) queue: std::sync::Arc<parking_lot::RwLock<(Q, ChannelTicketStats)>>,
    pub(crate) redeem_lock: std::sync::Arc<AtomicBool>,
    /// Unrealized value of the queue, readable without taking the `queue` lock.
    pub(crate) unrealized_value: std::sync::Arc<parking_lot::Mutex<HoprBalance>>,
}

#[cfg(feature = "manager")]
impl<Q: TicketQueue> From<ValueCachedQueue<Q>> for ChannelTicketQueue<ValueCachedQueue<Q>> {
    fn from(queue: ValueCachedQueue<Q>) -> Self {
        let unrealized_value = queue.published_value();
        let stats = ChannelTicketStats {
            winning_tickets: queue.len().unwrap_or(0) as u128,
            ..Default::default()
        };
        Self {
            queue: std::sync::Arc::new(parking_lot::RwLock::new((queue, stats))),
            redeem_lock: std::sync::Arc::new(AtomicBool::new(false)),
            unrealized_value,
        }
    }
}

#[cfg(feature = "manager")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) struct ChannelTicketStats {
    pub winning_tickets: u128,
    pub redeemed_value: HoprBalance,
    pub neglected_value: HoprBalance,
    pub rejected_value: HoprBalance,
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, thread};

    use super::*;
    use crate::MemoryStore;

    const MAX: u64 = TicketBuilder::MAX_TICKET_INDEX;

    fn store() -> Arc<parking_lot::RwLock<MemoryStore>> {
        Arc::new(parking_lot::RwLock::new(MemoryStore::default()))
    }

    #[test]
    fn default_initializes_to_zero_and_dirty() {
        let e = OutgoingIndexEntry::default();
        assert_eq!(e.get(), 0);
        assert!(e.is_dirty());
    }

    #[test]
    fn increment_saturates_return_value_at_max() {
        let e = OutgoingIndexEntry::new(MAX);
        assert_eq!(e.increment_at_least(0), MAX);
        assert_eq!(e.get(), MAX);
    }

    #[test]
    fn set_does_not_decrease_value_when_new_value_is_lower() {
        let e = OutgoingIndexEntry::new(20);
        e.mark_clean();
        assert_eq!(e.set(10), 20);
        assert_eq!(e.get(), 20);
        assert!(!e.is_dirty());
    }

    #[test]
    fn concurrent_set_uses_max_semantics() {
        let e = Arc::new(OutgoingIndexEntry::new(0));
        e.mark_clean();

        let vals = [1u64, 7, 3, 42, 9];
        let mut handles = vec![];

        for v in vals {
            let e2 = Arc::clone(&e);
            handles.push(thread::spawn(move || {
                e2.set(v);
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(e.get(), 42.min(MAX));
        assert!(e.is_dirty());
    }

    #[test]
    fn next_creates_entry_with_zero_and_increments_sequentially() {
        let cache = OutgoingIndexCache::default();
        let channel_id = Default::default();
        let epoch = 1;

        assert_eq!(cache.next_at_least(&channel_id, epoch, 0), 0);
        assert_eq!(cache.next_at_least(&channel_id, epoch, 0), 1);
        assert_eq!(cache.next_at_least(&channel_id, epoch, 0), 2);
    }

    #[test]
    fn next_is_scoped_by_channel_and_epoch() {
        let cache = OutgoingIndexCache::default();
        let channel_a = Default::default();
        let channel_b = ChannelId::create(&[b"other"]);

        assert_eq!(cache.next_at_least(&channel_a, 1, 0), 0);
        assert_eq!(cache.next_at_least(&channel_a, 2, 0), 0);
        assert_eq!(cache.next_at_least(&channel_b, 1, 0), 0);
        assert_eq!(cache.next_at_least(&channel_a, 1, 0), 1);
    }

    #[test]
    fn set_inserts_when_key_is_missing() {
        let cache = OutgoingIndexCache::default();
        let channel_id = Default::default();

        assert_eq!(cache.upsert(&channel_id, 1, 17), 17);
        assert_eq!(cache.next_at_least(&channel_id, 1, 0), 17);
        assert_eq!(cache.next_at_least(&channel_id, 1, 0), 18);
    }

    #[test]
    fn set_does_not_decrease_existing_value() {
        let cache = OutgoingIndexCache::default();
        let channel_id = Default::default();

        assert_eq!(cache.upsert(&channel_id, 1, 10), 10);
        assert_eq!(cache.upsert(&channel_id, 1, 7), 10);
        assert_eq!(cache.next_at_least(&channel_id, 1, 0), 10);
        assert_eq!(cache.next_at_least(&channel_id, 1, 0), 11);
    }

    #[test]
    fn next_saturates_at_max() {
        let cache = OutgoingIndexCache::default();
        let channel_id = Default::default();

        assert_eq!(cache.upsert(&channel_id, 1, MAX), MAX);
        assert_eq!(cache.next_at_least(&channel_id, 1, 0), MAX);
        assert_eq!(cache.next_at_least(&channel_id, 1, 0), MAX);
    }

    #[test]
    fn remove_existing_entry_returns_true_and_persists_deletion_on_save() -> anyhow::Result<()> {
        let cache = OutgoingIndexCache::default();
        let channel_id = Default::default();
        let epoch = 1;
        let store = store();

        assert_eq!(cache.upsert(&channel_id, epoch, 5), 5);
        cache.save(store.clone())?;

        assert_eq!(store.read().load_outgoing_index(&channel_id, epoch)?, Some(5));

        assert!(cache.remove(&channel_id, epoch));
        assert!(cache.save(store.clone()).is_ok());

        assert_eq!(store.read().load_outgoing_index(&channel_id, epoch)?, None);
        assert!(!cache.remove(&channel_id, epoch));

        Ok(())
    }

    #[test]
    fn remove_missing_entry_returns_false() {
        let cache = OutgoingIndexCache::default();
        let channel_id = Default::default();

        assert!(!cache.remove(&channel_id, 1));
    }

    #[test]
    fn save_persists_only_dirty_entries() -> anyhow::Result<()> {
        let cache = OutgoingIndexCache::default();
        let channel_a = Default::default();
        let channel_b = ChannelId::create(&[b"other"]);
        let store = store();

        cache.upsert(&channel_a, 1, 10);
        cache.upsert(&channel_b, 2, 20);

        cache.save(store.clone())?;
        assert_eq!(store.read().load_outgoing_index(&channel_a, 1)?, Some(10));
        assert_eq!(store.read().load_outgoing_index(&channel_b, 2)?, Some(20));

        cache.save(store.clone())?;
        assert_eq!(store.read().load_outgoing_index(&channel_a, 1)?, Some(10));
        assert_eq!(store.read().load_outgoing_index(&channel_b, 2)?, Some(20));

        cache.next_at_least(&channel_a, 1, 0);
        cache.save(store.clone())?;
        assert_eq!(store.read().load_outgoing_index(&channel_a, 1)?, Some(11));
        assert_eq!(store.read().load_outgoing_index(&channel_b, 2)?, Some(20));

        Ok(())
    }

    #[test]
    fn save_persists_removed_entries_only_once() -> anyhow::Result<()> {
        let cache = OutgoingIndexCache::default();
        let channel_id = Default::default();
        let store = store();

        cache.upsert(&channel_id, 1, 3);
        cache.save(store.clone())?;
        assert_eq!(store.read().load_outgoing_index(&channel_id, 1)?, Some(3));

        assert!(cache.remove(&channel_id, 1));
        cache.save(store.clone())?;
        assert_eq!(store.read().load_outgoing_index(&channel_id, 1)?, None);

        cache.save(store.clone())?;
        assert_eq!(store.read().load_outgoing_index(&channel_id, 1)?, None);

        Ok(())
    }

    #[test]
    fn save_is_idempotent_after_success() -> anyhow::Result<()> {
        let cache = OutgoingIndexCache::default();
        let channel_id = Default::default();
        let store = store();

        cache.upsert(&channel_id, 1, 9);
        cache.save(store.clone())?;
        assert_eq!(store.read().load_outgoing_index(&channel_id, 1)?, Some(9));

        cache.save(store.clone())?;
        assert_eq!(store.read().load_outgoing_index(&channel_id, 1)?, Some(9));

        cache.next_at_least(&channel_id, 1, 0);
        cache.save(store.clone())?;
        assert_eq!(store.read().load_outgoing_index(&channel_id, 1)?, Some(10));

        Ok(())
    }

    #[test]
    fn concurrent_next_on_same_key_is_monotonic() -> anyhow::Result<()> {
        use std::thread;

        let cache = Arc::new(OutgoingIndexCache::default());
        let channel_id = Default::default();
        let epoch = 1;

        let mut handles = vec![];
        for _ in 0..8 {
            let cache = Arc::clone(&cache);
            handles.push(thread::spawn(move || cache.next_at_least(&channel_id, epoch, 0)));
        }

        let mut values = handles
            .into_iter()
            .map(|h| h.join())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| anyhow::anyhow!("join error"))?;
        values.sort_unstable();

        assert_eq!(values, (0..8).collect::<Vec<_>>());
        assert_eq!(cache.next_at_least(&channel_id, epoch, 0), 8);

        Ok(())
    }

    #[test]
    fn increment_at_least_lifts_the_counter_to_min() {
        let e = OutgoingIndexEntry::new(3);
        e.mark_clean();

        assert_eq!(e.increment_at_least(10), 10);
        assert!(e.is_dirty());
        assert_eq!(e.increment_at_least(10), 11);
        assert_eq!(e.get(), 12);
    }

    #[test]
    fn increment_at_least_ignores_min_below_the_counter() {
        let e = OutgoingIndexEntry::new(20);

        assert_eq!(e.increment_at_least(10), 20);
        assert_eq!(e.increment_at_least(0), 21);
        assert_eq!(e.get(), 22);
    }

    #[test]
    fn concurrent_next_at_least_hands_out_distinct_indices_when_lifting_the_counter() -> anyhow::Result<()> {
        const THREADS: usize = 16;
        const PER_THREAD: usize = 64;
        const MIN: u64 = 1000;

        let cache = Arc::new(OutgoingIndexCache::default());
        let channel_id = Default::default();
        cache.upsert(&channel_id, 1, 3);

        let barrier = Arc::new(std::sync::Barrier::new(THREADS));
        let handles = (0..THREADS)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    (0..PER_THREAD)
                        .map(|_| cache.next_at_least(&channel_id, 1, MIN))
                        .collect::<Vec<_>>()
                })
            })
            .collect::<Vec<_>>();

        let mut values = Vec::with_capacity(THREADS * PER_THREAD);
        for handle in handles {
            values.extend(handle.join().map_err(|_| anyhow::anyhow!("join error"))?);
        }

        assert!(values.iter().all(|&v| v >= MIN), "all indices must be at least {MIN}");

        let total = values.len();
        values.sort_unstable();
        values.dedup();
        assert_eq!(values.len(), total, "indices must be distinct");

        Ok(())
    }

    #[test]
    fn save_handles_multiple_keys_and_removals_together() -> anyhow::Result<()> {
        let cache = OutgoingIndexCache::default();
        let channel_a = Default::default();
        let channel_b = ChannelId::create(&[b"other"]);
        let store = store();

        cache.upsert(&channel_a, 1, 4);
        cache.upsert(&channel_b, 2, 7);
        cache.save(store.clone())?;

        assert!(cache.remove(&channel_a, 1));
        cache.next_at_least(&channel_b, 2, 0);
        cache.save(store.clone())?;

        assert_eq!(store.read().load_outgoing_index(&channel_a, 1)?, None);
        assert_eq!(store.read().load_outgoing_index(&channel_b, 2)?, Some(8));

        Ok(())
    }
}
