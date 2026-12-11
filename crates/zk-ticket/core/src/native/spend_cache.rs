//! Node-local double-spend tracking for ZK ticket redemptions.
//!
//! A ZK ticket (see `docs/zk-ticket-authorization.md`) is anonymous and
//! single-use, with no online issuer and no persistent identity to ask
//! "has this been redeemed yet" -- the only authority that exists at
//! redemption time is the Sign/PRE ring's own signing threshold. Recording a
//! reservation on-chain would mean paying consensus + block finality on every
//! single ticket redemption, which is too slow and too expensive for what's
//! meant to be a lightweight, no-online-issuer path (user call,
//! 2026-12-08) -- so this is deliberately *not* chain state, and does not go
//! through `Bulletin` at all.
//!
//! Instead, double-spend protection is a property of the ring's signing
//! threshold itself: each node remembers, in its own volatile memory, which
//! tickets it has already helped redeem, and refuses to help redeem the same
//! ticket a second time for a different redemption. Since Sign/PRE already
//! require a threshold of nodes to cooperate, a competing redemption needs a
//! threshold of nodes to either never have seen the first redemption or to
//! have forgotten it.
//!
//! **Accepted failure mode**: this is *not* consensus-backed. If enough
//! nodes to meet the ring's signing threshold independently restart or crash
//! and lose this cache before the ticket's own `expires_at`, a second,
//! competing redemption of that ticket can succeed -- bounded to happening at
//! most once, and only until the ticket expires on its own. That is a
//! deliberate tradeoff against the cost of a chain write per redemption, not
//! a gap to close later.
//!
//! Placement: constructed once per node (held in `orbis-node`'s own
//! `AppState`), shared via `Arc` between the Sign and PRE coordinators,
//! since both protocols redeem tickets.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::RwLock;

/// Mirrors `authn`'s own JTI-replay cache sizing reasoning: each entry is
/// small, and a reservation is retained only until the ticket's own `expires_at`
/// (clamped to [`MAX_TICKET_SPEND_LIFETIME_SECS`]), then swept. Past this
/// cap the oldest entry is evicted to make room.
pub const MAX_TICKET_SPEND_ENTRIES: usize = 1_000_000;

/// Interval between sweeps of expired ticket-spend reservations.
pub const TICKET_SPEND_EXPIRATION_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Upper bound on how long a single ticket-spend reservation is retained,
/// regardless of how far in the future the ticket's own `expires_at` claims
/// to be -- caps the cost of a maliciously distant deadline.
///
/// Independent of, and not a substitute for, the ticket's own deadline
/// validation elsewhere in the request pipeline.
pub const MAX_TICKET_SPEND_LIFETIME_SECS: u64 = 24 * 60 * 60;

/// A ticket_id already reserved for a different redemption than the one
/// being attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TicketSpendConflict;

impl std::fmt::Display for TicketSpendConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ticket is already reserved for a different redemption")
    }
}

impl std::error::Error for TicketSpendConflict {}

/// How a reservation was recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Recorded with room to spare.
    Recorded,
    /// Recorded only after evicting the oldest (still-unexpired) entry
    /// because the map was at [`MAX_TICKET_SPEND_ENTRIES`]. The evicted
    /// ticket is reservable again until its own entry would have expired --
    /// the caller warns.
    RecordedAfterEvicting,
}

/// Node-local record of which ZK tickets this node has helped redeem, and
/// with which redemption digest. One per node, held in `orbis-node`'s own
/// `AppState`.
pub struct TicketSpendCache {
    /// `ticket_id` -> (redemption digest, instant the entry may be swept).
    reserved: Arc<RwLock<HashMap<String, (String, Instant)>>>,
}

impl Default for TicketSpendCache {
    fn default() -> Self {
        Self::new()
    }
}

impl TicketSpendCache {
    pub fn new() -> Self {
        let reserved = Arc::new(RwLock::new(HashMap::new()));
        let sweep = reserved.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(TICKET_SPEND_EXPIRATION_CHECK_INTERVAL);
            loop {
                interval.tick().await;
                let mut map = sweep.write().await;
                let before = map.len();
                Self::sweep_expired(&mut map, Instant::now());
                let removed = before - map.len();
                if removed > 0 {
                    tracing::debug!(
                        removed,
                        remaining = map.len(),
                        "TicketSpendCache: swept expired ticket reservations"
                    );
                }
            }
        });
        Self { reserved }
    }

    /// Reserve `ticket_id` for `redemption_digest`, or confirm an identical
    /// retry. Returns `Ok(true)` if this call installed the reservation,
    /// `Ok(false)` if `ticket_id` was already reserved for this exact
    /// `redemption_digest` (an idempotent retry, not an error), or
    /// `Err(TicketSpendConflict)` if it was reserved for a *different*
    /// `redemption_digest` (a competing redemption).
    ///
    /// `expires_at_unix` is the ticket's own grant deadline (unix seconds);
    /// the entry is retained until then, clamped to
    /// [`MAX_TICKET_SPEND_LIFETIME_SECS`].
    pub async fn reserve(
        &self,
        ticket_id: &str,
        redemption_digest: &str,
        expires_at_unix: u64,
    ) -> Result<bool, TicketSpendConflict> {
        let now = Instant::now();
        let deadline = now + Self::retention(expires_at_unix);
        let mut map = self.reserved.write().await;
        Self::sweep_expired(&mut map, now);
        Self::try_reserve(&mut map, ticket_id, redemption_digest, deadline)
    }

    /// How long a reservation stays on record: `expires_at - now`, clamped to
    /// [`MAX_TICKET_SPEND_LIFETIME_SECS`].
    fn retention(expires_at_unix: u64) -> Duration {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let secs = expires_at_unix
            .saturating_sub(now_unix)
            .min(MAX_TICKET_SPEND_LIFETIME_SECS);
        Duration::from_secs(secs)
    }

    /// Core insert: sweep, resolve a duplicate, evict the oldest entry if the
    /// map is full, then record. Split out so it can be unit tested with
    /// controlled `Instant`s.
    fn try_reserve(
        map: &mut HashMap<String, (String, Instant)>,
        ticket_id: &str,
        redemption_digest: &str,
        deadline: Instant,
    ) -> Result<bool, TicketSpendConflict> {
        Self::try_reserve_with_cap(
            map,
            ticket_id,
            redemption_digest,
            deadline,
            MAX_TICKET_SPEND_ENTRIES,
        )
    }

    /// [`try_reserve`] with an explicit capacity, so the eviction branch can
    /// be unit-tested without inserting a million entries.
    fn try_reserve_with_cap(
        map: &mut HashMap<String, (String, Instant)>,
        ticket_id: &str,
        redemption_digest: &str,
        deadline: Instant,
        max_entries: usize,
    ) -> Result<bool, TicketSpendConflict> {
        if let Some((existing_digest, _)) = map.get(ticket_id) {
            return if existing_digest == redemption_digest {
                Ok(false)
            } else {
                Err(TicketSpendConflict)
            };
        }
        let mut outcome = Outcome::Recorded;
        if map.len() >= max_entries {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, (_, expiry))| *expiry)
                .map(|(key, _)| key.clone())
            {
                map.remove(&oldest);
                outcome = Outcome::RecordedAfterEvicting;
            }
        }
        map.insert(
            ticket_id.to_string(),
            (redemption_digest.to_string(), deadline),
        );
        if outcome == Outcome::RecordedAfterEvicting {
            tracing::warn!(
                capacity = MAX_TICKET_SPEND_ENTRIES,
                "TicketSpendCache at capacity: evicted a still-valid reservation to record a new one"
            );
        }
        Ok(true)
    }

    fn sweep_expired(map: &mut HashMap<String, (String, Instant)>, now: Instant) {
        map.retain(|_, (_, expiry)| *expiry > now);
    }

    #[cfg(test)]
    pub(crate) async fn len(&self) -> usize {
        self.reserved.read().await.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map() -> HashMap<String, (String, Instant)> {
        HashMap::new()
    }

    #[test]
    fn first_reservation_is_recorded_then_a_matching_retry_is_idempotent() {
        let mut m = map();
        let now = Instant::now();
        let deadline = now + Duration::from_secs(3600);

        assert_eq!(
            TicketSpendCache::try_reserve(&mut m, "ticket-1", "aa", deadline),
            Ok(true)
        );
        assert_eq!(
            TicketSpendCache::try_reserve(&mut m, "ticket-1", "aa", deadline),
            Ok(false)
        );
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn a_competing_redemption_is_rejected_and_leaves_the_record_untouched() {
        let mut m = map();
        let now = Instant::now();
        let deadline = now + Duration::from_secs(3600);

        assert_eq!(
            TicketSpendCache::try_reserve(&mut m, "ticket-1", "aa", deadline),
            Ok(true)
        );
        assert_eq!(
            TicketSpendCache::try_reserve(&mut m, "ticket-1", "bb", deadline),
            Err(TicketSpendConflict)
        );
        assert_eq!(m.get("ticket-1").map(|(d, _)| d.as_str()), Some("aa"));
    }

    #[test]
    fn a_distinct_ticket_is_accepted() {
        let mut m = map();
        let now = Instant::now();
        let deadline = now + Duration::from_secs(3600);
        assert_eq!(
            TicketSpendCache::try_reserve(&mut m, "ticket-1", "aa", deadline),
            Ok(true)
        );
        assert_eq!(
            TicketSpendCache::try_reserve(&mut m, "ticket-2", "aa", deadline),
            Ok(true)
        );
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn expired_entries_are_swept_and_the_ticket_becomes_reservable_again() {
        let mut m = map();
        let t0 = Instant::now();
        let deadline = t0 + Duration::from_secs(10);
        assert_eq!(
            TicketSpendCache::try_reserve(&mut m, "ticket-1", "aa", deadline),
            Ok(true)
        );

        // Same instant: still on record, conflicting digest rejected.
        assert_eq!(
            TicketSpendCache::try_reserve(&mut m, "ticket-1", "bb", deadline),
            Err(TicketSpendConflict)
        );

        // Past the deadline: swept, so a (possibly different) redemption can
        // be recorded again.
        let later = t0 + Duration::from_secs(20);
        TicketSpendCache::sweep_expired(&mut m, later);
        assert_eq!(
            TicketSpendCache::try_reserve(
                &mut m,
                "ticket-1",
                "bb",
                later + Duration::from_secs(10)
            ),
            Ok(true)
        );
        assert_eq!(m.get("ticket-1").map(|(d, _)| d.as_str()), Some("bb"));
    }

    #[test]
    fn at_capacity_the_oldest_entry_is_evicted() {
        // Small explicit cap -- the real MAX_TICKET_SPEND_ENTRIES is 1M and
        // `try_reserve` would take a long time to fill for real.
        const CAP: usize = 8;
        let mut m = map();
        let now = Instant::now();
        for i in 0..CAP {
            // Strictly increasing deadlines so entry 0 is unambiguously oldest.
            let deadline = now + Duration::from_secs(3600 + i as u64);
            TicketSpendCache::try_reserve_with_cap(
                &mut m,
                &format!("ticket-{i}"),
                "aa",
                deadline,
                CAP,
            )
            .unwrap();
        }
        assert_eq!(m.len(), CAP);

        let deadline = now + Duration::from_secs(3600 + CAP as u64);
        assert_eq!(
            TicketSpendCache::try_reserve_with_cap(&mut m, "newcomer", "aa", deadline, CAP),
            Ok(true)
        );

        assert_eq!(m.len(), CAP);
        assert!(
            !m.contains_key("ticket-0"),
            "oldest entry should have been evicted"
        );
        assert!(m.contains_key("newcomer"));
    }

    #[tokio::test]
    async fn cache_reserves_confirms_and_rejects_conflicts() {
        let cache = TicketSpendCache::new();
        let future_exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;

        assert_eq!(cache.reserve("ticket-1", "aa", future_exp).await, Ok(true));
        assert_eq!(cache.reserve("ticket-1", "aa", future_exp).await, Ok(false));
        assert_eq!(
            cache.reserve("ticket-1", "bb", future_exp).await,
            Err(TicketSpendConflict)
        );
        assert_eq!(cache.len().await, 1);
    }
}
