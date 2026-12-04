//! [`EmailDnsCache`] — the one concrete type a node-side caller needs to
//! store and pass around, chosen once at startup, for whichever DKIM
//! key-resolution mode is configured. Before this existed, a caller held
//! an `Option<&PinnedDnsCache>` where `None` meant "fall back to
//! `mail_auth::MessageAuthenticator`'s own plain, unvalidated live DNS" —
//! exactly the gap [`crate::LiveDnssecCache`] closes. There is no longer a
//! plain-live mode to fall back to: every [`EmailDnsCache`] is either
//! pinned or DNSSEC-validated, never unauthenticated live DNS.

use crate::dns_map_cache::MapCache;
use crate::{LiveDnssecCache, PinnedDnsCache, VerifyError};
use mail_auth::dns::{DnsCache, NoCache};
use mail_auth::AuthenticatedMessage;

/// Either of this crate's two DKIM key-resolution modes, as one type a
/// caller can store without knowing which mode is active. See this
/// module's own doc comment for why a caller needs this instead of an
/// `Option<&PinnedDnsCache>`.
pub enum EmailDnsCache {
    /// See [`PinnedDnsCache`]'s own doc comment.
    Pinned(PinnedDnsCache),
    /// Boxed: `LiveDnssecCache` (a whole `TokioResolver`) is far larger
    /// than `PinnedDnsCache`, and this enum is held unboxed in several
    /// call-stack-adjacent places.
    Live(Box<LiveDnssecCache>),
}

impl EmailDnsCache {
    /// Resolves whatever this message's own `DKIM-Signature` header(s)
    /// need, and hands back the [`PreparedEmailDnsCache`] that
    /// verification should actually read from for *this one message* —
    /// never `self`; see that type's own doc comment for why.
    /// [`Self::Pinned`] does no work here: the operator's file is already
    /// loaded.
    pub(crate) async fn prepare<'a>(
        &'a self,
        parsed: &AuthenticatedMessage<'_>,
    ) -> Result<PreparedEmailDnsCache<'a>, VerifyError> {
        match self {
            Self::Pinned(cache) => Ok(PreparedEmailDnsCache::Pinned(cache)),
            Self::Live(cache) => Ok(PreparedEmailDnsCache::Live(cache.prepare(parsed).await?)),
        }
    }
}

/// What one [`EmailDnsCache::prepare`] call hands back, for verifying
/// exactly one message and then dropping. [`Self::Pinned`] just borrows
/// the operator's own persistent, bounded, file-backed cache — no copy.
/// [`Self::Live`] owns a scratch [`MapCache`] that
/// [`LiveDnssecCache::prepare`] built from nothing for this message's own
/// signer(s) and nothing else, and that goes out of scope — taking every
/// key it resolved with it — the moment the one `verify_dkim` call it was
/// built for returns. See [`LiveDnssecCache`]'s own doc comment for why a
/// cache that instead accumulated resolved keys across messages would
/// grow without bound.
pub(crate) enum PreparedEmailDnsCache<'a> {
    Pinned(&'a PinnedDnsCache),
    Live(MapCache),
}

impl DnsCache for PreparedEmailDnsCache<'_> {
    type Txt = MapCache;
    type Mx = NoCache;
    type Ipv4 = NoCache;
    type Ipv6 = NoCache;
    type Ptr = NoCache;

    fn txt(&self) -> Option<&Self::Txt> {
        match self {
            Self::Pinned(cache) => cache.txt(),
            Self::Live(cache) => Some(cache),
        }
    }
    fn mx(&self) -> Option<&Self::Mx> {
        None
    }
    fn ipv4(&self) -> Option<&Self::Ipv4> {
        None
    }
    fn ipv6(&self) -> Option<&Self::Ipv6> {
        None
    }
    fn ptr(&self) -> Option<&Self::Ptr> {
        None
    }
}
