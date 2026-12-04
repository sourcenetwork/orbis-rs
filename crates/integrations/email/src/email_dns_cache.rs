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

impl DnsCache for EmailDnsCache {
    type Txt = MapCache;
    type Mx = NoCache;
    type Ipv4 = NoCache;
    type Ipv6 = NoCache;
    type Ptr = NoCache;

    fn txt(&self) -> Option<&Self::Txt> {
        match self {
            Self::Pinned(cache) => cache.txt(),
            Self::Live(cache) => cache.txt(),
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

impl EmailDnsCache {
    /// Populates whatever this lookup needs before verification runs:
    /// nothing for [`Self::Pinned`] (already loaded at construction, same
    /// as today), or a live, per-signer DNSSEC-validated resolution for
    /// [`Self::Live`] — see [`LiveDnssecCache::prepare`]'s own doc
    /// comment.
    pub(crate) async fn prepare(
        &self,
        parsed: &AuthenticatedMessage<'_>,
    ) -> Result<(), VerifyError> {
        match self {
            Self::Pinned(_) => Ok(()),
            Self::Live(cache) => cache.prepare(parsed).await,
        }
    }
}
