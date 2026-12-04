//! A live, DNSSEC-validating alternative to [`crate::PinnedDnsCache`] for
//! DKIM key resolution — closes the gap logged against
//! `runtime::init_node` (`orbis-node`): `mail_auth::MessageAuthenticator`'s
//! own built-in resolver never validates DNSSEC (confirmed from
//! `mail_auth::dns::DnssecStatus`'s own doc comment), and, worse, even a
//! DNSSEC-validating `hickory_resolver::TokioResolver` handed to it would
//! not help — `mail-auth`'s own live TXT lookup (`query_txt`) reads a
//! record's data and discards its `.proof` (the field
//! `hickory_resolver::proto::rr::Record` actually carries) before ever
//! returning, and the TXT `ResolverCache`'s value type (`TxtRecord`) has no
//! DNSSEC field to put it in regardless.
//!
//! So this does the DKIM key lookup itself, directly against its own
//! validating resolver (bypassing `MessageAuthenticator` entirely for this
//! one lookup), and only ever hands a key that chained to a trust anchor
//! into `mail-auth` — through the same [`mail_auth::DnsCache`] seam
//! [`crate::PinnedDnsCache`] uses for operator-pinned keys, via the same
//! shared [`crate::dns_map_cache::MapCache`]. The difference from that type
//! is only *when* the cache gets populated: live, per message, from a real
//! DNSSEC-validated answer, instead of once at startup from an operator's
//! file.
//!
//! A key that resolves but isn't `Secure` (most of the internet today:
//! plenty of legitimate senders simply don't sign their zone) is rejected
//! the same as one that doesn't resolve at all — this cache has no
//! "insecure but allowed" mode. [`crate::PinnedDnsCache`] is the escape
//! hatch for operators who need to accept such senders, by vetting their
//! key out of band instead of trusting live DNS for it.

use crate::dns_map_cache::{domain_key_fqdn, MapCache};
use hickory_resolver::proto::dnssec::Proof;
use hickory_resolver::proto::rr::{Name, RData, Record};
use hickory_resolver::TokioResolver;
use mail_auth::dkim::DomainKey;
use mail_auth::dns::{DnsCache, NoCache, ResolverCache, TxtRecordParser};
use mail_auth::{AuthenticatedMessage, TxtRecord};
use std::sync::Arc;

/// A DKIM key cache that resolves every lookup live, through its own
/// DNSSEC-validating resolver — see this module's own doc comment.
pub struct LiveDnssecCache {
    resolver: TokioResolver,
    txt: MapCache,
}

// `TokioResolver` has no `Debug` impl (confirmed: `Resolver<P>` only
// derives `Clone`); named the same way `MapCache`'s own `Debug` impl is,
// for callers that need it for error-handling/test-assertion purposes.
impl std::fmt::Debug for LiveDnssecCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveDnssecCache").finish_non_exhaustive()
    }
}

impl DnsCache for LiveDnssecCache {
    type Txt = MapCache;
    type Mx = NoCache;
    type Ipv4 = NoCache;
    type Ipv6 = NoCache;
    type Ptr = NoCache;

    fn txt(&self) -> Option<&Self::Txt> {
        Some(&self.txt)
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

/// Why a single `(domain, selector)` lookup through [`LiveDnssecCache`]
/// failed to produce a usable key. Every variant collapses to the exact
/// same caller-visible outcome
/// ([`crate::VerifyError::DnssecValidationFailed`]) — this only exists so
/// [`proven_secure_txt`], the pure/offline-testable half of this lookup,
/// has something to return.
#[derive(Debug, PartialEq, Eq)]
enum DnssecLookupError {
    /// The name resolved with no answer, or the resolver query itself
    /// failed (NXDOMAIN, SERVFAIL, timeout, malformed name — all
    /// indistinguishable from "no usable key" at this layer). Also covers
    /// a real edge case, not just hypothetical ones: a large enough
    /// answer at the queried name (confirmed by hand against a live
    /// domain with an unusually large TXT RRset) can come back marked
    /// truncated over both UDP and this resolver's own TCP retry, which
    /// surfaces the same way. A real DKIM selector's own answer is
    /// ordinarily just the one key record, nowhere near that size.
    NoAnswer,
    /// At least one answer record's DNSSEC proof was not
    /// [`Proof::Secure`] — `Insecure` (genuinely unsigned, the common
    /// case for a domain with no DNSSEC at all), `Bogus`, and
    /// `Indeterminate` are not distinguished further here; see this
    /// module's own doc comment for why none of them are trusted.
    NotSecure,
    /// Every record proved `Secure`, but none of them parsed as a DKIM1
    /// key record.
    InvalidRecord,
}

/// The pure half of a DKIM key lookup: given a TXT answer's records,
/// requires every one of them to have proven `Secure` (RFC 4035 §4.3 — see
/// this module's own doc comment), then concatenates each record's own
/// character-strings exactly the way `mail-auth`'s own `query_txt` does
/// (confirmed against its source), so [`DomainKey::parse_records`] sees the
/// identical shape it would from a live `mail-auth` lookup. Takes
/// already-fetched records rather than doing the lookup itself so it can be
/// tested against hand-built `Record`s with no network involved.
fn proven_secure_txt(records: &[Record]) -> Result<Vec<Vec<u8>>, DnssecLookupError> {
    if records.is_empty() {
        return Err(DnssecLookupError::NoAnswer);
    }
    let mut entries = Vec::with_capacity(records.len());
    for record in records {
        if record.proof != Proof::Secure {
            return Err(DnssecLookupError::NotSecure);
        }
        let RData::TXT(txt) = &record.data else {
            continue;
        };
        match txt.txt_data.len() {
            0 => {}
            1 => entries.push(txt.txt_data[0].to_vec()),
            _ => {
                let mut data = Vec::with_capacity(255 * txt.txt_data.len());
                for chunk in txt.txt_data.iter() {
                    data.extend_from_slice(chunk);
                }
                entries.push(data);
            }
        }
    }
    Ok(entries)
}

impl LiveDnssecCache {
    /// Builds a resolver from this host's own system DNS configuration
    /// (`/etc/resolv.conf` on Unix, the registry on Windows — the exact
    /// same source `mail_auth::MessageAuthenticator::new_system_conf`
    /// uses), with DNSSEC chain validation forced on. Validation runs
    /// against the resolver's own bundled IANA root trust anchors
    /// (`hickory_resolver`'s `TrustAnchors::default()`), independent of
    /// whatever this host's configured nameserver does or doesn't
    /// validate itself.
    ///
    /// # Errors
    ///
    /// Returns an error if the system DNS configuration cannot be read or
    /// the resolver cannot be built.
    pub fn new() -> Result<Self, hickory_resolver::net::NetError> {
        let mut builder = TokioResolver::builder_tokio()?;
        builder.options_mut().validate = true;
        Ok(Self {
            resolver: builder.build()?,
            txt: MapCache::default(),
        })
    }

    async fn resolve_dkim_key(
        &self,
        domain: &str,
        selector: &str,
    ) -> Result<(), DnssecLookupError> {
        let fqdn = domain_key_fqdn(domain, selector);
        let name =
            Name::from_str_relaxed(fqdn.as_ref()).map_err(|_| DnssecLookupError::NoAnswer)?;
        let lookup = self
            .resolver
            .txt_lookup(name)
            .await
            .map_err(|_| DnssecLookupError::NoAnswer)?;
        let valid_until = lookup.valid_until();
        let entries = proven_secure_txt(lookup.answers())?;
        let key =
            DomainKey::parse_records(&entries).map_err(|_| DnssecLookupError::InvalidRecord)?;
        self.txt
            .insert(fqdn, TxtRecord::DomainKey(Arc::new(key)), valid_until);
        Ok(())
    }

    /// Resolves and caches every `(d=, s=)` pair `parsed`'s own
    /// `DKIM-Signature` header(s) name, through this cache's validating
    /// resolver — must run before `parsed` is handed to
    /// [`crate::verify_email_message_with_cache`] with this cache, the
    /// same way an operator's pinned-keys file must already be loaded
    /// before using [`crate::PinnedDnsCache`]. Fails closed for the whole
    /// message if even one signer's key can't be proven `Secure`.
    pub(crate) async fn prepare(
        &self,
        parsed: &AuthenticatedMessage<'_>,
    ) -> Result<(), crate::VerifyError> {
        for header in parsed.dkim_signatures() {
            let domain: &str = &header.header.d;
            let selector: &str = &header.header.s;
            self.resolve_dkim_key(domain, selector).await.map_err(|_| {
                crate::VerifyError::DnssecValidationFailed {
                    domain: domain.to_string(),
                    selector: selector.to_string(),
                }
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::rr::rdata::TXT;

    /// Manual sanity check against real infrastructure, not run as part of
    /// the normal suite (`cargo test -- --ignored` to run it): confirms
    /// this crate's actual dependency/feature wiring — not just the
    /// reasoning behind it — produces a real `Proof::Secure` answer for a
    /// real, known-DNSSEC-signed domain's own TXT record. Any TXT record
    /// under a DNSSEC zone demonstrates the full validation pipeline this
    /// module depends on; it doesn't need to be a DKIM key specifically,
    /// so this queries `cloudflare.com`'s apex directly rather than
    /// requiring a live DKIM selector to exist anywhere.
    #[tokio::test]
    #[ignore = "requires real network + real DNSSEC-signed infrastructure"]
    async fn live_resolver_validates_a_real_dnssec_signed_domain() {
        // An A lookup, not TXT: confirmed by hand while writing this that
        // `cloudflare.com`'s own TXT answer (an unusually large RRset of
        // ~10+ third-party domain-verification strings) is big enough to
        // get marked truncated over both UDP and this resolver's TCP
        // retry — this crate's own `resolve_dkim_key` already treats that
        // as a clean, fail-closed "no answer" (see its own doc comment),
        // which is the right behavior, but it makes a bad smoke test for
        // "does chain validation work at all." A real DKIM selector's own
        // TXT answer is ordinarily just the one key record, nowhere near
        // this size.
        let cache = LiveDnssecCache::new().expect("live DNSSEC resolver");
        let name = Name::from_str_relaxed("cloudflare.com.").expect("valid name");
        let lookup = cache
            .resolver
            .ipv4_lookup(name)
            .await
            .expect("cloudflare.com must resolve");
        let proofs: Vec<Proof> = lookup.answers().iter().map(|record| record.proof).collect();
        assert!(
            proofs.contains(&Proof::Secure),
            "cloudflare.com is DNSSEC-signed; expected at least one Secure answer, got: {:?}",
            proofs
        );
    }

    fn txt_record(name: &str, strings: &[&str], proof: Proof) -> Record {
        let mut record = Record::from_rdata(
            Name::from_str_relaxed(name).unwrap(),
            300,
            RData::TXT(TXT::try_new(strings.iter().map(|s| s.as_bytes())).unwrap()),
        );
        record.proof = proof;
        record
    }

    #[test]
    fn rejects_empty_answer() {
        assert_eq!(proven_secure_txt(&[]), Err(DnssecLookupError::NoAnswer));
    }

    #[test]
    fn rejects_insecure_record() {
        let record = txt_record(
            "s._domainkey.example.test.",
            &["v=DKIM1; p=abc"],
            Proof::Insecure,
        );
        assert_eq!(
            proven_secure_txt(&[record]),
            Err(DnssecLookupError::NotSecure)
        );
    }

    #[test]
    fn rejects_bogus_record() {
        let record = txt_record(
            "s._domainkey.example.test.",
            &["v=DKIM1; p=abc"],
            Proof::Bogus,
        );
        assert_eq!(
            proven_secure_txt(&[record]),
            Err(DnssecLookupError::NotSecure)
        );
    }

    #[test]
    fn rejects_indeterminate_record() {
        let record = txt_record(
            "s._domainkey.example.test.",
            &["v=DKIM1; p=abc"],
            Proof::Indeterminate,
        );
        assert_eq!(
            proven_secure_txt(&[record]),
            Err(DnssecLookupError::NotSecure)
        );
    }

    #[test]
    fn accepts_secure_record_and_concatenates_chunks() {
        let record = txt_record(
            "s._domainkey.example.test.",
            &["v=DKIM1; ", "p=abc"],
            Proof::Secure,
        );
        let entries = proven_secure_txt(&[record]).expect("secure record must be accepted");
        assert_eq!(entries, vec![b"v=DKIM1; p=abc".to_vec()]);
    }

    #[test]
    fn one_insecure_record_rejects_the_whole_answer() {
        let secure = txt_record(
            "s._domainkey.example.test.",
            &["v=DKIM1; p=abc"],
            Proof::Secure,
        );
        let insecure = txt_record(
            "s._domainkey.example.test.",
            &["v=DKIM1; p=def"],
            Proof::Insecure,
        );
        assert_eq!(
            proven_secure_txt(&[secure, insecure]),
            Err(DnssecLookupError::NotSecure)
        );
    }
}
