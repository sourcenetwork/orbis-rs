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
//! [`crate::dns_map_cache::MapCache`] type.
//!
//! Unlike [`crate::PinnedDnsCache`], though, [`LiveDnssecCache`] itself
//! holds no cache at all between calls: [`LiveDnssecCache::prepare`] builds
//! a fresh, empty `MapCache` for every message, resolves only that
//! message's own signer(s) into it, and hands it back for `verify_dkim` to
//! read once before it's dropped. A sender who controls a DNSSEC-signed
//! zone can invent a fresh selector for every message it sends (any
//! wildcard `*._domainkey` record resolves all of them), so a cache that
//! instead persisted every key it ever resolved on `self` would grow one
//! entry per distinct selector for as long as the node ran, with no way
//! for an operator to bound it — resolving into a scratch cache scoped to
//! one message closes that off entirely, rather than needing eviction
//! logic to chase it down later.
//!
//! A key that resolves but isn't `Secure` (most of the internet today:
//! plenty of legitimate senders simply don't sign their zone) is rejected
//! the same as one that doesn't resolve at all, by default
//! ([`LiveDnssecCache::new`]). [`crate::PinnedDnsCache`] is the escape
//! hatch for operators who need to accept such senders, by vetting their
//! key out of band instead of trusting live DNS for it;
//! [`LiveDnssecCache::new_insecure`] is the other one, trading away DNSSEC
//! validation for this resolver entirely instead — see that constructor's
//! own doc comment for why it goes that far rather than only relaxing the
//! acceptance check.

use crate::dns_map_cache::{domain_key_fqdn, MapCache};
use hickory_resolver::proto::dnssec::Proof;
use hickory_resolver::proto::rr::{Name, RData, Record};
use hickory_resolver::TokioResolver;
use mail_auth::dkim::DomainKey;
use mail_auth::dns::{ResolverCache, TxtRecordParser};
use mail_auth::{AuthenticatedMessage, TxtRecord};
use std::sync::Arc;
use std::time::Duration;

/// A DKIM key cache that resolves every lookup live, through its own
/// DNSSEC-validating resolver — see this module's own doc comment.
/// `max_signatures_per_message`/`resolution_budget` are the caller's own
/// policy (`orbis-node`'s `constants::MAX_DKIM_SIGNATURES_PER_MESSAGE`/
/// `constants::DKIM_DNSSEC_RESOLUTION_BUDGET` in production), not a value
/// this crate picks for itself — see [`LiveDnssecCache::new`].
pub struct LiveDnssecCache {
    resolver: TokioResolver,
    max_signatures_per_message: usize,
    resolution_budget: Duration,
    /// `false` only for [`Self::new_insecure`] — see that constructor's
    /// own doc comment for the security trade-off this relaxes.
    require_dnssec: bool,
}

// `TokioResolver` has no `Debug` impl (confirmed: `Resolver<P>` only
// derives `Clone`); named the same way `MapCache`'s own `Debug` impl is,
// for callers that need it for error-handling/test-assertion purposes.
impl std::fmt::Debug for LiveDnssecCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveDnssecCache").finish_non_exhaustive()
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
/// this module's own doc comment) whenever `require_dnssec` is set
/// (`LiveDnssecCache::new`'s mode; always `true` there), then concatenates
/// each record's own character-strings exactly the way `mail-auth`'s own
/// `query_txt` does (confirmed against its source), so
/// [`DomainKey::parse_records`] sees the identical shape it would from a
/// live `mail-auth` lookup. `require_dnssec: false`
/// (`LiveDnssecCache::new_insecure`'s mode) accepts every record
/// regardless of `.proof` — the resolver that produced it never attempted
/// validation in the first place (see that constructor's own doc comment
/// for why this isn't instead a per-record `Proof::Insecure` check). Takes
/// already-fetched records rather than doing the lookup itself so it can be
/// tested against hand-built `Record`s with no network involved.
fn proven_secure_txt(
    records: &[Record],
    require_dnssec: bool,
) -> Result<Vec<Vec<u8>>, DnssecLookupError> {
    if records.is_empty() {
        return Err(DnssecLookupError::NoAnswer);
    }
    let mut entries = Vec::with_capacity(records.len());
    for record in records {
        if require_dnssec && record.proof != Proof::Secure {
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
    /// `max_signatures_per_message`/`resolution_budget` bound every
    /// [`Self::prepare`] call made through the returned cache — see
    /// that method's own doc comment.
    ///
    /// # Errors
    ///
    /// Returns an error if the system DNS configuration cannot be read or
    /// the resolver cannot be built.
    pub fn new(
        max_signatures_per_message: usize,
        resolution_budget: Duration,
    ) -> Result<Self, hickory_resolver::net::NetError> {
        Self::build(max_signatures_per_message, resolution_budget, true)
    }

    /// Same as [`Self::new`], except DNSSEC validation is off entirely —
    /// this resolver accepts whatever its upstream nameserver returns,
    /// the same as ordinary non-DNSSEC-aware software always has.
    ///
    /// Started out, in an earlier version of this constructor, instead
    /// trying to keep validation *on* and only relax the acceptance
    /// check to also allow `Proof::Insecure` (a zone that genuinely never
    /// deployed DNSSEC) while still rejecting `Proof::Bogus`/
    /// `Indeterminate`. Confirmed against a real domain
    /// (`source.network`, which has no DNSSEC and whose parent zone
    /// `.network` *is* properly signed and correctly proves that
    /// absence with a valid NSEC3 denial — independently confirmed via
    /// `dig` against `8.8.8.8`, which validates the same chain and sets
    /// the `ad` flag) that this doesn't work reliably: this crate's own
    /// resolver's internal validator reported `Proof::Bogus` for that
    /// zone and, worse, failed the whole lookup outright
    /// (`DnssecLookupError::NoAnswer`, from `resolve_dkim_key`'s own
    /// `.map_err`) before a single record with a `Proof` on it was ever
    /// returned for `proven_secure_txt` to even inspect — so there was
    /// no real record-level Bogus/Insecure distinction left to make by
    /// the time this code runs, for at least this real case. Rather than
    /// have this flag's actual behavior depend on which of two
    /// validator-internal outcomes a given zone happens to hit, this
    /// constructor turns validation off outright, same as `validate =
    /// false` produces for the identical lookup, confirmed directly:
    /// every answer record comes back `Proof::Indeterminate`
    /// unconditionally once validation itself never ran.
    ///
    /// This is a real, threshold-dependent security reduction for any
    /// ring node that enables it, not a cosmetic flag: the DKIM key for
    /// *any* domain, not just an insecure one, now comes from whatever
    /// this node's own unauthenticated system resolver returns, which an
    /// attacker positioned on that resolution path (a hostile network
    /// this node runs on, a compromised upstream resolver, classic cache
    /// poisoning) can forge outright — and because
    /// `EmailEvidence.raw_message` is supplied directly in the Sign/PRE
    /// request, never actually delivered through real mail
    /// infrastructure, there is no SPF/DMARC or inbox-possession check
    /// behind DKIM to catch a forged key. Every node in the ring's own
    /// FROST Round 1 independently re-runs this exact check from its own
    /// resolver (`sign/v0/coordinator/handlers.rs`'s
    /// `handle_nonce_request`, which never trusts another node's word
    /// that evidence already verified) — so a successful forgery needs
    /// this flag *and* a DNS forgery against enough of the ring's nodes
    /// to reach its signing threshold, not just one. That protection is
    /// only as strong as how independent those nodes' actual DNS
    /// resolution paths are; nodes sharing one upstream resolver are one
    /// forgery away from being a single point of failure together, not
    /// `T` independent ones. See `--email-dns-insecure-live`'s own doc
    /// comment (`orbis-node`'s `launch.rs`) for the operator-facing
    /// version of this trade-off.
    pub fn new_insecure(
        max_signatures_per_message: usize,
        resolution_budget: Duration,
    ) -> Result<Self, hickory_resolver::net::NetError> {
        Self::build(max_signatures_per_message, resolution_budget, false)
    }

    fn build(
        max_signatures_per_message: usize,
        resolution_budget: Duration,
        require_dnssec: bool,
    ) -> Result<Self, hickory_resolver::net::NetError> {
        let mut builder = TokioResolver::builder_tokio()?;
        // Off entirely in insecure mode, not just relaxed afterward — see
        // `Self::new_insecure`'s own doc comment for why a record-level
        // Proof check downstream of a still-on validator isn't reliable.
        builder.options_mut().validate = require_dnssec;
        Ok(Self {
            resolver: builder.build()?,
            max_signatures_per_message,
            resolution_budget,
            require_dnssec,
        })
    }

    async fn resolve_dkim_key(
        &self,
        fqdn: Box<str>,
        scratch: &MapCache,
    ) -> Result<(), DnssecLookupError> {
        let name =
            Name::from_str_relaxed(fqdn.as_ref()).map_err(|_| DnssecLookupError::NoAnswer)?;
        let lookup = self
            .resolver
            .txt_lookup(name)
            .await
            .map_err(|_| DnssecLookupError::NoAnswer)?;
        let valid_until = lookup.valid_until();
        let entries = proven_secure_txt(lookup.answers(), self.require_dnssec)?;
        let key =
            DomainKey::parse_records(&entries).map_err(|_| DnssecLookupError::InvalidRecord)?;
        scratch.insert(fqdn, TxtRecord::DomainKey(Arc::new(key)), valid_until);
        Ok(())
    }

    /// Resolves every `(d=, s=)` pair `parsed`'s own `DKIM-Signature`
    /// header(s) name, through this cache's validating resolver, into a
    /// fresh [`MapCache`] scoped to just this one message — never `self`;
    /// see this module's own doc comment for why. The caller hands the
    /// returned cache to [`crate::verify_email_message_with_cache`] for
    /// this one message, then drops it, the same way an operator's
    /// pinned-keys file is already loaded before using
    /// [`crate::PinnedDnsCache`]. Fails closed for the whole message if
    /// even one signer's key can't be proven `Secure`, if the message
    /// names more than this cache's own `max_signatures_per_message`
    /// distinct signers, or if resolving them all together takes longer
    /// than its `resolution_budget` (both set once, in [`Self::new`]).
    pub(crate) async fn prepare(
        &self,
        parsed: &AuthenticatedMessage<'_>,
    ) -> Result<MapCache, crate::VerifyError> {
        let signatures = parsed.dkim_signatures();
        if signatures.len() > self.max_signatures_per_message {
            return Err(crate::VerifyError::TooManySignatures {
                count: signatures.len(),
                limit: self.max_signatures_per_message,
            });
        }
        let scratch = MapCache::default();
        let resolve_all = async {
            for header in signatures {
                let domain: &str = &header.header.d;
                let selector: &str = &header.header.s;
                let fqdn = domain_key_fqdn(domain, selector);
                // A message naming the same (domain, selector) pair more
                // than once — whether through a literal duplicate header
                // or two signatures that happen to share one — only ever
                // needs one live resolution. `scratch` doubles as the
                // "already resolved this call" check: it starts empty
                // every call (see this module's own doc comment), so a
                // hit here can only be from earlier in this same loop.
                if scratch.get::<str>(&fqdn).is_some() {
                    continue;
                }
                self.resolve_dkim_key(fqdn, &scratch).await.map_err(|_| {
                    crate::VerifyError::DnssecValidationFailed {
                        domain: domain.to_string(),
                        selector: selector.to_string(),
                    }
                })?;
            }
            Ok(())
        };
        tokio::time::timeout(self.resolution_budget, resolve_all)
            .await
            .map_err(|_| crate::VerifyError::DnssecResolutionTimedOut {
                limit_secs: self.resolution_budget.as_secs(),
            })??;
        Ok(scratch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::rr::rdata::TXT;

    /// This crate no longer picks its own signature-count/time bounds (see
    /// [`LiveDnssecCache::new`] — that's the caller's policy now, e.g.
    /// `orbis-node`'s own constants); these are just this test module's
    /// stand-in values, deliberately small so a "just over the limit" test
    /// doesn't need to build a large message.
    const TEST_MAX_SIGNATURES_PER_MESSAGE: usize = 3;
    const TEST_RESOLUTION_BUDGET: Duration = Duration::from_secs(10);

    fn test_cache() -> LiveDnssecCache {
        LiveDnssecCache::new(TEST_MAX_SIGNATURES_PER_MESSAGE, TEST_RESOLUTION_BUDGET)
            .expect("live DNSSEC resolver")
    }

    /// Builds a raw message carrying `count` `DKIM-Signature` headers, all
    /// identical — a cheap way to get `AuthenticatedMessage::dkim_signatures()`
    /// to report `count` entries without signing `count` separate messages.
    /// Entirely offline: `prepare`'s own signature-count check runs before
    /// any network lookup, so what the signature(s) actually say never
    /// matters for this test.
    fn message_with_n_identical_signatures(count: usize) -> Vec<u8> {
        let signing_key =
            crate::test_support::TestSigningKey::generate("example.test", "orbistest");
        let signed = signing_key.sign_message("alice@example.test", "ring@orbis.test", "body");
        let signed_text = String::from_utf8(signed.clone()).expect("ascii test message");
        let message_start = signed_text
            .find("From: ")
            .expect("signed test message starts its own headers with From:");
        let (dkim_header, message) = signed_text.split_at(message_start);
        format!("{}{message}", dkim_header.repeat(count)).into_bytes()
    }

    /// Exactly `TEST_MAX_SIGNATURES_PER_MESSAGE` signatures must still be
    /// accepted by the count check — only *more* than the limit is
    /// rejected.
    #[tokio::test]
    async fn prepare_accepts_a_message_at_the_signature_limit() {
        let raw = message_with_n_identical_signatures(TEST_MAX_SIGNATURES_PER_MESSAGE);
        let parsed = AuthenticatedMessage::parse(&raw).expect("message parses");
        assert_eq!(
            parsed.dkim_signatures().len(),
            TEST_MAX_SIGNATURES_PER_MESSAGE
        );

        let result = test_cache().prepare(&parsed).await;
        assert!(
            !matches!(result, Err(crate::VerifyError::TooManySignatures { .. })),
            "a message at exactly the limit must not be rejected for carrying too many \
             signatures: {result:?}"
        );
    }

    /// The real gap this cap closes: a message naming more distinct
    /// signers than any genuine deployment would must be rejected before
    /// `prepare` ever issues a single live DNSSEC lookup for it — not
    /// merely eventually, after resolving as many as it can.
    #[tokio::test]
    async fn prepare_rejects_a_message_over_the_signature_limit() {
        let raw = message_with_n_identical_signatures(TEST_MAX_SIGNATURES_PER_MESSAGE + 1);
        let parsed = AuthenticatedMessage::parse(&raw).expect("message parses");
        assert_eq!(
            parsed.dkim_signatures().len(),
            TEST_MAX_SIGNATURES_PER_MESSAGE + 1
        );

        let result = test_cache().prepare(&parsed).await;
        assert!(matches!(
            result,
            Err(crate::VerifyError::TooManySignatures { count, limit })
                if count == TEST_MAX_SIGNATURES_PER_MESSAGE + 1
                    && limit == TEST_MAX_SIGNATURES_PER_MESSAGE
        ));
    }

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
        let cache = test_cache();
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
        assert_eq!(
            proven_secure_txt(&[], true),
            Err(DnssecLookupError::NoAnswer)
        );
    }

    #[test]
    fn rejects_insecure_record_when_dnssec_required() {
        let record = txt_record(
            "s._domainkey.example.test.",
            &["v=DKIM1; p=abc"],
            Proof::Insecure,
        );
        assert_eq!(
            proven_secure_txt(&[record], true),
            Err(DnssecLookupError::NotSecure)
        );
    }

    #[test]
    fn accepts_insecure_record_when_dnssec_not_required() {
        let record = txt_record(
            "s._domainkey.example.test.",
            &["v=DKIM1; p=abc"],
            Proof::Insecure,
        );
        let entries = proven_secure_txt(&[record], false)
            .expect("insecure record must be accepted once DNSSEC is not required");
        assert_eq!(entries, vec![b"v=DKIM1; p=abc".to_vec()]);
    }

    #[test]
    fn accepts_bogus_record_when_dnssec_not_required() {
        // Not a design goal in itself -- see `LiveDnssecCache::new_insecure`'s
        // own doc comment for why `require_dnssec: false` means validation
        // never ran at all, so a record's `.proof` (whatever a hand-built
        // test record happens to carry) isn't meaningful to filter on here.
        let record = txt_record(
            "s._domainkey.example.test.",
            &["v=DKIM1; p=abc"],
            Proof::Bogus,
        );
        let entries = proven_secure_txt(&[record], false)
            .expect("require_dnssec: false accepts every record regardless of .proof");
        assert_eq!(entries, vec![b"v=DKIM1; p=abc".to_vec()]);
    }

    #[test]
    fn accepts_indeterminate_record_when_dnssec_not_required() {
        let record = txt_record(
            "s._domainkey.example.test.",
            &["v=DKIM1; p=abc"],
            Proof::Indeterminate,
        );
        let entries = proven_secure_txt(&[record], false)
            .expect("require_dnssec: false accepts every record regardless of .proof");
        assert_eq!(entries, vec![b"v=DKIM1; p=abc".to_vec()]);
    }

    #[test]
    fn rejects_bogus_record() {
        let record = txt_record(
            "s._domainkey.example.test.",
            &["v=DKIM1; p=abc"],
            Proof::Bogus,
        );
        assert_eq!(
            proven_secure_txt(&[record], true),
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
            proven_secure_txt(&[record], true),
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
        let entries = proven_secure_txt(&[record], true).expect("secure record must be accepted");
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
            proven_secure_txt(&[secure, insecure], true),
            Err(DnssecLookupError::NotSecure)
        );
    }
}
