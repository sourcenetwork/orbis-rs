# ACP setup

Two separate systems are in play, same as `defra-orbis-jwt`: **Orbis's own
ACP** and **defra's own ACP**. Unlike that app, Orbis's side has
essentially nothing to configure for the ticket flow itself — a
ticket-authorized Sign request skips ACP entirely
(`docs/zk-ticket-authorization.md`, confirmed in this repo's own Docker
e2e test for the mechanism).

## Orbis side: a `KeyDerivation` still needs registering, nothing else

"Create derivation" (section 1) registers a new `KeyDerivation` object on
the ring (`native_admin::register_key_derivation` + `register_object`) —
a chain-admin operation, with the master key. This is the *only* ACP-
adjacent object a ticket's grant is scoped to; there is no `signer`
relation to grant or revoke here at all, since a ticket-authorized
request never calls into ACP in the first place.

## Registering ticket auth is a second, separate master-key operation

"Configure ticket auth" (section 2) is two steps, deliberately split
across two different trust boundaries:

1. **In your browser**: `configure(derivation_id)` (from
   `crates/zk-ticket/wasm`'s real WASM build) generates a fresh owner
   secret `k` and its commitment `C = Poseidon(domain, derivation_id, k)`.
   `k` never leaves this page.
2. **This app's backend, with the master key**: `register_ticket_auth`
   sends only the non-secret `C` to
   `orbis_dev_cluster::native_admin::set_zk_ticket_auth` — a new chain-admin
   operation (not present in `orbis-dev-cluster` before this app), signed
   by the same admin identity that created the `KeyDerivation` (the
   native module's own authority check requires the caller to be that
   object's creator).

Every ticket this app issues against a given derivation declares the same
`verifying_key` — the committed, throwaway trusted setup at
`crates/zk-ticket/circuits/e2e-setup/verification_key.json`, embedded into
this app's binary at compile time (`src/main.rs`'s own
`verifying_key_hex`).

## Issuing and redeeming a ticket needs no master key, and no grant/revoke

Sections 3 and 4 run entirely in the browser and talk to this app's
backend only to: (3) nothing at all — issuance is 100% client-side, the
circuit artifacts are just static files; (4) forward Bob's already-signed
assertion to orbis-node as one `StartSign` call. Neither step touches ACP.
This is the headline difference from `defra-orbis-jwt`'s own flow, which
needs a `signer` grant before every new agent identity can mint a token.

## defra side: unchanged from `defra-orbis-jwt`

See that app's own `policies/README.md` for the full `Account`/`Note`,
`parent->read` reasoning — it applies here byte-for-byte, since defra's
own ACP has no notion of how the JWT it's checking was minted. The only
difference is which identity (the defra owner, generated fresh each run)
provisions things — same as `defra-orbis-jwt`.

## Against a real Cosmos deployment

This app, like `defra-orbis-jwt`, only targets `orbis-dev-cluster`'s
native/Vera backend — `native_admin::set_zk_ticket_auth` is a native-chain
-specific operation with no Cosmos/`vera_go` equivalent built into this
app (`orbis_sdk::set_zk_ticket_auth` exists and *is* backend-agnostic at
the SDK layer, but this app's own admin helpers are not).
