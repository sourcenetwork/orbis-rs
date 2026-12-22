# Orbis-authorized, defra-verified JWT

Orbis is secure and decentralized but, by design, slow — a threshold
signing round trip means coordinating `t`-of-`n` ring nodes. Most apps
don't want that in their hot path. This example demonstrates the fix:
authorize a JWT with Orbis *once*, then reuse that plain bearer token
directly against a database for as long as it stays valid — no further
Orbis or ACP round trip per request.

Create a key derivation, sign a JWT with it (one Orbis round trip), grant
or revoke which agent identities may do that (through a separate **master
key**, never the signing identity itself), then present that JWT to a
*real, locally spawned* defradb node and watch it verify the signature and
enforce access itself — no Orbis round trip on that path at all.

## Layout

- `src/main.rs`: a thin HTTP↔gRPC bridge (axum), like `passkey-sign`, that
  also spawns and auto-provisions the defradb node (see below). Creating a
  derivation and granting/revoking Orbis-side access are chain-admin
  operations (the master key, reused from `orbis-dev-cluster` as a
  library — see `policies/README.md`); signing is a plain-JWT
  `orbis_sdk::OrbisClient` call, exactly `cli-tool`'s `do_sign`.
- `src/defra.rs`: a minimal HTTP client for the spawned defradb node (add
  policy, add schema, create/read documents, add/delete a relationship).
- `src/provision.rs`: the one-time DAC policy, schema, and `Account`/`Note`
  documents this app sets up on every fresh start.
- `web/`: the browser UI.
- `policies/`: what ACP setup this needs on both sides, and how grant/revoke
  work for each.
- [`../dev/`](../dev/README.md): `orbis-dev-cluster` — spin this up first.

## Run it

This crate depends on `defradb.rs`'s `identity`/`crypto` crates straight
from its `jesse/bls-authn-addition` branch on GitHub (see its own
`Cargo.toml`) rather than a local checkout, so it's an ordinary member of
the root workspace — run it with `-p` from the repo root like the other
examples.

At runtime, though, this app also spawns a real `defradb` *server* binary
as a child process (see below) — that's a separate concern from the
library crates above and still needs a sibling `defradb.rs` checkout, on
the same `jesse/bls-authn-addition` branch, built once:

```sh
cd /Users/jesse/Desktop/source/defradb.rs
git checkout jesse/bls-authn-addition
cargo build -p cli
```

Then:

```sh
# Terminal 1, from orbis-rs's root: stand up the cluster, note its printed summary
cargo run -p orbis-dev-cluster -- up

# Terminal 2: point this app at it
cargo run -p defra-orbis-jwt -- \
  --orbis-endpoint <node0 endpoint> \
  --rpc-url <chain RPC URL> \
  --policy-id <policy id> \
  --ring-id <ring id> \
  --ring-pk <ring pk>
```

On startup this app spawns `defradb` itself (as a child process, torn down
with this app on Ctrl-C), in a fresh temp data directory, with document ACP
enabled (`--document-acp-type local`) — then provisions the demo DAC
policy, schema, and one `Account`/`Note` document pair before it starts
serving HTTP. Pass `--defradb-bin <path>` if `defradb` isn't at the default
location (`/Users/jesse/Desktop/source/defradb.rs/target/debug/defradb`).

Then open <http://127.0.0.1:8788> and walk the full cycle: create a
derivation, try signing before granting (expect a 403 from Orbis), grant
Orbis-side `signer` access, sign (a real JWT, verified in-process), try
reading the `Note` before granting defra-side access (expect an ACP
denial — this is a separate grant from Orbis's), grant `reader` on the
shared `Account` object, read the `Note` again (success, straight against
the real node, no Orbis round trip), then revoke it and read again — denied
immediately, even though the JWT itself is still unexpired. That's the
whole point: Orbis authorizes minting the credential; defra decides, live,
every time, what it's actually allowed to do.

## Running against a live network through Trust

Add `--trust-endpoint <url>` to route [`sign`] through a real
[trust-api](https://github.com/sourcenetwork/trust-api) native gateway
instead of connecting to `--orbis-endpoint` directly:

```sh
cargo run -p defra-orbis-jwt -- \
  --rpc-url <chain RPC URL> --policy-id <policy id> --ring-id <ring id> \
  --ring-pk <ring pk> --trust-endpoint http://127.0.0.1:8080
```

See [`../trust/README.md`](../trust/README.md) for what you need to stand
one up and point it at the live ring. `--orbis-endpoint` is unused once
`--trust-endpoint` is set.

Unlike `passkey-sign`/`email-decrypt`/`zk-ticket-jwt`, this app carries no
WebAuthn/email/ticket assertion for Trust's own Sign/PRE passthrough to
forward — it just has an agent key with an ordinary ACP grant, the same
shape any direct-to-node caller uses. So instead of that passthrough, it
calls Trust's existing, general-purpose `/vera/v1/orbis/sign`: [`sign`]
mints a short-lived bearer (see [`trust_bearer`], signed by the same
`InMemoryEd25519Signer` [`grant`] gave ACP `signer` access to) just to
authenticate to Trust, and Trust resolves that bearer's `iss` as the actor
and mints the relay JWT the node's ACP check actually sees — via
`internal/orbis/client.go`'s `Client.authorize`, the same mechanism the
legacy (non-native) gateway profile's `StartOrbisSign` has always used.
This needs the live ring's own `trusted_auth_relay_dids` to list this
gateway's Ed25519 relay DID (`trust-api orbis relay-did` prints it;
`orbis-dev-cluster --with-trust` sets this automatically for its own local
ring) — without it, the node rejects the relay-minted token outright.

## Revocation: two levers, not one

`/api/revoke` and `/api/defra/revoke` both exist, and they do *not* do the
same thing:

- **`/api/revoke`** (Orbis side) deletes the `signer` tuple on the
  `KeyDerivation`'s ACP object. It only blocks *future* signing — a JWT
  already minted before the revoke is a self-contained bearer token with no
  further Orbis round trip, so it keeps working, unaffected, until its
  `exp`.
- **`/api/defra/revoke`** (defra side) deletes the `reader` tuple on the
  shared `Account` object. Defra re-evaluates this tuple store on *every*
  read, so this is what actually revokes an already-issued, still-unexpired
  JWT in real time.

If you only care about stopping someone from getting *new* tokens, the
Orbis-side revoke is enough. If you care about cutting off access *right
now*, including tokens already handed out, you need the defra-side revoke —
that's the one with real teeth, and it's why this demo provisions ACP on
defra at all instead of only relying on Orbis's own grant/revoke.

## The mechanism

A `KeyDerivation` is not just an ACP label — it produces a cryptographically
distinct public key, `effective_pk = derive_sign_scalar(name, metadata) *
ring_pk`, and every signature against that `derivation_id` verifies against
`effective_pk`, never the ring's raw key (see
`crates/crypto/src/bls12_381/sign.rs`'s `ThresholdSigner::{encode_metadata,
derive_public_key}`). "Create a key derivation" computes this independently
(the same three calls `orbis_sdk::post_key_derivation` makes for the Cosmos
backend, reimplemented here since that function's chain-write half is
Cosmos-specific) and encodes it as an ordinary `did:key:` — multicodec
`0xea`, matching defradb.rs's own `crypto::create_did_key` byte-for-byte.
"Sign" then asks the ring for a BLS signature over the token's own
`header.payload` under that exact derivation — the result *is* the token's
signature, `alg: "BLS_AUG_V1"`.

## Testing the token against a real defradb node

```sh
JWT=<paste the jwt from the Sign step>
curl -H "Authorization: Bearer $JWT" -H "Host: 127.0.0.1:9181" \
  http://127.0.0.1:9181/api/v0/collections
```

The `--audience` flag (default `127.0.0.1:9181`) must match whatever `Host`
the real request carries — defra checks `aud` against it exactly, per
`identity::verify_auth_token`.
