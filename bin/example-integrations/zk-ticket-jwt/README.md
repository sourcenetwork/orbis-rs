# ZK-ticket-authorized, defra-verified JWT

Sibling to [`defra-orbis-jwt`](../defra-orbis-jwt/README.md) — same end
scenario (mint a JWT, present it to a real spawned defradb node, watch it
verify and enforce access itself) but authorized by a **ZK ticket**
instead of a plain Orbis-signed JWT. See
[`docs/zk-ticket-authorization.md`](../../../docs/zk-ticket-authorization.md)
for the mechanism itself.

A ticket is a single-use, anonymous delegation Alice (a target's owner)
issues entirely offline and hands to Bob out of band. Bob's verified proof,
plus his possession of the ticket's own one-time key, *is* the complete
authorization — no ACP grant/revoke, no persistent agent identity, and no
Orbis round trip until Bob actually redeems it. Compare this app's UI with
`defra-orbis-jwt`'s own: there's no "agent identity" step and no
"grant/revoke signer" step here at all.

## The novel part: real cryptography, in your browser

Both issuance (Alice) and redemption (Bob) run **client-side**, through
`crates/zk-ticket/wasm`'s real, production WASM build — the first real
browser integration of that crate anywhere in this repo. Alice's owner
secret `k` and Bob's ticket key `t` are generated and used entirely in
JavaScript; this app's backend only ever sees their non-secret derivatives
(`k`'s commitment, `t`'s finished, request-bound signature).

Proof generation is also real: issuing a ticket calls
[snarkjs](https://github.com/iden3/snarkjs)'s `groth16.fullProve` in your
browser (loaded from a CDN script tag — see `web/index.html`) against the
committed, throwaway-but-working trusted setup at
[`crates/zk-ticket/circuits/e2e-setup/`](../../../crates/zk-ticket/circuits/e2e-setup/),
served at `/circuit/` by this app's own backend.

## One-time build step this app needs: `wasm-pack`

`crates/zk-ticket/wasm` has never been bundled for a browser before this
app — there's no npm `package.json`, no prior `wasm-pack` invocation
anywhere in this repo. Build it once, from the repo root:

```sh
wasm-pack build --target web --out-dir "$PWD/bin/example-integrations/zk-ticket-jwt/web/pkg" crates/zk-ticket/wasm
```

(`--out-dir` is resolved relative to the *target crate's own* directory,
not your current directory — a bare relative path silently lands under
`crates/zk-ticket/wasm/` instead; use an absolute path, as above.)

(Install `wasm-pack` first if you don't have it —
<https://rustwasm.github.io/wasm-pack/installer/> — or use
`wasm-bindgen-cli` directly against a `cargo build --target
wasm32-unknown-unknown` output if you'd rather not install it.)

`web/pkg/` is **not committed** — it's gitignored
(`bin/example-integrations/.gitignore`), generated locally, same as a
`target/` directory. Re-run the command above after touching
`crates/zk-ticket/wasm`'s own source.

## Layout

- `src/main.rs`: the HTTP↔gRPC bridge (axum) — creating a derivation/
  document and registering ticket auth are chain-admin operations (the
  master key, reused from `orbis-dev-cluster`; storing a document itself
  goes through the real production `StoreSecret` flow instead, since
  that's permissionless by design — see `create_document`'s own doc
  comment); redeeming a Sign ticket is a single raw `StartSign` call
  carrying the browser's already-finished assertion (see `redeem_sign`'s
  own doc comment for why not `orbis_sdk::submit_sign_with_ticket`), while
  redeeming a PRE ticket goes through `orbis_sdk::OrbisClient::
  submit_pre_with_ticket` directly (see `redeem_pre`'s own doc comment for
  why the two differ).
- `src/defra.rs`/`src/provision.rs`: unchanged from `defra-orbis-jwt` —
  defra's own JWT verification doesn't care how Orbis minted the token.
- `web/`: the browser UI, including the ticket issuance/redemption logic
  itself (see `app.js`'s own module doc comment).
- `policies/`: what ACP setup this needs on each side.
- [`../dev/`](../dev/README.md): `orbis-dev-cluster` — spin this up first.

## Run it

Same `defradb.rs` prerequisite as `defra-orbis-jwt` — see that app's own
README.md for building it. Then:

```sh
# Terminal 1, from orbis-rs's root: stand up the cluster, note its printed summary
cargo run -p orbis-dev-cluster -- up

# Terminal 2, once (see above): build the WASM bundle
wasm-pack build --target web --out-dir "$PWD/bin/example-integrations/zk-ticket-jwt/web/pkg" crates/zk-ticket/wasm

# Terminal 2: point this app at the cluster
cargo run -p zk-ticket-jwt -- \
  --orbis-endpoint <node0 endpoint> \
  --rpc-url <chain RPC URL> \
  --policy-id <policy id> \
  --ring-id <ring id> \
  --ring-pk <ring pk> \
  --chain-id <chain id>
```

Then open <http://127.0.0.1:8789> and walk the cycle: create a derivation,
configure ticket auth for it (runs in your browser — watch the commitment
appear, then register it on chain), issue a ticket (runs in your browser —
proving takes a few seconds), redeem it as Bob (runs in your browser — a
real JWT comes back, already verified in-process against defradb.rs's own
code), grant defra-side `reader` access, read the `Note` (success, no
Orbis round trip), then revoke and read again — denied immediately. Try
pinning the ticket's maximum JWT lifetime restriction (a dropdown offers
a couple of examples, but it's a free-text field — leave it blank for no
restriction) to something shorter than the lifetime Bob asks for when
redeeming, to see it rejected.

Further down the page, a second, self-contained PRE flow (no defradb
involved): store a secret, configure and register ticket auth for the
resulting document (same in-browser mechanism, reused unchanged), issue a
PRE ticket, then redeem it — the backend decrypts it via
`orbis_sdk::OrbisClient::submit_pre_with_ticket` and hands back the
plaintext directly.

Optionally, before issuing: step 2b lets Alice run her *own* from-scratch
Groth16 trusted setup, entirely in her browser, instead of reusing this
app's shared default one — click it, then "Register on chain" picks up
her freshly exported verifying key automatically. Nobody else's trust in
this app's own shared ceremony is needed for tickets issued against her
object once she's done this; it's slower than the default (a whole
powers-of-tau + circuit-specific setup runs live), which is exactly why
it's optional rather than the default.

## Running against a live network through Trust

Pass `--trust-endpoint <url>` to route `redeem-sign`/`redeem-pre` through a
real [trust-api](https://github.com/sourcenetwork/trust-api) native
gateway's Sign/PRE passthrough instead of connecting to `--orbis-endpoint`
directly — useful when the browser/this backend has no direct network
path to the node, only to Trust. See
[`../trust/README.md`](../trust/README.md) for what you need to stand one
up and point it at the live ring. `--orbis-endpoint` is unused once
`--trust-endpoint` is set (it keeps its default, so you don't need to pass
it at all in that mode); admin calls — creating a derivation, registering
ticket auth, granting ACP — always go straight through `--rpc-url`'s
`VeraClient`, never through Trust, regardless.

This app mints its own throwaway secp256k1 identity at startup
(`src/trust_bearer.rs`) and self-signs a short-lived bearer JWS to satisfy
Trust's own request auth — no separate credential to provision on Trust's
side for this app specifically. The `require_ticket_and_acp` demo's `bob_jwt` (see
`RedeemSignRequest::bob_jwt`'s own doc comment) is used as that bearer
instead when present, since it's already the shape Trust's own
`forwardSecondIdentity` re-forwards to the node unmodified.

## What this app does *not* demonstrate

- **`config_ref`** (binding a document's ciphertext to the verifier
  config live at its creation time) — not built yet; see the
  implementation plan's own "2.4" note for exactly why it's deferred and
  what's still undecided about it.
- **Pinning a PRE ticket's `allowed_reader_pubkey`** — redemption is
  backend-mediated (`submit_pre_with_ticket` generates Bob's ephemeral
  reader keypair itself), so there's no reader public key for Alice to
  pin against in this demo.
