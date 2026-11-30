# ACP setup

Two completely separate ACP layers are in play, on two separate systems,
and this app's whole point is keeping them separate: **Orbis's own ACP**
decides who may mint a JWT for a given derivation; **defra's own ACP**
decides what that JWT can actually do once presented. Granting or
revoking one has no effect on the other.

## Orbis side: no separate setup needed

This app reuses the exact `key`/`signer`/`sign` resource/relation/
permission `orbis-dev-cluster -- up` already seeds in its combined dev
policy (see [`../../dev/src/native_admin.rs`](../../dev/src/main.rs)'s
`COMBINED_POLICY_YAML`). Those three names are hardcoded in this app's own
`src/main.rs` (`RESOURCE`/`PERMISSION`/`RELATION`) — not configurable,
since anything else has no matching rule in that policy and would always
deny.

## defra side: this app provisions its own policy on every start

Unlike the Orbis side, there's no shared dev cluster to reuse here — this
app spawns its own defradb node (a fresh temp data directory every run) and
provisions a small DAC policy itself, via `src/provision.rs`: an `Account`
resource and a `Note` resource, with `Note`'s `read` permission expressed
as `reader + parent->read` — defradb.rs's own Zanzibar `TupleToUserset`
pattern (see its `docs/book/src/acp/zanzibar.md`, the filesystem example).
One `Account` document and one `Note` document (linked via a `parent`
relationship to that `Account`) get created at startup. Granting `reader`
once on the `Account` object — not on the `Note` — is what makes "grant an
agent access to everything, revoke it in one shot" actually one shot: every
`Note` whose `parent` points at that `Account` inherits the grant, with no
per-document relationship needed.

## Grant / revoke now happen in-app, not a separate terminal

Every other example in this directory documents running
`orbis-dev-cluster -- grant`/`revoke` from a second terminal. This app does
the equivalent in-process instead, via `orbis_dev_cluster::native_admin`
(now a reusable library, not duplicated logic): the "Grant"/"Revoke"
buttons in the browser UI call this app's own `/api/grant`/`/api/revoke`
endpoints, which derive the same fixed admin keys
(`native_admin::derive_admin_keys`) and make the identical
`native_set_relationship`/`native_delete_relationship` calls
`orbis-dev-cluster -- grant`/`revoke` would.

**This admin identity is the "master key"** referenced throughout this
app's UI — a fixed, reproducible devnet keypair (see
`native_admin.rs`'s own doc comment for exactly how and why it's safe to
reproduce outside a test), never the agent identity doing the signing. It
is deliberately never exposed through this app's API or UI beyond the
operations it performs.

## Creating a derivation also needs the master key

"Create derivation" registers a new `KeyDerivation` object on the ring
(`native_admin::register_key_derivation` + `register_object`) — also a
chain-admin operation, using the same master key. The agent identity that
will later sign with that derivation plays no part in creating it.

## The defra owner identity is a second, separate master key

"Grant/revoke defra access" (`/api/defra/grant`/`/api/defra/revoke`) uses a
freshly generated, process-local Ed25519 identity (`src/main.rs`'s `owner_identity`)
— the "defra owner" — distinct from both Orbis's chain-admin master key and
any agent identity. It's the one that provisioned the `Account`/`Note`
documents, so it's also the only identity DAC lets manage their
relationships by default (a relation with no explicit `manages` list: "the
owner may always [manage], and nobody else may"). It's regenerated every
run, since the data directory is too — there's never a previous run's
owner to reconcile with.

## Against a real Cosmos deployment

This app only targets `orbis-dev-cluster`'s native/Vera backend — see
`passkey-sign/policies/README.md` for the equivalent `cli-tool` admin
commands against a real Cosmos chain, if you need that instead.
