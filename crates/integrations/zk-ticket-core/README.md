# orbis-zk-ticket-core

Shared, backend-agnostic types for ZK ticket authorization — an
owner-issued, single-use, anonymous delegation ticket, redeemable directly
against Sign or PRE, authenticated by a zero-knowledge proof rather than a
persistent identity. See
[`docs/zk-ticket-authorization.md`](../../../docs/zk-ticket-authorization.md)
for the full design.

Unlike `orbis-webauthn`/`orbis-email`, a ticket has no reusable identity
behind it: Alice (the owner) proves knowledge of her own secret `K` once,
offline, to authorize one exact grant ([`GrantAuthorizationStatement`]);
Bob (the recipient, unknown to Alice at issuance time) later proves
possession of the matching ticket key pair to redeem it, exactly once.

This crate knows nothing about any specific proof system, curve, or
Arkworks type — [`ZkGrantVerifier`] is the seam a concrete backend
implements. The first implementation, `Groth16Bls12381Verifier`, lives in
the separate `orbis-zk-groth16` crate, which depends on `ark-groth16`
0.6.x — a different major version than this workspace's existing
`ark-bls12-381` 0.4.x dependency (`crates/crypto`), confirmed incompatible
by a feasibility spike. Keeping Arkworks types out of this crate entirely
is what lets that version split exist without leaking into anything that
builds a grant, resolves registered configuration, or spends a ticket.

## Development

From the repository root:

```sh
cargo check -p orbis-zk-ticket-core --all-targets
cargo fmt -p orbis-zk-ticket-core -- --check
cargo test -p orbis-zk-ticket-core
```
