# Orbis integrations

Reusable Rust libraries connecting external authentication methods to Orbis
operations. These crates belong to the root Orbis Cargo workspace.

| Directory | Package | Status | Responsibility |
| --- | --- | --- | --- |
| `core/` | `orbis-integration-core` | Implemented | `SignOperation`, `PreOperation`, and `StoreSecretOperation`: the canonical bytes authentication evidence must commit to |
| `webauthn/` | `orbis-webauthn` | Implemented | WebAuthn assertion verification for passkeys and FIDO2 security keys |
| `email/` | `orbis-email` | Implemented | Request-bound email challenges and DKIM evidence verification |

ZK ticket authorization's crates (`orbis-zk-ticket-core`, `orbis-zk-groth16`,
`orbis-zk-ticket-poseidon`, `orbis-zk-ticket-wasm`) live at `crates/zk-ticket/`,
not under this directory — see `docs/zk-ticket-authorization.md`.

## Integration boundaries

- Applications obtain authentication evidence bound to an exact Orbis operation.
- Every participating node must receive and independently verify the original
  evidence. A coordinator's authentication result is not a substitute for it.
- ACP evaluates permission for the authenticated actor; the configured Orbis
  threshold governs the cryptographic operation.
- Passkeys and FIDO2 YubiKeys share the WebAuthn integration. PIV, OpenPGP, and
  OTP uses of a YubiKey are separate possible integrations.
- Email delivery and reply capture stay in the example app. DKIM verification
  itself is in `orbis-email`. With email evidence enabled and no
  `--email-dkim-keys-file`, the node resolves keys through `LiveDnssecCache`,
  which validates DNSSEC and rejects a DKIM record that is not `Proof::Secure`.
  A pinned key file skips that live lookup. `verify_email_message` is a
  separate API: it uses `MessageAuthenticator`'s own resolver and does not
  validate DNSSEC. See [`email/README.md`](email/README.md).
- Nodes verify the original evidence themselves. An application dependency
  alone does not turn those checks on: the node must be started with the
  matching WebAuthn or email flags.

`orbis-webauthn` depends on `webauthn-rs-core` for the underlying COSE/ECDSA
primitives (see its own README for why it doesn't use that crate's
higher-level ceremony API). `orbis-integration-core` stays dependency-free —
pure data and a canonical encoding, independent of HTTP frameworks,
databases, mail delivery, and node startup.

Application routing, browser assets, policy setup, and local ring configuration
live with the [reference examples](../../bin/example-integrations/README.md).

## Development

From the repository root:

```sh
cargo check -p orbis-integration-core -p orbis-webauthn -p orbis-email --all-targets
cargo fmt -p orbis-integration-core -p orbis-webauthn -p orbis-email -- --check
```

The passkey and email examples exercise WebAuthn and DKIM against a live node.
The YubiKey example is still a scaffold on top of the same WebAuthn library.
