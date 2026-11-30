# Integration examples

Small reference applications demonstrating user-facing Orbis integrations.
All three binaries are members of the root Cargo workspace.

| Directory / package | Status | Intended experience |
| --- | --- | --- |
| [passkey-sign](passkey-sign/README.md) | Implemented | Register a passkey, approve a message, receive and verify an Orbis threshold signature — no JWT, no password |
| [yubikey-sign](yubikey-sign/README.md) | Scaffold only | Use a FIDO2 YubiKey with the same WebAuthn integration |
| [email-decrypt](email-decrypt/README.md) | Scaffold only | Share an encrypted document by email and decrypt locally after threshold PRE |
| [defra-orbis-jwt](defra-orbis-jwt/README.md) | Implemented | Create a key derivation, sign a JWT with it, grant/revoke who may do that via a separate master key — then present it to a real, auto-provisioned defradb node (spawned as a child process) and watch it verify and enforce access itself, no Orbis round trip per request |

Each example owns its Rust application in `src/`, browser assets in `web/`, and
ACP setup in `policies/`. Shared local ring configuration belongs in
[`dev/`](dev/README.md). These supporting directories currently contain planning
notes only.

Reusable protocol code belongs in
[`crates/integrations/`](../../crates/integrations/README.md).

## Development

Run these commands from the repository root:

```sh
cargo check -p passkey-sign -p yubikey-sign -p email-decrypt --all-targets
cargo fmt -p passkey-sign -p yubikey-sign -p email-decrypt -- --check
cargo run -p passkey-sign
cargo run -p yubikey-sign
cargo run -p email-decrypt
```

`defra-orbis-jwt` is **not** a member of this workspace, so it's not in the
commands above — it depends on a sibling `defradb.rs` checkout at a fixed
local path (see its own `Cargo.toml`), which would break `cargo metadata`
for the whole workspace (including `orbis-dev-cluster -- up`'s own Docker
image builds) if it were. It has its own `[workspace]`/`Cargo.lock` and is
built by `cd`-ing into its own directory — see
[`defra-orbis-jwt/README.md`](defra-orbis-jwt/README.md).

The examples share the root workspace dependencies, lockfile, and Rust toolchain.
Start with the passkey example, then the FIDO2 YubiKey variation and email flow.
