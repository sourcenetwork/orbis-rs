# Integration examples

Small reference applications demonstrating user-facing Orbis integrations.
All binaries are members of the root Cargo workspace.

| Directory / package | Status | Intended experience |
| --- | --- | --- |
| [passkey-sign](passkey-sign/README.md) | Implemented | Register a passkey, approve a message, receive and verify an Orbis threshold signature — no JWT, no password |
| [yubikey-sign](yubikey-sign/README.md) | Scaffold only | Use a FIDO2 YubiKey with the same WebAuthn integration |
| [email-decrypt](email-decrypt/README.md) | Scaffold only | Share an encrypted document by email and decrypt locally after threshold PRE |
| [defra-orbis-jwt](defra-orbis-jwt/README.md) | Implemented | Create a key derivation, sign a JWT with it, grant/revoke who may do that via a separate master key — then present it to a real, auto-provisioned defradb node (spawned as a child process) and watch it verify and enforce access itself, no Orbis round trip per request |
| [zk-ticket-jwt](zk-ticket-jwt/README.md) | Implemented (Sign + PRE) | The same defra-verified-JWT scenario as `defra-orbis-jwt`, but authorized by a single-use, anonymous ZK ticket instead of a plain Orbis-signed JWT — no ACP grant/revoke, no agent identity; issuance and redemption both run as real cryptography in your browser via `crates/zk-ticket/wasm` and snarkjs. Also demonstrates a second, self-contained PRE flow (encrypt a secret, issue a ticket, redeem for the decrypted plaintext — no defradb involved) |

Each example owns its Rust application in `src/`, browser assets in `web/`, and
ACP setup in `policies/`. Shared local ring configuration belongs in
[`dev/`](dev/README.md). These supporting directories currently contain planning
notes only.

Reusable protocol code belongs in
[`crates/integrations/`](../../crates/integrations/README.md).

## Development

Run these commands from the repository root:

```sh
cargo check -p passkey-sign -p yubikey-sign -p email-decrypt -p defra-orbis-jwt -p zk-ticket-jwt --all-targets
cargo fmt -p passkey-sign -p yubikey-sign -p email-decrypt -p defra-orbis-jwt -p zk-ticket-jwt -- --check
cargo run -p passkey-sign
cargo run -p yubikey-sign
cargo run -p email-decrypt
cargo run -p defra-orbis-jwt
cargo run -p zk-ticket-jwt
```

The examples share the root workspace dependencies, lockfile, and Rust toolchain.
Start with the passkey example, then the FIDO2 YubiKey variation and email flow.
