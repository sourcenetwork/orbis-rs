# Integration examples

Small reference applications demonstrating user-facing Orbis integrations.
The application binaries and [`orbis-dev-cluster`](dev/README.md) are members
of the root Cargo workspace.

| Directory / package | Status | Intended experience |
| --- | --- | --- |
| [passkey-sign](passkey-sign/README.md) | Implemented | Register a passkey, then either approve a message or decrypt a PRE document — no JWT, no password |
| [yubikey-sign](yubikey-sign/README.md) | Scaffold only | Use a FIDO2 YubiKey with the same WebAuthn integration |
| [email-decrypt](email-decrypt/README.md) | Implemented | Reply to a challenge email from your mailbox, then either sign or decrypt — no password, no passkey |
| [defra-orbis-jwt](defra-orbis-jwt/README.md) | Implemented | Create a key derivation, sign a JWT with it, grant/revoke who may do that via a separate master key — then present it to a real, auto-provisioned defradb node and watch it verify and enforce access itself, no Orbis round trip per request |
| [dev](dev/README.md) (`orbis-dev-cluster`) | Implemented | Local Docker native-Vera ring the examples share |

Each example owns its Rust application in `src/`, browser assets in `web/`, and
ACP setup in `policies/`. YubiKey's `src/`, `web/`, and `policies/` are still
placeholders. The other examples ship working apps and policy notes. Shared
local ring configuration is [`orbis-dev-cluster`](dev/README.md).

Reusable protocol code belongs in
[`crates/integrations/`](../../crates/integrations/README.md).

## Development

Run these commands from the repository root:

```sh
cargo check -p passkey-sign -p yubikey-sign -p email-decrypt -p defra-orbis-jwt -p orbis-dev-cluster --all-targets
cargo fmt -p passkey-sign -p yubikey-sign -p email-decrypt -p defra-orbis-jwt -p orbis-dev-cluster -- --check
cargo run -p orbis-dev-cluster -- up
cargo run -p passkey-sign
cargo run -p yubikey-sign
cargo run -p email-decrypt
cargo run -p defra-orbis-jwt
```

The examples share the root workspace dependencies, lockfile, and Rust toolchain.
Start the dev cluster, then the passkey example, then the email flow. The
YubiKey binary still only prints its scaffold status and exits.
