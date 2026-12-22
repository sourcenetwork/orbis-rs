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
| [zk-ticket-jwt](zk-ticket-jwt/README.md) | Implemented (Sign + PRE) | The same defra-verified-JWT scenario as `defra-orbis-jwt`, but authorized by a single-use, anonymous ZK ticket instead of a plain Orbis-signed JWT — no ACP grant/revoke, no agent identity; issuance and redemption both run as real cryptography in your browser via `crates/zk-ticket/wasm` and snarkjs. Also demonstrates a second, self-contained PRE flow (encrypt a secret, issue a ticket, redeem for the decrypted plaintext — no defradb involved) |
| [dev](dev/README.md) (`orbis-dev-cluster`) | Implemented | Local Docker native-Vera ring the examples share |
| [trust](trust/README.md) | Implemented | Not an app — a `docker-compose` setup standing up a real trust-api native gateway in front of a *live* (not local-dev-cluster) Vera ring/Orbis node, so `zk-ticket-jwt`/`passkey-sign`/`email-decrypt`/`defra-orbis-jwt` can route their Sign/PRE redemption through `--trust-endpoint` instead of a direct node endpoint |

`zk-ticket-jwt`, `passkey-sign`, `email-decrypt`, and `defra-orbis-jwt` each
accept an optional `--trust-endpoint` for this. The first three carry a
WebAuthn/email/ticket assertion in the request itself, so Trust's native
Sign/PRE passthrough forwards them unmodified. `defra-orbis-jwt` instead
calls Trust's existing, general-purpose `/vera/v1/orbis/sign`: it
authenticates to Trust with a short-lived bearer and Trust mints the relay
JWT the node checks ACP against, the same mechanism the legacy (non-native)
gateway profile's `StartOrbisSign` has always used — no extra configuration
beyond the Orbis endpoint Trust already needs; see
[`trust/README.md`](trust/README.md) for the full picture.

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
```

`cargo run -p orbis-dev-cluster -- up` stays in the foreground until Ctrl-C and tears the cluster down when it exits. Run the examples in another terminal, using the commands `up` prints once the cluster is ready. Those commands include that run's node endpoint and chain id, which are assigned at startup:

```sh
cargo run -p passkey-sign -- --orbis-endpoint <node0 endpoint printed by up> --chain-id <chain id printed by up>
cargo run -p email-decrypt -- --orbis-endpoint <node0 endpoint printed by up> --chain-id <chain id printed by up>
```

`up` also prints the `defra-orbis-jwt` and `grant` commands. The YubiKey binary still only prints its scaffold status and exits. The examples share the root workspace dependencies, lockfile, and Rust toolchain.
