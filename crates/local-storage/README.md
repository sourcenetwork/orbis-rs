# Local storage crate

Encrypted local key-value storage for persisting node secrets (ring shares, indexes, keys). Two pluggable backends share the same crypto and [`LocalStorage`](src/trait.rs) API.

## Backends (features)

| Feature | Default | Type alias | Persistence |
|---------|---------|------------|-------------|
| `redb` | **yes** | `LocalStorageImpl` = [`RedbStorage`](src/redb/mod.rs) | Embedded [`redb`](https://crates.io/crates/redb) database at `db_path` |
| `memory` | no | `LocalStorageImpl` = [`MemoryStorage`](src/memory/mod.rs) | In-memory `HashMap` (tests / ephemeral) |

**`redb` and `memory` are mutually exclusive.** Use `--no-default-features --features memory` to build the in-memory backend only.

## `LocalStorage` trait

See [`src/trait.rs`](src/trait.rs) for the full definition. Summary:

- **`name() -> String`** — Backend identifier (e.g. `"local-storage/redb"`).
- **`new(password: String, db_path: String) -> Result<Self>`** — `password` is required. `db_path` is the database file path for **`redb`**; **`memory`** ignores it but the parameter is still required for a uniform API.
- **`get` / `set` / `delete` / `contains`** — Plain bytes at rest (no extra encryption layer from these helpers).
- **`get_encrypted` / `set_encrypted`** — Both backends encrypt with AES-256-GCM under a key derived from **`password`**, and decrypted plaintext is returned in **`Zeroizing`**. On **`redb`**, the slot key is bound into the AEAD additional data, so a ciphertext only decrypts in the slot it was written to. **`memory`** encrypts with empty additional data and does not bind a ciphertext to its slot.

Return types match the code: **`get_encrypted`** returns **`Result<Option<Zeroizing<Vec<u8>>>>`**; **`set_encrypted`** takes **`Zeroizing<Vec<u8>>`**.

### Password behavior

Argon2id derives the key from the password and a stored salt. **`redb`** persists the salt, the KDF parameters, and a key commitment; opening an existing database with the wrong password fails instead of re-keying. **`memory`** keeps the salt only in RAM, so encrypted values do not survive process restart.

## `LocalStorageKeys`

```rust
pub enum LocalStorageKeys {
    /// Encrypted `RingShareBundle` for one ring, keyed by `aggregate_pk.to_string()`.
    RingKey(String),
    /// Encrypted PET checking-key bundle for one ring, keyed by `ring_id`.
    PetRingKey(String),
    /// JSON `Vec<RingIndexEntry>`: local key + bulletin `post_id` for `RingPayload`.
    RingIndex,
    NodeSecretKey,
    NodeSigningKey,
    /// Retired public polynomials for report verification. Not encrypted.
    RingPolyHistory(String),
    /// Encrypted reshare bundle staged until bulletin confirmation.
    PendingReshareBundle(String),
    /// Same, for the PET checking key, keyed by `ring_id`.
    PendingResharePetBundle(String),
    /// Caller-namespaced secret. The namespace is bound into the slot key and AEAD AAD.
    NamespacedSecret(EncryptedStorageKey),
}
```

## Usage

### `LocalStorageImpl` (default: Redb)

```rust
use local_storage::LocalStorageImpl;
use local_storage::r#trait::{LocalStorage, LocalStorageKeys};
use zeroize::Zeroizing;

let storage = LocalStorageImpl::new(
    "my-secret-password".to_string(),
    "/path/to/orbis.db".to_string(),
)?;

let secret_share = Zeroizing::new(vec![/* ... */]);
storage.set_encrypted(LocalStorageKeys::RingKey("aggregate_pk_hex".into()), secret_share)?;

let decrypted = storage.get_encrypted(LocalStorageKeys::RingKey("aggregate_pk_hex".into()))?;
```

Unencrypted keys (e.g. index blobs) use **`get`** / **`set`** as plain **`Vec<u8>`**.

## Crypto details ([`src/common.rs`](src/common.rs))

- **KDF**: **Argon2id** (`hash_password_into` into a 32-byte key). A new database records its parameters. Production defaults are 256 MiB (`m_cost` 262144 KiB), 3 passes, 1 lane, version `0x13`. Unit tests use a weak default. `ORBIS_LOCAL_STORAGE_KDF_M_COST_KIB` and `ORBIS_LOCAL_STORAGE_KDF_T_COST` override the defaults for a *new* database only; reopening uses the stored parameters.
- **AEAD**: **AES-256-GCM**. Layout is a 12-byte random nonce, then ciphertext and tag. **`redb`** authenticates the slot key as additional data and does not store that key with the ciphertext. **`memory`** passes empty additional data.
- **Nonces**: **`OsRng`** / **`rand_core`** for nonce and salt.

## Security notes

1. **Zeroizing**: Derived keys and decrypted plaintext use **`zeroize`** where applicable so sensitive bytes are cleared when dropped.
2. **Authentication**: GCM provides confidentiality and integrity for **`get_encrypted`** / **`set_encrypted`** payloads.
3. **Password required**: There is no passwordless key mode. A **`memory`** backend still loses its salt, and therefore its encrypted values, when the process exits.

## Dependencies (high level)

- **`aes-gcm`**, **`argon2`**, **`rand`**, **`rand_core`**, **`zeroize`**, **`serde`**, **`thiserror`**
- **`redb`**, **`bincode`** — disk backend and key serialization
- **`memory`** backend adds no extra deps beyond the shared stack
