/* tslint:disable */
/* eslint-disable */

/**
 * Bob's redemption step: signs this exact request with `t` (the live
 * `message`'s digest included — see
 * `GrantAuthorizationStatement::signing_payload`'s own doc comment for why)
 * and returns the complete, wire-ready ticket assertion to attach to a
 * `StartSignRequest`. Thin wrapper over [`ZkTicket::redeem`] — the same
 * function `orbis-sdk`'s native `submit_sign_with_ticket` (0.10) calls, so
 * browser and native callers sign identically.
 */
export function build_redemption(ticket_json: string, message_hex: string, derivation_id: string): string;

/**
 * Alice's one-time setup for a target she owns: generates a fresh,
 * high-entropy owner secret `K` (sampled as a wide reduction — 48 random
 * bytes, far more than the ~255-bit field modulus needs for negligible
 * bias — then folded into a field element, since this strawman's `K` is a
 * bare field element, not bytes hashed down to one; see
 * `crates/zk-ticket/circuits/README.md`'s "Private witness" note) and
 * computes the commitment `C = Poseidon(DOMAIN, scope, K)` she registers
 * via `set_zk_ticket_auth`. `account_scope` must be the exact string a
 * future grant's target will use (the target's own
 * `object_id`/`derivation_id`) — a mismatch here makes every future
 * redemption against that target fail closed.
 *
 * Returns `{"owner_secret_hex", "owner_secret_commitment_hex"}`. `K` is
 * Alice's alone: this function never sends it anywhere, and the caller
 * must store it as carefully as any other high-value secret — anyone who
 * obtains it can forge grants against every target sharing this scope.
 */
export function configure(account_scope: string): string;

/**
 * PRE's counterpart to [`finish_sign_ticket`] — identical, parameterized
 * only by [`PreTicketRestrictions`] instead of [`SignTicketRestrictions`].
 */
export function finish_pre_ticket(pending_ticket_json: string, proof_json: string): string;

/**
 * Alice's grant-issuance step, part two: folds the proof snarkjs produced
 * from [`issue_sign_ticket_request`]'s `witness_input` back into that
 * call's `pending_ticket`, producing the complete ticket she hands Bob out
 * of band — everything [`build_redemption`] needs.
 *
 * `proof_json` is passed through byte-for-byte (parsed only enough to
 * re-embed it, never interpreted) — it must be exactly the `proof` object
 * `snarkjs.groth16.fullProve` returned, since that same JSON is what every
 * Orbis node later parses as `ZkProof`.
 */
export function finish_sign_ticket(pending_ticket_json: string, proof_json: string): string;

/**
 * PRE's counterpart to [`issue_sign_ticket_request`] — identical in every
 * respect except which [`ZkTicketOperation`] variant and restrictions
 * type it builds: the circuit's grant-binding relation has no notion of
 * Sign vs. PRE at all, only the grant hash it's computed over (confirmed
 * against `bin/orbis-node/src/tests/e2e/zk_ticket_pre_scenario.rs`'s own
 * native `issue_ticket` test helper, which independently computes the
 * identical statement/commitment/auth-tag this way — this function is
 * that same, already-proven logic, exposed for real rather than
 * duplicated test-local). PRE's own two-phase redemption shape (an
 * ephemeral reader keypair, unrelated to the ticket itself) stays
 * backend-mediated — see this crate's own module doc comment and
 * `orbis_sdk::OrbisClient::submit_pre_with_ticket` — so there is no
 * PRE-shaped [`build_redemption`] here.
 *
 * Returns `{"witness_input": {...}, "pending_ticket": {...}}`, same shape
 * as [`issue_sign_ticket_request`]'s own.
 */
export function issue_pre_ticket_request(params_json: string): string;

/**
 * Alice's grant-issuance step, part one: builds the complete
 * [`GrantAuthorizationStatement`] for one Sign grant, generates the fresh
 * ticket key pair `(t, T)` she'll hand to Bob, and computes every public
 * input the circuit needs — everything *except* the proof itself, which
 * the caller must separately obtain from snarkjs
 * (`snarkjs.groth16.fullProve(witness_input, ...)`, using the returned
 * `witness_input` verbatim as its first argument) and then pass to
 * [`finish_sign_ticket`].
 *
 * Returns `{"witness_input": {...}, "pending_ticket": {...}}`.
 * `pending_ticket` is a complete ticket minus its proof — pass it,
 * unmodified, to [`finish_sign_ticket`] along with snarkjs' resulting
 * `proof.json`.
 */
export function issue_sign_ticket_request(params_json: string): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly build_redemption: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly configure: (a: number, b: number) => [number, number, number, number];
    readonly finish_pre_ticket: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly finish_sign_ticket: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly issue_pre_ticket_request: (a: number, b: number) => [number, number, number, number];
    readonly issue_sign_ticket_request: (a: number, b: number) => [number, number, number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
