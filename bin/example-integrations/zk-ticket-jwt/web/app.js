// Browser-side half of the zk-ticket-jwt reference app.
//
// Unlike defra-orbis-jwt's own app.js, ticket issuance *and* redemption
// both run right here, in this page -- real cryptography, not a demo
// shortcut: `init()`/`configure`/`issue_sign_ticket_request`/
// `finish_sign_ticket`/`build_redemption` are crates/zk-ticket/wasm's own
// production WASM build (see this app's README.md for the one-time
// `wasm-pack` build step that produces /pkg/orbis_zk_ticket_wasm.js), and
// `snarkjs.groth16.fullProve` (loaded from a CDN script tag in
// index.html) runs the real Groth16 prover against the committed circuit
// artifacts served at /circuit/. Alice's owner secret `k` and Bob's
// ticket key `t` never leave this page -- only non-secret derivatives
// (a commitment, a finished signature) ever reach this app's own HTTP
// bridge (see src/main.rs). Alice can optionally run her own Groth16
// trusted setup too (step 2b, also via snarkjs, also entirely in this
// page) instead of issuing against this app's shared default one -- see
// runOwnTrustedSetup below; her resulting proving key never leaves this
// page either.

import init, {
  configure,
  issue_sign_ticket_request,
  finish_sign_ticket,
  build_redemption,
  issue_pre_ticket_request,
  finish_pre_ticket,
} from "/pkg/orbis_zk_ticket_wasm.js";

await init();

const configResult = document.getElementById("config-result");
const derivationNameInput = document.getElementById("derivation-name");
const createDerivationButton = document.getElementById("create-derivation");
const createDerivationResult = document.getElementById("create-derivation-result");
const ticketDerivationSelect = document.getElementById("ticket-derivation");
const configureTicketButton = document.getElementById("configure-ticket");
const registerTicketButton = document.getElementById("register-ticket");
const configureTicketResult = document.getElementById("configure-ticket-result");
const requireAcpCheckbox = document.getElementById("require-acp");
const grantBobSignButton = document.getElementById("grant-bob-sign");
const grantBobSignResult = document.getElementById("grant-bob-sign-result");
const runOwnSetupButton = document.getElementById("run-own-setup");
const ownSetupResult = document.getElementById("own-setup-result");
const ticketMaxLifetimeInput = document.getElementById("ticket-max-lifetime");
const issueTicketButton = document.getElementById("issue-ticket");
const issueTicketResult = document.getElementById("issue-ticket-result");
const redeemTicketJsonInput = document.getElementById("redeem-ticket-json");
const redeemDerivationSelect = document.getElementById("redeem-derivation");
const redeemAudInput = document.getElementById("redeem-aud");
const redeemLifetimeInput = document.getElementById("redeem-lifetime");
const redeemTicketButton = document.getElementById("redeem-ticket");
const redeemTicketResult = document.getElementById("redeem-ticket-result");
const verifyJwtInput = document.getElementById("verify-jwt");
const verifyButton = document.getElementById("verify");
const verifyResult = document.getElementById("verify-result");
const defraRelationshipDerivationSelect = document.getElementById("defra-relationship-derivation");
const defraGrantButton = document.getElementById("defra-grant");
const defraRevokeButton = document.getElementById("defra-revoke");
const defraRelationshipResult = document.getElementById("defra-relationship-result");
const defraReadJwtInput = document.getElementById("defra-read-jwt");
const defraReadButton = document.getElementById("defra-read");
const defraReadResult = document.getElementById("defra-read-result");
const documentNameInput = document.getElementById("document-name");
const documentSecretInput = document.getElementById("document-secret");
const createDocumentButton = document.getElementById("create-document");
const createDocumentResult = document.getElementById("create-document-result");
const ticketDocumentSelect = document.getElementById("ticket-document");
const configureDocumentTicketButton = document.getElementById("configure-document-ticket");
const registerDocumentTicketButton = document.getElementById("register-document-ticket");
const configureDocumentTicketResult = document.getElementById("configure-document-ticket-result");
const requireAcpPreCheckbox = document.getElementById("require-acp-pre");
const grantBobPreButton = document.getElementById("grant-bob-pre");
const grantBobPreResult = document.getElementById("grant-bob-pre-result");
const issuePreTicketButton = document.getElementById("issue-pre-ticket");
const issuePreTicketResult = document.getElementById("issue-pre-ticket-result");
const redeemPreTicketJsonInput = document.getElementById("redeem-pre-ticket-json");
const redeemPreObjectSelect = document.getElementById("redeem-pre-object");
const redeemPreButton = document.getElementById("redeem-pre");
const redeemPreResult = document.getElementById("redeem-pre-result");

// Alice's owner secrets, held only in this page's memory, keyed by
// derivation_id -- never sent anywhere. Lost on reload, same as any real
// owner would need to back `k` up themselves rather than rely on this
// demo page to remember it.
const ownerSecrets = new Map();
// PRE's own counterpart, keyed by object_id instead of derivation_id --
// same "never sent anywhere" rule.
const documentOwnerSecrets = new Map();
let cachedConfig = null;
let cachedDerivations = [];
let cachedDocuments = [];

// Alice's own from-scratch trusted setups (step 2b), keyed by
// derivation_id -- an alternative to issuing against this app's shared
// default setup. `zkey` is an in-memory snarkjs "file" object (never
// written to disk -- see runOwnTrustedSetup's own comment on why this
// has to be a `{ type: "mem" }` object, not a plain string);
// `verifyingKey` is the exported, non-secret verifying key JSON object
// that gets registered on chain instead of the default one when present.
const ownSetups = new Map();

// The circuit's real r1cs reports 1,960 constraints + 4 public inputs
// (confirmed by parsing crates/zk-ticket/circuits/e2e-setup/grant_binding.r1cs's
// own header directly), which needs power >= 11 exactly
// (snarkjs's own cirPower check: floor(log2(1964)) + 1 == 11) -- 12 here
// for a little headroom, still small/fast for an in-browser demo, well
// below the shared default setup's own production-margin 2^15.
const SETUP_POWER = 12;

async function postJson(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || `${path} failed with ${response.status}`);
  }
  return data;
}

function showResult(element, text, isError) {
  element.textContent = text;
  element.classList.toggle("error", Boolean(isError));
}

function toHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function fromHex(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return bytes;
}

function base64UrlEncode(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// --- require_acp: Bob's own, second, real identity -- entirely separate
// from the ticket machinery above. A require_acp=true object demands
// both the ticket (still anonymous, still proves Alice's delegation) AND
// this: a self-signed JWT for a real did:key identity, independently
// granted ACP access (see "Grant Bob ACP access" below) -- never the
// ticket's own `zk-ticket:{hex}` pseudonym, which orbis-node's own ACP
// can never resolve (see docs/zk-ticket-authorization.md). Minted and
// signed entirely in this page via WebCrypto's Ed25519 support -- Bob's
// private key never leaves this page either, same rule as every other
// secret in this demo.

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// Plain base58btc (no leading-zero run-length tricks needed -- the input
// here is always a fixed-length, non-zero-leading multicodec+pubkey
// buffer): repeated divide-by-58 over a big integer built from the input
// bytes, matching exactly what `bs58::encode` (used server-side by every
// `did:key` this app's own backend mints, e.g. `jwt_builder.rs`) produces.
function base58btcEncode(bytes) {
  let value = 0n;
  for (const byte of bytes) value = value * 256n + BigInt(byte);
  let out = "";
  while (value > 0n) {
    const remainder = value % 58n;
    value = value / 58n;
    out = BASE58_ALPHABET[Number(remainder)] + out;
  }
  return out || BASE58_ALPHABET[0];
}

// This page's one Bob identity, generated lazily and cached for the rest
// of the page's lifetime -- same "lost on reload" rule as `ownerSecrets`.
let bobIdentity = null;

async function getBobIdentity() {
  if (bobIdentity) return bobIdentity;
  const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPublicKey = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  // Ed25519 multicodec prefix (0xed, 0x01) -- exactly `did_key.rs`'s and
  // `jwt_builder.rs`'s own `[0xed, 0x01]` prefix, confirmed by reading
  // both directly.
  const prefixed = new Uint8Array(2 + rawPublicKey.length);
  prefixed[0] = 0xed;
  prefixed[1] = 0x01;
  prefixed.set(rawPublicKey, 2);
  const did = `did:key:z${base58btcEncode(prefixed)}`;
  bobIdentity = { keyPair, did };
  return bobIdentity;
}

// Builds and signs a complete `authn::BearerToken<T>`-shaped JWT for
// Bob's own identity -- `endpointClaims` is just `T`'s own fields
// (`derivation_id`/`message_sha256` for Sign, `rdr_pk`/`object_id`/
// `derivation`/`salt` for PRE); `iss`/`iat`/`exp`/`jti` are filled in here
// exactly like `jwt_builder.rs::build_token` fills them in server-side.
// EdDSA over the raw JWS signing input, via WebCrypto -- no JWT library
// needed for just this.
async function signBobIdentityJwt(endpointClaims, lifetimeSecs = 3600) {
  const identity = await getBobIdentity();
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: identity.did,
    iat: now,
    exp: now + lifetimeSecs,
    jti: toHex(crypto.getRandomValues(new Uint8Array(16))),
    ...endpointClaims,
  };
  const headerB64 = base64UrlEncode(new TextEncoder().encode('{"alg":"EdDSA","typ":"JWT"}'));
  const claimsB64 = base64UrlEncode(new TextEncoder().encode(JSON.stringify(claims)));
  const signingInput = `${headerB64}.${claimsB64}`;
  const signature = await crypto.subtle.sign(
    "Ed25519",
    identity.keyPair.privateKey,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(signature))}`;
}

async function refreshDerivations() {
  const response = await fetch("/api/derivations");
  const derivations = await response.json();
  cachedDerivations = derivations;
  for (const select of [
    ticketDerivationSelect,
    redeemDerivationSelect,
    defraRelationshipDerivationSelect,
  ]) {
    const previous = select.value;
    select.innerHTML = "";
    for (const derivation of derivations) {
      const option = document.createElement("option");
      option.value = derivation.derivation_id;
      option.textContent = `${derivation.name} (${derivation.derivation_id.slice(0, 12)}…)`;
      select.appendChild(option);
    }
    if (derivations.some((d) => d.derivation_id === previous)) {
      select.value = previous;
    }
  }
  return derivations;
}

async function refreshDocuments() {
  const response = await fetch("/api/documents");
  const documents = await response.json();
  cachedDocuments = documents;
  for (const select of [ticketDocumentSelect, redeemPreObjectSelect]) {
    const previous = select.value;
    select.innerHTML = "";
    for (const doc of documents) {
      const option = document.createElement("option");
      option.value = doc.object_id;
      option.textContent = `${doc.name} (${doc.object_id.slice(0, 12)}…)`;
      select.appendChild(option);
    }
    if (documents.some((d) => d.object_id === previous)) {
      select.value = previous;
    }
  }
  return documents;
}

(async function loadConfig() {
  try {
    const response = await fetch("/api/config");
    cachedConfig = await response.json();
    configResult.textContent = JSON.stringify(cachedConfig, null, 2);
    redeemAudInput.value = cachedConfig.audience;
  } catch (error) {
    showResult(configResult, String(error), true);
  }
  await refreshDerivations().catch(() => {});
  await refreshDocuments().catch(() => {});
})();

// Alice's own, from-scratch, single-party Groth16 setup, run entirely in
// her browser -- an alternative to issuing against this app's shared
// default setup (crates/zk-ticket/circuits/e2e-setup/). Mirrors exactly
// what that default setup's own build recipe did by hand
// (crates/zk-ticket/circuits/README.md's "Regenerating / rebuilding"
// section: powersoftau new -> contribute -> prepare phase2 -> groth16
// setup -> zkey contribute -> export verificationkey), just run live via
// snarkjs's JS API instead of its CLI, with a smaller power since this
// only needs to be fast for a demo, not carry production-ceremony margin.
// The circuit-specific `zKey.contribute` step below is not optional: the
// zkey `zKey.newZKey` produces has delta=1 (gamma_g2==delta_g2), exactly
// the "never phase-2 contributed" shape `orbis-zk-groth16::checked_verifying_key`
// rejects on registration -- see that crate's own comment on this check.
//
// Every *new* file below (every ptau/zkey this function writes) has to
// be a plain `{ type: "mem" }` object, not a string -- confirmed by
// reading snarkjs's and fastfile's own source directly (both vendored
// under ~/.npm/_npx, from the one npx snarkjs run this app's README
// already asked for): a string always routes to real OS file I/O
// (fastfile's `createOverride`, unlike its `readExisting`, has no
// browser/string special case at all), which doesn't exist in a browser
// and is exactly what the first version of this function hit
// ("TypeError: Cannot read properties of undefined (reading 'open')").
// Reading an *existing* file (the committed grant_binding.r1cs below, or
// any of this function's own prior-step outputs) works with a plain
// string URL, a raw Uint8Array, or one of these mem objects alike --
// fastfile's `readExisting` already handles all three.
async function runOwnTrustedSetup(derivationId, onStatus) {
  const pot0 = { type: "mem" };
  const pot1 = { type: "mem" };
  const potFinal = { type: "mem" };
  const zkeyInitial = { type: "mem" };
  const zkey = { type: "mem" };

  onStatus("Generating your own powers of tau (in your browser)…");
  const curve = await snarkjs.curves.getCurveFromName("bls12381");
  await snarkjs.powersOfTau.newAccumulator(curve, SETUP_POWER, pot0);
  const entropy = toHex(crypto.getRandomValues(new Uint8Array(32)));
  await snarkjs.powersOfTau.contribute(pot0, pot1, "alice", entropy);
  await snarkjs.powersOfTau.preparePhase2(pot1, potFinal);

  onStatus("Running your own circuit-specific setup (in your browser)…");
  const r1csResponse = await fetch("/circuit/grant_binding.r1cs");
  if (!r1csResponse.ok) {
    throw new Error(`fetching grant_binding.r1cs failed with ${r1csResponse.status}`);
  }
  const r1cs = new Uint8Array(await r1csResponse.arrayBuffer());
  await snarkjs.zKey.newZKey(r1cs, potFinal, zkeyInitial);

  onStatus("Contributing your own randomness to the circuit-specific setup (in your browser)…");
  const zkeyEntropy = toHex(crypto.getRandomValues(new Uint8Array(32)));
  await snarkjs.zKey.contribute(zkeyInitial, zkey, "alice", zkeyEntropy);

  onStatus("Exporting your verifying key…");
  const verifyingKey = await snarkjs.zKey.exportVerificationKey(zkey);

  ownSetups.set(derivationId, { zkey, verifyingKey });
  return verifyingKey;
}

runOwnSetupButton.addEventListener("click", async () => {
  showResult(ownSetupResult, "Running your own trusted setup (in your browser — this can take a little while)…", false);
  try {
    const derivationId = ticketDerivationSelect.value;
    if (!derivationId) throw new Error("create a derivation first");
    const verifyingKey = await runOwnTrustedSetup(derivationId, (msg) => showResult(ownSetupResult, msg, false));
    showResult(
      ownSetupResult,
      `Done — your own verifying key is ready. Click "Register on chain" above to register it ` +
        `(replacing the shared default) for this derivation:\n\n${JSON.stringify(verifyingKey, null, 2)}`,
      false,
    );
  } catch (error) {
    showResult(ownSetupResult, String(error), true);
  }
});

createDerivationButton.addEventListener("click", async () => {
  showResult(createDerivationResult, "Creating…", false);
  try {
    const name = derivationNameInput.value.trim() || null;
    const derivation = await postJson("/api/derivations", { name });
    showResult(createDerivationResult, JSON.stringify(derivation, null, 2), false);
    await refreshDerivations();
  } catch (error) {
    showResult(createDerivationResult, String(error), true);
  }
});

configureTicketButton.addEventListener("click", () => {
  showResult(configureTicketResult, "Configuring (in your browser)…", false);
  try {
    const derivationId = ticketDerivationSelect.value;
    if (!derivationId) throw new Error("create a derivation first");
    const configured = JSON.parse(configure(derivationId));
    ownerSecrets.set(derivationId, configured);
    showResult(
      configureTicketResult,
      `owner_secret_commitment_hex = ${configured.owner_secret_commitment_hex}\n\n` +
        `(owner_secret_hex is held only in this page's memory -- never shown or sent anywhere)`,
      false,
    );
  } catch (error) {
    showResult(configureTicketResult, String(error), true);
  }
});

registerTicketButton.addEventListener("click", async () => {
  showResult(configureTicketResult, "Registering on chain…", false);
  try {
    const derivationId = ticketDerivationSelect.value;
    const configured = ownerSecrets.get(derivationId);
    if (!configured) throw new Error("click \"Configure (in-browser)\" first");
    const body = {
      derivation_id: derivationId,
      owner_secret_commitment_hex: configured.owner_secret_commitment_hex,
      require_acp: requireAcpCheckbox.checked,
    };
    const ownSetup = ownSetups.get(derivationId);
    if (ownSetup) {
      body.verifying_key_hex = toHex(new TextEncoder().encode(JSON.stringify(ownSetup.verifyingKey)));
    }
    const result = await postJson("/api/zk-ticket/register-commitment", body);
    showResult(
      configureTicketResult,
      `registered${ownSetup ? " (with your own verifying key from step 2b)" : ""}: ` +
        JSON.stringify(result, null, 2),
      false,
    );
  } catch (error) {
    showResult(configureTicketResult, String(error), true);
  }
});

grantBobSignButton.addEventListener("click", async () => {
  showResult(grantBobSignResult, "Granting…", false);
  try {
    const derivationId = ticketDerivationSelect.value;
    if (!derivationId) throw new Error("create a derivation first");
    const identity = await getBobIdentity();
    const result = await postJson("/api/zk-ticket/grant-bob-sign", {
      object_id: derivationId,
      bob_did: identity.did,
    });
    showResult(grantBobSignResult, `granted sign to ${result.bob_did}`, false);
  } catch (error) {
    showResult(grantBobSignResult, String(error), true);
  }
});

issueTicketButton.addEventListener("click", async () => {
  showResult(issueTicketResult, "Issuing (proving in your browser — this can take a few seconds)…", false);
  try {
    const derivationId = ticketDerivationSelect.value;
    const configured = ownerSecrets.get(derivationId);
    if (!configured) throw new Error("click \"Configure (in-browser)\" and register it first");
    if (!cachedConfig) throw new Error("cluster config not loaded yet");

    const now = Math.floor(Date.now() / 1000);
    const maxLifetimeRaw = ticketMaxLifetimeInput.value.trim();
    const restrictions = {
      allowed_audience: null,
      allowed_claims: [],
      max_jwt_lifetime_secs: maxLifetimeRaw ? Number(maxLifetimeRaw) : null,
      absolute_jwt_deadline: null,
    };
    const params = {
      owner_secret_hex: configured.owner_secret_hex,
      network_id: cachedConfig.network_id,
      ring_id: cachedConfig.ring_id,
      derivation_id: derivationId,
      config_revision: 1,
      redemption_deadline: now + 600,
      restrictions,
    };
    const issued = JSON.parse(issue_sign_ticket_request(JSON.stringify(params)));

    const ownSetup = ownSetups.get(derivationId);
    const zkeyRef = ownSetup ? ownSetup.zkey : "/circuit/circuit_final.zkey";
    const { proof } = await snarkjs.groth16.fullProve(
      issued.witness_input,
      "/circuit/grant_binding.wasm",
      zkeyRef,
    );

    const ticketJson = finish_sign_ticket(JSON.stringify(issued.pending_ticket), JSON.stringify(proof));
    showResult(
      issueTicketResult,
      `Ticket issued -- hand this to Bob out of band:\n\n${ticketJson}`,
      false,
    );
    // Single-page demo convenience: pre-fill Bob's textarea with exactly
    // what was just "handed over," since this page plays both roles.
    redeemTicketJsonInput.value = ticketJson;
    redeemDerivationSelect.value = derivationId;
  } catch (error) {
    showResult(issueTicketResult, String(error), true);
  }
});

redeemTicketButton.addEventListener("click", async () => {
  showResult(redeemTicketResult, "Redeeming (signing in your browser)…", false);
  try {
    const ticketJson = redeemTicketJsonInput.value.trim();
    if (!ticketJson) throw new Error("paste a ticket first");
    const derivationId = redeemDerivationSelect.value;
    const derivation = cachedDerivations.find((d) => d.derivation_id === derivationId);
    if (!derivation) throw new Error("unknown derivation — refresh and try again");

    const now = Math.floor(Date.now() / 1000);
    const lifetimeSecs = Number(redeemLifetimeInput.value) || 3600;
    const claims = {
      sub: derivation.derived_pk_hex,
      iss: derivation.did,
      exp: now + lifetimeSecs,
      nbf: now,
      iat: now,
      aud: [redeemAudInput.value.trim()],
      key_type: "bls12381",
    };
    const headerB64 = base64UrlEncode(new TextEncoder().encode('{"alg":"BLS_AUG_V1","typ":"JWT"}'));
    const claimsB64 = base64UrlEncode(new TextEncoder().encode(JSON.stringify(claims)));
    const signingInput = `${headerB64}.${claimsB64}`;
    const messageHex = toHex(new TextEncoder().encode(signingInput));

    const redemptionJson = build_redemption(ticketJson, messageHex, derivationId);
    const assertion = JSON.parse(redemptionJson);

    const redeemBody = {
      derivation_id: derivationId,
      message_hex: messageHex,
      assertion,
    };
    if (requireAcpCheckbox.checked) {
      const messageDigest = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(signingInput),
      );
      redeemBody.bob_jwt = await signBobIdentityJwt({
        derivation_id: derivationId,
        message_sha256: Array.from(new Uint8Array(messageDigest)),
      });
    }
    const result = await postJson("/api/zk-ticket/redeem-sign", redeemBody);
    const verification = result.defra_verification.ok
      ? "✓ verified by defradb.rs's identity crate"
      : `✗ defra verification failed: ${result.defra_verification.error}`;
    showResult(
      redeemTicketResult,
      `jwt = ${result.jwt}\n\nclaims = ${JSON.stringify(claims, null, 2)}\n\n${verification}`,
      !result.defra_verification.ok,
    );
    verifyJwtInput.value = result.jwt;
    defraReadJwtInput.value = result.jwt;
  } catch (error) {
    showResult(redeemTicketResult, String(error), true);
  }
});

verifyButton.addEventListener("click", async () => {
  showResult(verifyResult, "Verifying…", false);
  try {
    const result = await postJson("/api/verify", { jwt: verifyJwtInput.value.trim() });
    showResult(verifyResult, result.ok ? "✓ valid" : `✗ invalid: ${result.error}`, !result.ok);
  } catch (error) {
    showResult(verifyResult, String(error), true);
  }
});

async function setDefraRelationship(path, verb) {
  showResult(defraRelationshipResult, `${verb}ing…`, false);
  try {
    const result = await postJson(path, {
      derivation_id: defraRelationshipDerivationSelect.value,
    });
    showResult(
      defraRelationshipResult,
      `${verb}ed reader for ${result.actor_did} on the Account object`,
      false,
    );
  } catch (error) {
    showResult(defraRelationshipResult, String(error), true);
  }
}

defraGrantButton.addEventListener("click", () => setDefraRelationship("/api/defra/grant", "Grant"));
defraRevokeButton.addEventListener("click", () => setDefraRelationship("/api/defra/revoke", "Revok"));

defraReadButton.addEventListener("click", async () => {
  showResult(defraReadResult, "Reading from defradb…", false);
  try {
    const result = await postJson("/api/defra/read", { jwt: defraReadJwtInput.value.trim() });
    const ok = result.status >= 200 && result.status < 300;
    showResult(
      defraReadResult,
      `status = ${result.status}\n\n${JSON.stringify(result.body, null, 2)}`,
      !ok,
    );
  } catch (error) {
    showResult(defraReadResult, String(error), true);
  }
});

// --- PRE: a second, self-contained flow (encrypt a secret, issue a
// ticket against it, redeem for the decrypted plaintext) -- reuses every
// piece of the browser/WASM infrastructure above unchanged. No defradb
// involved at all.

createDocumentButton.addEventListener("click", async () => {
  showResult(createDocumentResult, "Storing…", false);
  try {
    const name = documentNameInput.value.trim() || null;
    const secret = documentSecretInput.value;
    if (!secret) throw new Error("enter a secret to store");
    const doc = await postJson("/api/documents", { name, secret });
    showResult(createDocumentResult, JSON.stringify(doc, null, 2), false);
    await refreshDocuments();
  } catch (error) {
    showResult(createDocumentResult, String(error), true);
  }
});

configureDocumentTicketButton.addEventListener("click", () => {
  showResult(configureDocumentTicketResult, "Configuring (in your browser)…", false);
  try {
    const objectId = ticketDocumentSelect.value;
    if (!objectId) throw new Error("store a secret first");
    const configured = JSON.parse(configure(objectId));
    documentOwnerSecrets.set(objectId, configured);
    showResult(
      configureDocumentTicketResult,
      `owner_secret_commitment_hex = ${configured.owner_secret_commitment_hex}\n\n` +
        `(owner_secret_hex is held only in this page's memory -- never shown or sent anywhere)`,
      false,
    );
  } catch (error) {
    showResult(configureDocumentTicketResult, String(error), true);
  }
});

registerDocumentTicketButton.addEventListener("click", async () => {
  showResult(configureDocumentTicketResult, "Registering on chain…", false);
  try {
    const objectId = ticketDocumentSelect.value;
    const configured = documentOwnerSecrets.get(objectId);
    if (!configured) throw new Error("click \"Configure (in-browser)\" first");
    const result = await postJson("/api/zk-ticket/register-commitment-pre", {
      object_id: objectId,
      owner_secret_commitment_hex: configured.owner_secret_commitment_hex,
      require_acp: requireAcpPreCheckbox.checked,
    });
    showResult(configureDocumentTicketResult, `registered: ${JSON.stringify(result, null, 2)}`, false);
  } catch (error) {
    showResult(configureDocumentTicketResult, String(error), true);
  }
});

grantBobPreButton.addEventListener("click", async () => {
  showResult(grantBobPreResult, "Granting…", false);
  try {
    const objectId = ticketDocumentSelect.value;
    if (!objectId) throw new Error("store a secret first");
    const identity = await getBobIdentity();
    const result = await postJson("/api/zk-ticket/grant-bob-pre", {
      object_id: objectId,
      bob_did: identity.did,
    });
    showResult(grantBobPreResult, `granted read to ${result.bob_did}`, false);
  } catch (error) {
    showResult(grantBobPreResult, String(error), true);
  }
});

issuePreTicketButton.addEventListener("click", async () => {
  showResult(issuePreTicketResult, "Issuing (proving in your browser — this can take a few seconds)…", false);
  try {
    const objectId = ticketDocumentSelect.value;
    const configured = documentOwnerSecrets.get(objectId);
    if (!configured) throw new Error("click \"Configure (in-browser)\" and register it first");
    if (!cachedConfig) throw new Error("cluster config not loaded yet");

    const now = Math.floor(Date.now() / 1000);
    // No way to pin `allowed_reader_pubkey` in this demo -- Bob's reader
    // key is generated fresh, server-side, by submit_pre_with_ticket
    // itself, never chosen by the caller issuing the ticket.
    const restrictions = { allowed_reader_pubkey: null };
    const params = {
      owner_secret_hex: configured.owner_secret_hex,
      network_id: cachedConfig.network_id,
      ring_id: cachedConfig.ring_id,
      object_id: objectId,
      config_revision: 1,
      redemption_deadline: now + 600,
      restrictions,
    };
    const issued = JSON.parse(issue_pre_ticket_request(JSON.stringify(params)));
    const { proof } = await snarkjs.groth16.fullProve(
      issued.witness_input,
      "/circuit/grant_binding.wasm",
      "/circuit/circuit_final.zkey",
    );

    const ticketJson = finish_pre_ticket(JSON.stringify(issued.pending_ticket), JSON.stringify(proof));
    showResult(
      issuePreTicketResult,
      `Ticket issued -- hand this to Bob out of band:\n\n${ticketJson}`,
      false,
    );
    redeemPreTicketJsonInput.value = ticketJson;
    redeemPreObjectSelect.value = objectId;
  } catch (error) {
    showResult(issuePreTicketResult, String(error), true);
  }
});

redeemPreButton.addEventListener("click", async () => {
  showResult(redeemPreResult, "Redeeming and decrypting…", false);
  try {
    const ticketJson = redeemPreTicketJsonInput.value.trim();
    if (!ticketJson) throw new Error("paste a ticket first");
    const objectId = redeemPreObjectSelect.value;
    if (!objectId) throw new Error("select the document this ticket targets");
    const ticket = JSON.parse(ticketJson);

    const redeemBody = { object_id: objectId, ticket };
    if (requireAcpPreCheckbox.checked) {
      // Unlike Sign's redemption, Bob's identity JWT here has to commit to
      // the exact reader key this redemption will use (`PreClaims` binds
      // the two together) -- but that key is normally generated fresh,
      // silently, server-side. So this round trip asks for one *first*,
      // signs against the `rdr_pk` it returns, then hands the signed JWT
      // and the key's id back together -- see `AppState::pre_reader_keys`'s
      // own doc comment.
      const prepared = await postJson("/api/zk-ticket/prepare-pre-reader-key", {});
      redeemBody.reader_key_id = prepared.reader_key_id;
      redeemBody.bob_jwt = await signBobIdentityJwt({
        rdr_pk: Array.from(fromHex(prepared.rdr_pk_hex)),
        object_id: objectId,
        derivation: null,
        salt: null,
      });
    }
    const result = await postJson("/api/zk-ticket/redeem-pre", redeemBody);
    showResult(redeemPreResult, `decrypted secret:\n\n${result.secret}`, false);
  } catch (error) {
    showResult(redeemPreResult, String(error), true);
  }
});
