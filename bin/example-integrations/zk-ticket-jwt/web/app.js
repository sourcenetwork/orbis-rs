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
// bridge (see src/main.rs).

import init, {
  configure,
  issue_sign_ticket_request,
  finish_sign_ticket,
  build_redemption,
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
const ticketAudInput = document.getElementById("ticket-aud");
const issueTicketButton = document.getElementById("issue-ticket");
const issueTicketResult = document.getElementById("issue-ticket-result");
const redeemTicketJsonInput = document.getElementById("redeem-ticket-json");
const redeemDerivationSelect = document.getElementById("redeem-derivation");
const redeemAudInput = document.getElementById("redeem-aud");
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

// Alice's owner secrets, held only in this page's memory, keyed by
// derivation_id -- never sent anywhere. Lost on reload, same as any real
// owner would need to back `k` up themselves rather than rely on this
// demo page to remember it.
const ownerSecrets = new Map();
let cachedConfig = null;
let cachedDerivations = [];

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

function base64UrlEncode(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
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
})();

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
    const result = await postJson("/api/zk-ticket/register-commitment", {
      derivation_id: derivationId,
      owner_secret_commitment_hex: configured.owner_secret_commitment_hex,
    });
    showResult(
      configureTicketResult,
      `registered: ${JSON.stringify(result, null, 2)}`,
      false,
    );
  } catch (error) {
    showResult(configureTicketResult, String(error), true);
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
    const restrictions = {
      allowed_audience: ticketAudInput.value.trim() || null,
      allowed_claims: [],
      max_jwt_lifetime_secs: null,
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

    const { proof } = await snarkjs.groth16.fullProve(
      issued.witness_input,
      "/circuit/grant_binding.wasm",
      "/circuit/circuit_final.zkey",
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
    const claims = {
      sub: derivation.derived_pk_hex,
      iss: derivation.did,
      exp: now + 3600,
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

    const result = await postJson("/api/zk-ticket/redeem-sign", {
      derivation_id: derivationId,
      message_hex: messageHex,
      assertion,
    });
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
