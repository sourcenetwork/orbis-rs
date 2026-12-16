// Browser-side half of the defra-orbis-jwt reference app. Everything
// security-sensitive (threshold signing, ACP checks, JWT verification)
// happens on orbis-node and in defradb.rs's own identity crate — this page
// only talks to this app's small HTTP bridge (see src/main.rs).

const configResult = document.getElementById("config-result");
const derivationNameInput = document.getElementById("derivation-name");
const createDerivationButton = document.getElementById("create-derivation");
const createDerivationResult = document.getElementById("create-derivation-result");
const agentNameInput = document.getElementById("agent-name");
const showAgentDidButton = document.getElementById("show-agent-did");
const agentDidResult = document.getElementById("agent-did-result");
const relationshipDerivationSelect = document.getElementById("relationship-derivation");
const relationshipAgentNameInput = document.getElementById("relationship-agent-name");
const grantButton = document.getElementById("grant");
const revokeButton = document.getElementById("revoke");
const relationshipResult = document.getElementById("relationship-result");
const signDerivationSelect = document.getElementById("sign-derivation");
const signAgentNameInput = document.getElementById("sign-agent-name");
const signButton = document.getElementById("sign");
const signResult = document.getElementById("sign-result");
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

async function refreshDerivations() {
  const response = await fetch("/api/derivations");
  const derivations = await response.json();
  for (const select of [
    relationshipDerivationSelect,
    signDerivationSelect,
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
    const config = await response.json();
    configResult.textContent = JSON.stringify(config, null, 2);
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

showAgentDidButton.addEventListener("click", async () => {
  showResult(agentDidResult, "Looking up…", false);
  try {
    const { did } = await postJson("/api/agents/did", { agent_name: agentNameInput.value });
    showResult(agentDidResult, `did = ${did}`, false);
  } catch (error) {
    showResult(agentDidResult, String(error), true);
  }
});

async function setRelationship(path, verb) {
  showResult(relationshipResult, `${verb}ing…`, false);
  try {
    const result = await postJson(path, {
      derivation_id: relationshipDerivationSelect.value,
      agent_name: relationshipAgentNameInput.value,
    });
    showResult(
      relationshipResult,
      `${verb}ed signer for ${result.agent_did} on ${relationshipDerivationSelect.value}`,
      false,
    );
  } catch (error) {
    showResult(relationshipResult, String(error), true);
  }
}

grantButton.addEventListener("click", () => setRelationship("/api/grant", "Grant"));
revokeButton.addEventListener("click", () => setRelationship("/api/revoke", "Revok"));

signButton.addEventListener("click", async () => {
  showResult(signResult, "Signing (one Orbis round trip)…", false);
  try {
    const result = await postJson("/api/sign", {
      derivation_id: signDerivationSelect.value,
      agent_name: signAgentNameInput.value,
    });
    const verification = result.defra_verification.ok
      ? "✓ verified by defradb.rs's identity crate"
      : `✗ defra verification failed: ${result.defra_verification.error}`;
    showResult(
      signResult,
      `jwt = ${result.jwt}\n\nclaims = ${JSON.stringify(result.claims, null, 2)}\n\n${verification}`,
      !result.defra_verification.ok,
    );
    verifyJwtInput.value = result.jwt;
    defraReadJwtInput.value = result.jwt;
  } catch (error) {
    showResult(signResult, String(error), true);
  }
});

verifyButton.addEventListener("click", async () => {
  showResult(verifyResult, "Verifying…", false);
  try {
    const result = await postJson("/api/verify", { jwt: verifyJwtInput.value.trim() });
    showResult(
      verifyResult,
      result.ok ? "✓ valid" : `✗ invalid: ${result.error}`,
      !result.ok,
    );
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
