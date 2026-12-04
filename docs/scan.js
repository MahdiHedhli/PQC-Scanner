"use strict";

const api = "https://dont-panic-pqc-check.vercel.app/api/check";
const origin = "https://mahdihedhli.github.io";
const proofPath = "/.well-known/pqc-scanner.txt";
const hostname = document.getElementById("hostname");
const project = document.getElementById("project");
const status = document.getElementById("status");
const proofPanel = document.getElementById("proof-panel");
const results = document.getElementById("results");
const run = document.getElementById("run");
let current;
let revision = 0;

function showStatus(message, error = false) {
  status.textContent = message;
  status.hidden = !message;
  status.dataset.error = String(error);
}

function encode(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function target() {
  const host = hostname.value.trim().replace(/\.$/, "").toLowerCase();
  const parts = host.split(".");
  const folder = project.value.trim();
  if (host.length > 253 || parts.length < 2 ||
      !parts.every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part)) ||
      !/^[a-z]/.test(parts.at(-1))) {
    throw new Error("Enter one public hostname without a URL, path, or port.");
  }
  if (folder && (parts.length !== 3 || !host.endsWith(".github.io") ||
      !/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/.test(folder))) {
    throw new Error("A repository folder is available only for a GitHub Pages hostname.");
  }
  const path = (folder ? "/" + folder : "") + proofPath;
  return {host, folder, path};
}

function clearScope() {
  revision += 1;
  current = undefined;
  proofPanel.hidden = true;
  results.hidden = true;
  run.disabled = true;
  showStatus("");
}

hostname.addEventListener("input", clearScope);
project.addEventListener("input", clearScope);

document.getElementById("scope-form").addEventListener("submit", async event => {
  event.preventDefault();
  clearScope();
  const generation = revision;
  try {
    const scope = target();
    const keys = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, false, ["sign", "verify"]);
    const publicKey = encode(await crypto.subtle.exportKey("raw", keys.publicKey));
    if (generation !== revision) return;
    current = {...scope, keys, publicKey, expires: Math.floor(Date.now() / 1000) + 20 * 60};
    document.getElementById("proof-url").textContent = "https://" + scope.host + scope.path;
    proofPanel.hidden = false;
    run.disabled = false;
    document.getElementById("download").focus();
  } catch (error) {
    if (generation === revision) showStatus(error.message || "Could not generate a verification key.", true);
  }
});

document.getElementById("download").addEventListener("click", () => {
  if (!current) return;
  const href = URL.createObjectURL(new Blob(["pqc-scanner-v1=" + current.publicKey + "\n"], {type: "text/plain"}));
  const link = document.createElement("a");
  link.href = href;
  link.download = "pqc-scanner.txt";
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
});

function showResult(data) {
  const labels = {hybrid: "Hybrid key exchange", post_quantum: "Post-quantum key exchange",
    classical: "Classical key exchange", unknown: "Key exchange unclear"};
  const verdict = document.getElementById("verdict");
  verdict.textContent = labels[data.key_exchange_kind] || labels.unknown;
  verdict.dataset.kind = data.key_exchange_kind;
  const rows = [
    ["Hostname", data.hostname],
    ["Protocol", data.tls_version],
    ["Key exchange", data.key_exchange],
    ["Cipher suite", data.cipher_suite],
    ["Certificate public key", data.certificate_key],
    ["Certificate issuer signature", data.certificate_issuer_signature],
    ["Certificate expires", data.certificate_expires],
    ["Observed at", data.observed_at],
  ];
  const fields = document.getElementById("fields");
  fields.replaceChildren();
  for (const [label, value] of rows) {
    const term = document.createElement("dt");
    const detail = document.createElement("dd");
    term.textContent = label;
    detail.textContent = value || "Unavailable";
    fields.append(term, detail);
  }
  results.hidden = false;
}

run.addEventListener("click", async () => {
  const scope = current;
  if (!scope || scope.expires <= Date.now() / 1000) {
    showStatus("The proof expired. Generate a new file and replace the previous one.", true);
    run.disabled = true;
    return;
  }
  run.disabled = true;
  results.hidden = true;
  showStatus("Checking the proof file and TLS handshake…");
  try {
    const message = ["pqc-scanner-v1", origin, scope.host, scope.path, scope.expires].join("\n");
    const signature = encode(await crypto.subtle.sign({name: "ECDSA", hash: "SHA-256"}, scope.keys.privateKey,
      new TextEncoder().encode(message)));
    if (current !== scope) return;
    const response = await fetch(api, {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        hostname: scope.host, project: scope.folder, public_key: scope.publicKey, expires: scope.expires, signature,
      }),
      credentials: "omit",
      redirect: "error",
      signal: AbortSignal.timeout(15000),
    });
    if (response.status === 429) throw new Error("The scan service is rate limited. Try again in a minute.");
    const data = await response.json().catch(() => null);
    if (!response.ok || !data) throw new Error(data?.error || "The check could not complete.");
    if (current !== scope) return;
    showResult(data);
    showStatus("Verification and TLS check completed.");
  } catch (error) {
    if (current === scope) showStatus(error.message || "The check could not complete.", true);
  } finally {
    if (current === scope) run.disabled = false;
  }
});
