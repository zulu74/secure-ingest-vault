"use strict";
// All text from the server is shown with textContent, never as HTML.
const $ = (id) => document.getElementById(id);
let token = null;
let lastPing = 0;

const b2u = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const u2b = (s) => {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)).buffer;
};

async function api(path, body, auth) {
  const headers = { "Content-Type": "application/json" };
  if (auth && token) headers["Authorization"] = "Bearer " + token;
  const res = await fetch(path, { method: "POST", headers, body: JSON.stringify(body || {}) });
  let data = {};
  try { data = await res.json(); } catch (e) { /* empty */ }
  return { status: res.status, data };
}

function say(text, bad) {
  const el = $("msg");
  el.textContent = text;
  el.className = bad ? "bad" : "ok";
}

function creationOptions(o) {
  o.challenge = u2b(o.challenge);
  o.user.id = u2b(o.user.id);
  (o.excludeCredentials || []).forEach((c) => (c.id = u2b(c.id)));
  return o;
}
function requestOptions(o) {
  o.challenge = u2b(o.challenge);
  (o.allowCredentials || []).forEach((c) => (c.id = u2b(c.id)));
  return o;
}
function pack(cred) {
  const r = cred.response;
  const out = { id: cred.id, rawId: b2u(cred.rawId), type: cred.type, clientExtensionResults: {}, response: {} };
  out.response.clientDataJSON = b2u(r.clientDataJSON);
  if (r.attestationObject) out.response.attestationObject = b2u(r.attestationObject);
  if (r.authenticatorData) {
    out.response.authenticatorData = b2u(r.authenticatorData);
    out.response.signature = b2u(r.signature);
    if (r.userHandle) out.response.userHandle = b2u(r.userHandle);
  }
  return out;
}

async function enrol() {
  const user = $("user").value.trim(), code = $("code").value.trim();
  const b = await api("/api/enrol/begin", { user, code });
  if (b.status !== 200) return say("Enrolment refused.", true);
  const cred = await navigator.credentials.create({ publicKey: creationOptions(b.data.options) });
  const f = await api("/api/enrol/finish", { ticket: b.data.ticket, credential: pack(cred), label: "this device" });
  say(f.status === 200 ? "Device registered. You can sign in now." : "Registration failed.", f.status !== 200);
}

async function assertion(path, extra) {
  const b = await api(path + "/begin", extra, true);
  if (b.status !== 200) return { status: b.status };
  const cred = await navigator.credentials.get({ publicKey: requestOptions(b.data.options) });
  return api(path + "/finish", Object.assign({ ticket: b.data.ticket, credential: pack(cred) }, extra), true);
}

async function login() {
  const r = await assertion("/api/login", { user: $("user").value.trim() });
  if (r.status !== 200) return say(r.status === 423 ? "Account locked. Try later." : "Sign-in failed.", true);
  token = r.data.token;
  $("signed").hidden = false;
  say("Signed in.", false);
}

async function readRecord() {
  const body = { item_id: $("item").value.trim(), purpose: $("purpose").value.trim() };
  let r = await api("/api/read", body, true);
  if (r.status === 403 && r.data.error === "step_up_required") {
    say("Touch your fingerprint sensor to confirm.", false);
    const s = await assertion("/api/stepup", {});
    if (s.status !== 200) return say("Confirmation failed.", true);
    r = await api("/api/read", body, true);
  }
  if (r.status === 401) return expired();
  if (r.status !== 200) return say("Not available.", true);
  $("out").textContent = r.data.text;
  say("Record shown. It disappears when you go idle.", false);
}

function expired() {
  token = null;
  $("signed").hidden = true;
  $("out").textContent = "";
  say("Signed out (idle or expired).", true);
}

async function logout() {
  await api("/api/logout", {}, true);
  expired();
  say("Signed out.", false);
}

async function tick() {
  if (!token) return;
  const r = await api("/api/status", {}, true);
  if (r.status !== 200) return expired();
  $("idle").textContent = Math.max(0, Math.ceil(r.data.idle_left)) + "s until auto sign-out";
}

function activity() {
  const now = Date.now();
  if (token && now - lastPing > 15000) {
    lastPing = now;
    api("/api/ping", {}, true);
  }
}

$("btn-enrol").onclick = () => enrol().catch((e) => say("Cancelled or not supported: " + e.name, true));
$("btn-login").onclick = () => login().catch((e) => say("Cancelled or not supported: " + e.name, true));
$("btn-read").onclick = () => readRecord().catch((e) => say("Cancelled: " + e.name, true));
$("btn-logout").onclick = logout;
["mousemove", "keydown", "touchstart", "click"].forEach((ev) => document.addEventListener(ev, activity, { passive: true }));
setInterval(tick, 5000);
