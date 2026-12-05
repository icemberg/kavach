// Kavach console - application.
import {
  $, el, api, setCsrf, openStream, toast, clock, stamp, mmss, shortSubject, remedyText, OUTCOME_TONE,
  markdown, wireDialogs,
} from "./core.js";

const S = { me: null, state: null, seq: 0, offset: 0, approvalId: null, closeStream: null, route: "live", lastPing: 0 };
const STATUS = { idle: ["Not run", ""], running: ["Running", "info running"], pass: ["Passed", "ok"], fail: ["Failed", "bad"],
  done: ["Done", "ok"], stopped: ["Stopped", "warn"], error: ["Error", "bad"] };

// ================================================================ sign in
// The single sign-on callback comes back with ?sso=<code> when it refused the sign-in. Only these fixed
// texts are shown: nothing from the address is put on the page.
const SSO_MESSAGES = {
  failed: "Single sign-on did not work. Try again, or sign in with your name and password.",
  denied: "Your single sign-on account has no role in this console. Ask an admin to map your group to a role.",
  expired: "The single sign-on took too long. Try again.",
};

async function boot() {
  wireDialogs();
  wireStatic();
  const code = new URLSearchParams(location.search).get("sso");
  if (code !== null) history.replaceState(null, "", location.pathname + location.hash);
  const ssoMessage = code === null ? "" : SSO_MESSAGES[code] || SSO_MESSAGES.failed;
  try {
    const opts = await api("/api/login-options");
    if (opts.sso) {
      $("sso-link").textContent = `Sign in with ${opts.sso_label || "SSO"}`;
      $("sso-block").hidden = false;
    }
  } catch (_) { /* an older console: password sign-in only */ }
  try {
    const me = await api("/api/me");
    enter(me);
  } catch (e) {
    showLogin(ssoMessage || (e.status === 401 ? "" : e.message));
  }
}

function showLogin(message = "") {
  if (S.closeStream) { S.closeStream(); S.closeStream = null; }
  S.me = null;
  clearView(); // the next person must not see the previous session's data
  $("console-view").hidden = true;
  $("login-view").hidden = false;
  $("login-error").textContent = message;
  $("login-name").focus();
}

$("login-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const name = $("login-name").value.trim(), password = $("login-password").value;
  if (!name || !password) { $("login-error").textContent = "Type your name and password."; return; }
  $("login-submit").disabled = true;
  try {
    const me = await api("/api/login", { name, password });
    $("login-password").value = "";
    enter(me);
  } catch (e) {
    $("login-error").textContent = e.message;
    $("login-password").value = "";
    $("login-password").focus();
  } finally {
    $("login-submit").disabled = false;
  }
});

function enter(me) {
  S.me = me;
  setCsrf(me.csrf);
  $("login-view").hidden = true;
  $("console-view").hidden = false;
  $("user-name").textContent = me.name;
  $("user-role").textContent = me.role;
  $("nav-admin").hidden = !me.can.admin;
  S.closeStream = openStream({
    onState: (st) => { S.state = st; S.offset = st.now - Date.now() / 1000; renderLive(st); },
    onLog: appendLog,
    onSignedOut: () => showLogin("You were signed out. Sign in again to continue."),
    onLink: (ok) => { $("link-chip").hidden = ok; },
  });
  route();
}

$("logout-btn").addEventListener("click", async () => {
  try { await api("/api/logout", {}); } catch (_) { /* signed out anyway */ }
  showLogin("You signed out.");
});

// Keep an active person's session alive (the server signs out after 30 idle minutes).
["pointerdown", "keydown"].forEach((t) => document.addEventListener(t, () => {
  if (S.me && Date.now() - S.lastPing > 60000) { S.lastPing = Date.now(); api("/api/me").catch((e) => { if (e.status === 401) showLogin("Your session ended. Sign in again."); }); }
}, { passive: true }));

// ================================================================= router
const ROUTES = ["live", "incidents", "guard", "evidence", "admin"];
function route() {
  let r = (location.hash || "#/live").replace(/^#\//, "");
  if (!ROUTES.includes(r) || (r === "admin" && !(S.me && S.me.can.admin))) {
    r = "live";
    history.replaceState(null, "", "#/live"); // the address shows the page that is really open
  }
  S.route = r;
  document.querySelectorAll("[data-page]").forEach((p) => { p.hidden = p.dataset.page !== r; });
  document.querySelectorAll(".nav a").forEach((a) => {
    if (a.dataset.route === r) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  const titles = { live: "Live", incidents: "Incidents", guard: "Guard tools", evidence: "Evidence", admin: "Accounts and audit" };
  document.title = `${titles[r]} · Kavach console`;
  if (r === "incidents") loadRuns();
  if (r === "evidence") loadEvidence();
  if (r === "admin") loadAdmin();
}
window.addEventListener("hashchange", () => { route(); $("main").focus({ preventScroll: true }); });

// ================================================================== theme
$("theme-btn").addEventListener("click", () => {
  const dark = document.documentElement.getAttribute("data-theme") !== "dark";
  document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
  try { localStorage.setItem("kavach-theme", dark ? "dark" : "light"); } catch (_) { /* ignore */ }
});

// =================================================================== live
function renderLive(st) {
  const can = S.me ? S.me.can : {};
  $("target-line").textContent = `${st.target.context} · ${st.target.namespace}`;
  $("nav-foot").textContent = `One agent tick every ${st.target.tick_seconds} s`;
  const c = st.cluster || {};
  const chip = $("cluster-chip");
  chip.textContent = c.reachable === true ? "Cluster ready" : c.reachable === false ? "Cluster not ready" : "Checking the cluster";
  chip.className = "chip " + (c.reachable === true ? "ok" : c.reachable === false ? "bad" : "");
  chip.title = c.detail || "";
  const sie = st.sie;
  $("sie-chip").textContent = !sie ? "SIE: agent not started"
    : sie.requests === undefined ? "SIE: local stand-in (no credits)"
    : `SIE: ${sie.requests} requests · ${sie.cache_hits} from cache`;
  document.querySelectorAll("#mode-seg button").forEach((b) => {
    b.setAttribute("aria-checked", String(b.dataset.mode === st.mode));
    b.disabled = !can.run || (b.dataset.mode === "enforce" && !can.enforce);
  });

  // scenes
  $("run-all").disabled = st.busy || !can.run;
  $("stop-btn").disabled = !st.busy || !can.run;
  $("run-all").hidden = $("stop-btn").hidden = !can.run;
  $("phase-note").textContent = c.reachable === false ? `The cluster is not ready. ${c.detail || ""}`
    : st.phase === "starting" ? "Starting the agent: loading the detectors. The first start takes about a minute."
    : st.busy ? `Scene ${st.current} is running.` : can.run ? "Choose a scene to run." : "You can watch. An operator runs the scenes.";
  $("scenes").replaceChildren(...st.scenes.map((sc) => {
    const [label, tone] = STATUS[sc.status] || [sc.status, ""];
    return el("li", { class: "scene" + (sc.status === "running" ? " running" : "") },
      el("span", { class: "num", text: String(sc.n), "aria-hidden": "true" }),
      el("span", { class: "title", text: sc.title }),
      el("span", {}, el("span", { class: "chip " + tone, text: label })),
      el("span", { class: "what", text: sc.what }),
      el("span", { class: "expect", text: "Expected: " + sc.expect }),
      can.run ? el("span", { class: "act" }, el("span"),
        el("button", { class: "btn small", type: "button", disabled: st.busy, "aria-label": `Run scene ${sc.n}: ${sc.title}`,
          onclick: () => runScenes([sc.n]), text: "Run" })) : null);
  }));

  // pods
  const pods = c.pods || [];
  $("pods-count").textContent = pods.length ? `${pods.length} in ${st.target.namespace}` : "";
  $("pods").replaceChildren(...(pods.length ? pods.map((p) => el("tr", {},
    el("td", { class: "mono", text: p.name }),
    el("td", {}, el("span", { class: "chip " + (p.quarantined ? "bronze" : p.phase === "Running" ? "ok" : "bad"),
      text: p.quarantined ? "Quarantined" : p.phase })),
    el("td", { class: "num", text: String(p.restarts) })))
    : [el("tr", {}, el("td", { colspan: "3", class: "panel-note", text: "No pod data yet." }))]));

  // run incidents
  $("run-name").textContent = st.run || "";
  renderIncidents($("run-incidents"), st.incidents || [], st.run, st.approval && st.approval.incident,
    el("div", { class: "empty-state" }, el("b", { text: "No incidents yet" }), "When the agent opens an incident, it appears here with its progress."));

  renderDecision(st);
}

function rail(steps) {
  return el("ol", { class: "rail", "aria-label": "Progress of this incident" }, ...steps.map((s) => {
    const when = s.ts ? clock(s.ts) : "";
    const stateText = { done: "done", failed: "failed", skipped: "not needed", active: "in progress", waiting: "not reached" }[s.state];
    return el("li", { class: s.state, title: [s.label, s.detail, when].filter(Boolean).join(" · ") },
      el("div", { class: "plate", "aria-hidden": "true" }),
      el("span", { class: "lbl", text: s.label }),
      el("span", { class: "det", text: s.state === "active" ? s.detail : when || " " }),
      el("span", { class: "sr-only", text: `: ${stateText}${s.detail ? ", " + s.detail : ""}${when ? ", " + when : ""}` }));
  }));
}

function renderIncidents(target, rows, run, waitingId, empty) {
  if (!rows.length) { target.replaceChildren(empty); return; }
  target.replaceChildren(...rows.slice().reverse().map((r) => {
    const kind = [r.category && r.category.replace(/_/g, " "), r.attack_type].filter(Boolean).join(" · ");
    const reason = r.escalation || r.reason || "";
    return el("article", { class: "incident" + (r.incident === waitingId ? " waiting" : ""), "aria-label": `Incident ${r.incident}` },
      el("div", { class: "incident-head" },
        el("div", {}, el("div", { class: "subj", text: shortSubject(r.subject) }), el("div", { class: "kind", text: kind })),
        el("span", { class: "chip " + OUTCOME_TONE(r.outcome), text: titleCase(r.outcome) })),
      reason ? el("p", { class: "reason", text: reason }) : null,
      r.symptoms && r.symptoms.length ? el("p", { class: "reason", text: `Explains ${r.symptoms.length} other alarm(s): ${r.symptoms.map(shortSubject).join(", ")}` }) : null,
      rail(r.rail || []),
      el("div", { class: "incident-foot" }, el("time", { text: stamp(r.time) }),
        el("button", { class: "btn small", type: "button", onclick: () => openReceipt(run, r.incident), text: "Open the receipt" })));
  }));
}

const titleCase = (s) => { const t = String(s || "").toLowerCase(); return t.charAt(0).toUpperCase() + t.slice(1); };

// --------------------------------------------------------------- decision
function renderDecision(st) {
  const a = st.approval, can = S.me ? S.me.can : {};
  $("decision").classList.toggle("waiting", !!a);
  $("dec-empty").hidden = !!a;
  $("dec-body").hidden = !a;
  $("gate").hidden = !a;
  if (!a) { S.approvalId = null; return; }
  const r = remedyText(a.remedy);
  $("gate-what").textContent = `${r.verb}: ${shortSubject(a.subject)}`;
  if (S.approvalId === a.id) return; // already drawn: keep the reviewer's focus and note
  S.approvalId = a.id;
  const risk = (a.risk || "").toLowerCase();
  $("dec-risk").textContent = `Decision needed · ${risk || "unknown"} risk`;
  $("dec-action").textContent = r.verb;
  $("dec-target").textContent = shortSubject(a.subject);
  const d = a.diagnosis || {};
  const params = Object.entries(a.params || {}).filter(([k]) => k !== "incident_id")
    .map(([k, v]) => `${k} = ${typeof v === "object" ? JSON.stringify(v) : v}`).join(", ");
  $("dec-why").replaceChildren(
    el("dt", { text: "Effect" }), el("dd", { text: r.effect || a.remedy }),
    el("dt", { text: "Diagnosis" }), el("dd", { text: [d.category && d.category.replace(/_/g, " "), d.attack_type].filter(Boolean).join(" · ") || "-" }),
    el("dt", { text: "Evidence" }), el("dd", { text: d.rationale || a.why || "-" }),
    el("dt", { text: "Raised by" }), el("dd", { class: "mono", text: (a.detectors || []).join(", ") || "-" }),
    el("dt", { text: "Settings" }), el("dd", { class: "mono", text: params || "-" }),
    el("dt", { text: "Incident" }), el("dd", { class: "mono", text: a.incident || "-" }));
  const g = a.guards || [];
  $("dec-checks").replaceChildren(...(g.length ? g.map((v) => {
    const warn = v.allowed && /^WARNING/.test(v.reason || "");
    const mark = warn ? ["warnmark", "!", "Warning: "] : v.allowed ? ["pass", "✓", "Passed: "] : ["block", "✕", "Blocked: "];
    return el("li", { class: warn ? "warned" : "" },
      el("span", { class: mark[0], "aria-hidden": "true", text: mark[1] }),
      el("span", {}, el("span", { class: "sr-only", text: mark[2] }), el("b", { text: v.guard.replace(/_/g, " ") }), ` · ${v.reason}`));
  })
    : [el("li", { text: "No safety check results." })]));
  const sim = a.similar || [];
  $("dec-similar").replaceChildren(...(sim.length ? sim.map((m) => el("li", { text: `${m.remedy} → ${m.outcome} (similarity ${m.similarity}, ${m.incident})` }))
    : [el("li", { text: "None: this kind of incident is new." })]));
  $("dec-note").value = "";
  const allowed = !!can.approve;
  $("approve-btn").disabled = $("reject-btn").disabled = $("dec-note").disabled = !allowed;
  $("dec-readonly").hidden = allowed;
  $("approve-btn").textContent = "Approve";
  $("approve-btn").setAttribute("aria-label", `Approve: ${r.verb.toLowerCase()} ${shortSubject(a.subject)}`);
}

// Countdown: server time, ticking every second, also announced every 30 s for screen readers.
setInterval(() => {
  const a = S.state && S.state.approval;
  if (!a) return;
  const left = a.asked_at + a.timeout_s - (Date.now() / 1000 + S.offset);
  $("ring-t").textContent = mmss(left);
  $("gate-time").textContent = `${mmss(left)} left`;
  $("ring-arc").setAttribute("stroke-dashoffset", String(175.93 * (1 - Math.max(0, left) / a.timeout_s)));
  const s = Math.round(left);
  if (s > 0 && s % 30 === 0) $("dec-time-sr").textContent = `${mmss(left)} left to decide`;
}, 1000);

async function decide(approve) {
  const a = S.state && S.state.approval;
  if (!a || a.id !== S.approvalId) return;
  const send = async () => {
    try {
      await api("/api/approval", { id: a.id, approve, note: $("dec-note").value.trim() });
      toast(approve ? `Approved. The agent applies the change and then proves it.` : "Rejected. Nothing was changed.");
    } catch (e) { toast(e.message, true); }
  };
  if (approve && (a.risk || "").toLowerCase() === "high") {
    const r = remedyText(a.remedy);
    $("confirm-text").textContent = `${r.verb} ${shortSubject(a.subject)}? ${r.effect} The change is reversible, and the receipt records your name.`;
    $("confirm-ok").textContent = r.verb;
    $("confirm-ok").onclick = () => { $("confirm-dlg").close(); send(); };
    $("confirm-dlg").showModal();
    return;
  }
  send();
}
$("approve-btn").addEventListener("click", () => decide(true));
$("reject-btn").addEventListener("click", () => decide(false));
$("gate-review").addEventListener("click", () => setTimeout(() => $("decision").focus(), 50));

async function runScenes(scenes) {
  try { const r = await api("/api/run", { scenes }); toast(r.ok ? `Started: scene ${scenes.join(", ")}.` : r.message, !r.ok); }
  catch (e) { toast(e.message, true); }
}
$("run-all").addEventListener("click", () => runScenes((S.state ? S.state.scenes : []).map((s) => s.n)));
$("stop-btn").addEventListener("click", async () => {
  try { await api("/api/stop", {}); toast("Stopping after the current agent tick."); } catch (e) { toast(e.message, true); }
});
document.querySelectorAll("#mode-seg button").forEach((b) => b.addEventListener("click", async () => {
  try { await api("/api/mode", { mode: b.dataset.mode }); toast(`The agent is now in ${b.dataset.mode} mode.`); }
  catch (e) { toast(e.message, true); }
}));

// -------------------------------------------------------------------- log
function appendLog(events) {
  const log = $("log");
  if (events.length && log.querySelector(".empty-log")) log.replaceChildren();
  for (const e of events) {
    S.seq = Math.max(S.seq, e.seq);
    if (e.kind === "idle") continue;
    if (e.kind === "say") {
      log.append(el("div", { class: "say", text: e.text }));
      if (e.data && e.data.detail) log.append(el("div", { class: "detail", text: e.data.detail }));
    } else if (e.kind === "tick") {
      const act = e.data && e.data.counts && Object.keys(e.data.counts).length;
      log.append(el("div", { class: "tick" + (act ? " act" : ""), text: e.text.trimStart() }));
    } else if (e.kind === "receipt" && !(e.data && e.data.incident)) {
      // A message without an incident (no receipt to open): a plain line, never "Fix receipt undefined" (found in
      // the 2026-12-06 recording).
      log.append(el("div", { class: "line", text: e.text }));
    } else if (e.kind === "receipt") {
      const m =/Outcome:\s*([^*\n]+)/.exec((e.data && e.data.markdown) || e.text);
      const outcome = m ? m[1].trim() : "";
      const run = S.state && S.state.run;
      log.append(el("div", { class: "receipt" }, el("span", { text: `Fix receipt ${e.data.incident}` }),
        el("span", { class: "chip " + OUTCOME_TONE(outcome), text: titleCase(outcome) || "See the receipt" }),
        el("button", { class: "btn small", type: "button", onclick: () => openReceipt(run, e.data.incident), text: "Open" })));
    } else if (e.kind === "result") {
      log.append(el("div", { class: "result " + (e.data.ok ? "pass" : "fail"), text: `${e.data.ok ? "Passed" : "Failed"}: scene ${e.data.scene}` }));
    } else {
      log.append(el("div", { class: e.kind, text: e.text }));
    }
  }
  if (events.length && $("follow").checked) log.scrollTop = log.scrollHeight;
}

// ---------------------------------------------------------------- receipt
async function openReceipt(run, incident) {
  if (!run || !incident) return;
  try {
    const r = await api(`/api/receipt?run=${encodeURIComponent(run)}&incident=${encodeURIComponent(incident)}`);
    $("receipt-title").textContent = `Fix receipt · ${incident}`;
    $("receipt-body").replaceChildren(markdown(r.markdown));
    $("receipt-dlg").showModal();
  } catch (e) { toast(e.message, true); }
}

// ============================================================== incidents
async function loadRuns() {
  try {
    const { runs } = await api("/api/runs");
    $("runs").replaceChildren(...(runs.length ? runs.map((r) => el("li", {},
      el("button", { type: "button", "aria-pressed": "false", onclick: (ev) => selectRun(r.run, ev.currentTarget) },
        el("span", { text: r.run }), el("span", { class: "chip plain", text: String(r.incidents) }))))
      : [el("li", { class: "empty-state", text: "No recorded runs yet." })]));
  } catch (e) { toast(e.message, true); }
}
async function selectRun(run, button) {
  document.querySelectorAll("#runs button").forEach((b) => b.setAttribute("aria-pressed", String(b === button)));
  try {
    const { incidents } = await api(`/api/incidents?run=${encodeURIComponent(run)}`);
    renderIncidents($("hist-incidents"), incidents, run, null, el("div", { class: "empty-state" }, el("b", { text: "No incidents in this run" })));
  } catch (e) { toast(e.message, true); }
}

// ================================================================== guard
$("check-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const box = $("check-result");
  try {
    const r = await api("/api/check", { command: $("check-cmd").value });
    const words = { allow: "Allowed", ask: "A person must confirm", deny: "Denied" };
    box.replaceChildren(el("div", { class: "verdict " + r.decision, text: words[r.decision] || r.decision }),
      el("ul", { class: "reasons" }, ...(r.reasons || []).map((x) => el("li", { text: x }))));
  } catch (e) { box.replaceChildren(el("p", { text: e.message })); }
  box.hidden = false;
});
$("whatif-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const box = $("whatif-result"), pre = box.querySelector("pre");
  box.hidden = false;
  pre.textContent = "Replaying recent traffic...";
  try {
    const r = await api("/api/whatif", { policy_yaml: $("whatif-yaml").value, minutes: Number($("whatif-min").value) || 10 });
    pre.textContent = r.report;
  } catch (e) { pre.textContent = e.message; }
});

// =============================================================== evidence
async function loadEvidence() {
  try {
    const st = await api("/api/selftest");
    $("st-file").textContent = st.file ? `runs/${st.file}` : "";
    $("selftest").replaceChildren(...(st.rows.length ? st.rows.map((r) => el("tr", {},
      el("td", { text: r.fault }), el("td", { class: "mono", text: r.detected ? r.detected[0] : "not flagged" }),
      el("td", { class: "num", text: r.detected ? String(r.detected[1]) : "-" }), el("td", { text: r.decision.replace(/_/g, " ") }),
      el("td", {}, el("span", { class: "chip " + (r.pass ? "ok" : "bad"), text: r.pass ? "Passed" : "Failed" }))))
      : [el("tr", {}, el("td", { colspan: "5", class: "panel-note", text: "No self-test found. Run tools/selftest.py." }))]));
  } catch (e) { toast(e.message, true); }
}

// ================================================================== admin
async function loadAdmin() {
  try {
    const [{ users }, { rows }] = await Promise.all([api("/api/users"), api("/api/console-audit")]);
    renderUsers(users);
    $("caudit").replaceChildren(...(rows.length ? rows.map((r) => el("tr", {},
      el("td", { class: "mono", text: stamp(r.ts) }), el("td", { text: r.user }),
      el("td", { text: describeAction(r) })))
      : [el("tr", {}, el("td", { colspan: "3", class: "panel-note", text: "Nothing recorded yet." }))]));
  } catch (e) { toast(e.message, true); }
}
function describeAction(r) {
  const extra = { approve: ` ${r.remedy || ""} on ${shortSubject(r.subject)}`, reject: ` ${r.remedy || ""} on ${shortSubject(r.subject)}`,
    run: ` scene(s) ${(r.scenes || []).join(", ")}`, mode: ` → ${r.mode}` }[r.action] || (r.target ? ` ${r.target}` : "");
  return `${r.action.replace(/_/g, " ")}${extra}${r.note ? ` · “${r.note}”` : ""}`;
}
function renderUsers(users) {
  $("users").replaceChildren(...users.map((u) => {
    const self = S.me && u.name === S.me.name;
    const roleSel = el("select", { class: "input", "aria-label": `Role of ${u.name}`, disabled: self },
      ...["viewer", "operator", "approver", "admin"].map((r) => el("option", { value: r, selected: r === u.role, text: r[0].toUpperCase() + r.slice(1) })));
    roleSel.addEventListener("change", () => manage({ action: "role", name: u.name, role: roleSel.value }, `${u.name} is now ${roleSel.value}.`));
    return el("tr", {},
      el("td", { class: "mono", text: u.name + (self ? " (you)" : "") }), el("td", {}, roleSel),
      el("td", {}, el("span", { class: "chip " + (u.disabled ? "bad" : "ok"), text: u.disabled ? "Disabled" : "Active" })),
      el("td", {}, self ? null : el("span", { class: "actions m0" },
        el("button", { class: "btn small", type: "button", onclick: () => manage({ action: u.disabled ? "enable" : "disable", name: u.name },
          `${u.name} is ${u.disabled ? "enabled" : "disabled"}.`), text: u.disabled ? "Enable" : "Disable" }),
        el("button", { class: "btn small danger", type: "button", onclick: () => confirmThen(`Remove the account ${u.name}? This cannot be undone.`,
          "Remove the account", () => manage({ action: "remove", name: u.name }, `${u.name} was removed.`)), text: "Remove" }))));
  }));
}
async function manage(body, done) {
  try { const r = await api("/api/users", body); renderUsers(r.users); toast(done); loadAdmin(); }
  catch (e) { toast(e.message, true); loadAdmin(); }
}
function confirmThen(text, label, fn) {
  $("confirm-title").textContent = "Please confirm";
  $("confirm-text").textContent = text;
  $("confirm-ok").textContent = label;
  $("confirm-ok").onclick = () => { $("confirm-dlg").close(); fn(); };
  $("confirm-dlg").showModal();
}
$("add-user-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const name = $("nu-name").value.trim().toLowerCase();
  await manage({ action: "add", name, password: $("nu-pass").value, role: $("nu-role").value }, `The account ${name} was added.`);
  $("nu-pass").value = "";
});

// ============================================================ static bits
function clearView() {
  S.state = null; S.seq = 0; S.approvalId = null;
  $("log").replaceChildren(el("div", { class: "empty-log", text: "The agent's output appears here when a scene runs." }));
  ["run-incidents", "hist-incidents", "scenes", "pods", "runs", "users", "caudit", "selftest"].forEach((id) => $(id).replaceChildren());
  $("dec-body").hidden = true; $("dec-empty").hidden = false; $("gate").hidden = true;
  $("check-result").hidden = true; $("whatif-result").hidden = true; $("dec-note").value = "";
}

function wireStatic() {
  $("confirm-dlg").addEventListener("close", () => { $("confirm-title").textContent = "Confirm a high-risk change"; });
  $("log").append(el("div", { class: "empty-log", text: "The agent's output appears here when a scene runs." }));
}

boot();
