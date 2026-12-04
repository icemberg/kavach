// Kavach console - shared helpers. No framework, no build step.
// Every piece of text from the server goes through textContent (never innerHTML).

export const $ = (id) => document.getElementById(id);

export function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) n.append(kid);
  return n;
}

// ------------------------------------------------------------------ API
let csrf = "";
export const setCsrf = (t) => { csrf = t || ""; };

export class ApiError extends Error {
  constructor(status, message) {
    const text = String(message || "");
    super(text.charAt(0).toUpperCase() + text.slice(1));
    this.status = status;
  }
}

export async function api(path, body) {
  const opts = { credentials: "same-origin", headers: { Accept: "application/json" } };
  if (body !== undefined) {
    opts.method = "POST";
    opts.headers["Content-Type"] = "application/json";
    opts.headers["X-CSRF-Token"] = csrf;
    opts.body = JSON.stringify(body);
  }
  let r;
  try { r = await fetch(path, opts); } catch (_) { throw new ApiError(0, "The console does not answer. Check that it is still running."); }
  let data = {};
  try { data = await r.json(); } catch (_) { /* empty body */ }
  if (!r.ok) throw new ApiError(r.status, data.error || data.message || `The request failed (HTTP ${r.status}).`);
  return data;
}

// --------------------------------------------------------------- stream
// Server-Sent Events with automatic reconnect; the server resumes the log from Last-Event-ID.
export function openStream({ onState, onLog, onSignedOut, onLink }) {
  let es = null, closed = false, retry = 1000;
  const connect = () => {
    es = new EventSource("/api/stream");
    es.addEventListener("open", () => { retry = 1000; onLink(true); });
    es.addEventListener("state", (e) => onState(JSON.parse(e.data)));
    es.addEventListener("log", (e) => onLog(JSON.parse(e.data)));
    es.addEventListener("signed-out", () => { closed = true; es.close(); onSignedOut(); });
    es.addEventListener("error", () => {
      onLink(false);
      if (es.readyState === EventSource.CLOSED && !closed) {
        // The server refused the stream (signed out) or went away: check, then retry.
        api("/api/me").then(() => setTimeout(connect, retry), (e) => (e.status === 401 ? onSignedOut() : setTimeout(connect, retry)));
        retry = Math.min(retry * 2, 15000);
      }
    });
  };
  connect();
  return () => { closed = true; if (es) es.close(); };
}

// ---------------------------------------------------------------- toast
export function toast(message, bad = false) {
  const t = el("div", { class: "toast" + (bad ? " bad" : ""), role: bad ? "alert" : "status", text: message });
  $("toasts").append(t);
  setTimeout(() => t.remove(), bad ? 7000 : 4000);
}

// --------------------------------------------------------------- format
export function clock(ts) {
  if (!ts) return "";
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
export function stamp(ts) {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  return d.toLocaleDateString([], { month: "short", day: "numeric" }) + " " + clock(ts);
}
export function mmss(seconds) {
  const s = Math.max(0, Math.round(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}
export function shortSubject(subject) {
  // "pod:shop/batch-768c68cd4-tswwv" -> "shop/batch-768c68cd4-tswwv"
  return String(subject || "").replace(/^[a-z]+:/, "");
}

// What each remedy does, in the operator's words.
export const REMEDY = {
  isolate_pod: { verb: "Quarantine the pod", effect: "All traffic to and from this pod is blocked until a person lifts the quarantine." },
  block_source_ip: { verb: "Block the source address", effect: "Traffic from this address is denied by a NetworkPolicy." },
  default_deny_ingress: { verb: "Deny all incoming traffic", effect: "Every pod in the namespace stops accepting new connections." },
  scale_deployment: { verb: "Add replicas", effect: "The deployment runs more pods to share the load." },
  set_resource_limits: { verb: "Raise the resource limit", effect: "The deployment restarts its pods with a larger limit." },
  rate_limit_ingress: { verb: "Rate-limit the ingress", effect: "Requests above the limit are refused at the ingress." },
  rollout_restart: { verb: "Restart the deployment", effect: "Pods are replaced one by one with fresh copies." },
};
export const remedyText = (r) => REMEDY[r] || { verb: r, effect: "" };

export const OUTCOME_TONE = (o) => {
  const t = String(o || "").toUpperCase();
  if (t.includes("VERIFIED")) return "ok";
  if (t.includes("ROLLED") || t.includes("REJECTED")) return "bad";
  if (t.includes("PERSON") || t.includes("BLOCKED") || t.includes("WAITING")) return "bronze";
  if (t.includes("PENDING") || t.includes("DRY")) return "info";
  return "";
};

// ------------------------------------------------------------ markdown
// Safe subset for fix receipts: headings, lists, bold, inline code, fenced code, paragraphs.
export function markdown(md) {
  const out = document.createDocumentFragment();
  let list = null, pre = null;
  const inline = (text, parent) => {
    for (const p of text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g)) {
      if (p.startsWith("**") && p.endsWith("**") && p.length > 4) parent.append(el("strong", { text: p.slice(2, -2) }));
      else if (p.startsWith("`") && p.endsWith("`") && p.length > 2) parent.append(el("code", { text: p.slice(1, -1) }));
      else if (p) parent.append(document.createTextNode(p));
    }
    return parent;
  };
  for (const line of String(md || "").split("\n")) {
    if (line.startsWith("```")) {
      if (pre) { out.append(pre); pre = null; } else { list = null; pre = el("pre", {}, el("code")); }
      continue;
    }
    if (pre) { pre.firstChild.append(document.createTextNode(line + "\n")); continue; }
    const h = /^(#{1,3})\s+(.*)$/.exec(line);
    const li = /^(\s*)[-*]\s+(.*)$/.exec(line);
    if (h) { list = null; out.append(inline(h[2], el("h" + h[1].length))); }
    else if (li) {
      if (!list) { list = el("ul"); out.append(list); }
      const item = inline(li[2], el("li"));
      if (li[1].length >= 2 && list.lastElementChild) {
        let sub = list.lastElementChild.querySelector("ul");
        if (!sub) { sub = el("ul"); list.lastElementChild.append(sub); }
        sub.append(item);
      } else list.append(item);
    } else if (line.trim()) { list = null; out.append(inline(line, el("p"))); }
    else list = null;
  }
  if (pre) out.append(pre);
  return out;
}

// -------------------------------------------------------------- dialogs
export function wireDialogs() {
  document.querySelectorAll("dialog").forEach((d) => {
    d.querySelectorAll("[data-close]").forEach((b) => b.addEventListener("click", () => d.close()));
    d.addEventListener("click", (e) => { if (e.target === d) d.close(); }); // click on the backdrop
  });
}
