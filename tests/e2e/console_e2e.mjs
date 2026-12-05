// Browser end-to-end test of the Kavach console.
//
// Preview mode (default, no cluster): starts tools/console_preview.py (stand-in
// scenes, real Guard tools, throw-away accounts), starts headless Microsoft Edge
// with the DevTools protocol, and drives the page like people with different
// roles: sign in, run a scene, read the decision panel, approve with a note,
// open the receipt, use the Guard tools, manage accounts. It runs an axe-core
// accessibility audit (WCAG 2.1 A/AA + best practice) on every page in the light
// and the dark theme, checks that HTML in agent output stays text, and that the
// page logs no errors (this also catches Content-Security-Policy blocks).
//
//   node tests/e2e/console_e2e.mjs [--python <python.exe>] [--edge <msedge.exe>] [--shots <dir>]
//
// Live mode drives the REAL console (`python -m kavach ui`) on the minikube
// cluster with a throw-away approver account. It approves a request ONLY when
// deploy/demo/scenes.json expects it for the running scene; any other request is
// rejected and the test fails - like a careful person, not a rubber stamp.
//
//   node tests/e2e/console_e2e.mjs --live --scenes 1,2,3 [--sie local|serverless]
//
// Recording (live mode): --record <dir> saves a 1920x1080 screenshot of the page every 250 ms (only
// when the page changed) with its time, and the times of each scene start, request, decision and end, so
// `python tools/make_video.py console` can make a video of the real run. --pace <s> waits that long
// before each decision, so a viewer can read the request.
//
// Exit code 0 = every check passed. Node 22+ (built-in fetch and WebSocket).
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const arg = (name, dflt) => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : dflt; };
const PY = arg("--python", process.env.PYTHON || "python");
const EDGE = arg("--edge", process.env.EDGE || "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe");
const SHOTS = arg("--shots", "");
const LIVE = process.argv.includes("--live");
const LIVE_SCENES = arg("--scenes", "1,2,3,4,5,6,7,8,9,10").split(",").map(Number);
const LIVE_SIE = arg("--sie", "local");
const RECORD = arg("--record", "");
const PACE_MS = Number(arg("--pace", RECORD ? "5" : "0")) * 1000;
const WINDOW = RECORD ? "1920,1080" : "1440,1000";
const frames = [];
let recording = !!RECORD;
let recorder = null;
const marks = [];
const mark = (what) => { marks.push({ t: Date.now() / 1000, what }); if (RECORD) console.log(`      [mark] ${what}`); };
const PREVIEW_PASSWORD = "Kavach-preview-2026";
const DEVTOOLS_PORT = 9300 + Math.floor(Math.random() * 500);
const AXE = readFileSync(join(HERE, "vendor", "axe.min.js"), "utf8");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
const children = [];
const sockets = [];

function check(name, ok, detail = "") {
  results.push({ name, ok: !!ok });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`);
}

function startServer(extraArgs) {
  return new Promise((resolve, reject) => {
    const p = spawn(PY, extraArgs, { stdio: ["ignore", "pipe", "pipe"] });
    children.push(p);
    let out = "";
    p.stdout.on("data", (d) => {
      out += d;
      const m = /(?:PREVIEW|Kavach console:) (http:\/\/\S+)/.exec(out);
      if (m) resolve(m[1]);
    });
    p.stderr.on("data", (d) => { out += d; });
    p.on("exit", (code) => reject(new Error(`server exited ${code}: ${out.slice(-500)}`)));
    setTimeout(() => reject(new Error("server did not start: " + out.slice(-500))), 120000).unref();
  });
}

async function startEdge() {
  const profile = mkdtempSync(join(tmpdir(), "kavach-e2e-"));
  const p = spawn(EDGE, ["--headless=new", "--disable-gpu", `--remote-debugging-port=${DEVTOOLS_PORT}`,
    `--user-data-dir=${profile}`, "--no-first-run", `--window-size=${WINDOW}`, "about:blank"], { stdio: "ignore" });
  children.push(p);
  for (let i = 0; i < 100; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${DEVTOOLS_PORT}/json/list`)).json();
      const page = list.find((t) => t.type === "page");
      if (page) return page.webSocketDebuggerUrl;
    } catch (_) { /* not up yet */ }
    await sleep(200);
  }
  throw new Error("Edge DevTools did not start");
}

class Cdp {
  constructor(url) { this.url = url; this.id = 0; this.wait = new Map(); this.errors = []; }
  open() {
    return new Promise((resolve, reject) => {
      this.ws = new WebSocket(this.url);
      sockets.push(this.ws);
      this.ws.onopen = resolve;
      this.ws.onerror = reject;
      this.ws.onmessage = (m) => {
        const msg = JSON.parse(m.data);
        if (msg.id && this.wait.has(msg.id)) { this.wait.get(msg.id)(msg); this.wait.delete(msg.id); }
        if (msg.method === "Runtime.exceptionThrown") this.errors.push(msg.params.exceptionDetails.text);
        if (msg.method === "Runtime.consoleAPICalled" && msg.params.type === "error")
          this.errors.push(msg.params.args.map((a) => a.value).join(" "));
        if (msg.method === "Log.entryAdded" && msg.params.entry.level === "error") {
          const t = msg.params.entry.text || "";
          // 401s are expected: the page asks /api/me before anyone signs in.
          if (!/favicon|401 \(Unauthorized\)/.test(t + (msg.params.entry.url || ""))) this.errors.push(t);
        }
      };
    });
  }
  send(method, params = {}, timeoutMs = 45000) {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params }));
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => { this.wait.delete(id); reject(new Error(`DevTools ${method} gave no answer in ${timeoutMs / 1000} s`)); }, timeoutMs);
      t.unref();
      this.wait.set(id, (msg) => { clearTimeout(t); resolve(msg); });
    });
  }
  async js(expr) {
    const r = await this.send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
    if (r.result.exceptionDetails) throw new Error("page JS failed: " + r.result.exceptionDetails.text + " in " + expr.slice(0, 120));
    return r.result.result.value;
  }
  async until(expr, ms = 15000) {
    const end = Date.now() + ms;
    while (Date.now() < end) { if (await this.js(expr)) return true; await sleep(150); }
    return false;
  }
  async shot(name) {
    if (!SHOTS) return;
    mkdirSync(SHOTS, { recursive: true });
    const r = await this.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
    writeFileSync(join(SHOTS, name + ".png"), Buffer.from(r.result.data, "base64"));
  }
  async axe(label) {
    if (!(await this.js("typeof window.axe !== 'undefined'"))) await this.js(AXE + ";true");
    const res = await this.js(`axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"] } })
      .then(r => r.violations.map(v => ({ id: v.id, impact: v.impact, n: v.nodes.length, where: v.nodes.slice(0, 2).map(x => x.target.join(" ")) })))`);
    check(`accessibility (axe, WCAG 2.1 AA): ${label}`, res.length === 0,
      res.map((v) => `${v.id}/${v.impact} x${v.n} at ${v.where.join(", ")}`).join(" | "));
  }
}

const click = (sel) => `(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) return false; e.click(); return true; })()`;
// In parentheses: `${text(sel)}.startsWith(x)` must call startsWith on the text, not on the "" fallback.
const text = (sel) => `((document.querySelector(${JSON.stringify(sel)}) || {}).textContent || "")`;
const visible = (sel) => `(() => { const e = document.querySelector(${JSON.stringify(sel)}); return !!e && !e.closest("[hidden]") && e.offsetParent !== null; })()`;

async function signIn(cdp, name, password) {
  await cdp.until(visible("#login-form"));
  await cdp.js(`document.querySelector('#login-name').value = ${JSON.stringify(name)};
    document.querySelector('#login-password').value = ${JSON.stringify(password)};
    document.querySelector('#login-form').requestSubmit(); true`);
  return cdp.until(`document.querySelector('#user-name').textContent === ${JSON.stringify(name)} && ${visible("#console-view")}`);
}
async function signOut(cdp) {
  await cdp.js(click("#logout-btn"));
  return cdp.until(visible("#login-form"));
}
async function setTheme(cdp, theme) {
  await cdp.js(`document.documentElement.setAttribute('data-theme', '${theme}'); true`);
  await sleep(150);
}

// ======================================================================= preview
async function preview() {
  const url = await startServer(["tools/console_preview.py", "--no-browser", "--port", "0", "--step", "0.2", "--emit-markup"]);
  const cdp = new Cdp(await startEdge());
  await cdp.open();
  await cdp.send("Runtime.enable"); await cdp.send("Log.enable"); await cdp.send("Page.enable");
  await cdp.send("Page.navigate", { url });

  // --- sign in
  check("sign-in page shown first", await cdp.until(visible("#login-form")));
  await setTheme(cdp, "light"); await cdp.axe("sign-in, light");
  await setTheme(cdp, "dark"); await cdp.axe("sign-in, dark");
  await setTheme(cdp, "light");
  // The preview has no SSO: the button stays hidden. Show it for a moment to audit how it looks when SSO is set up.
  check("no SSO button when single sign-on is not set up", !(await cdp.js(visible("#sso-link"))));
  await cdp.js(`document.querySelector('#sso-block').hidden = false; true`);
  check("SSO button goes to /auth/login", await cdp.js(`document.querySelector('#sso-link').getAttribute('href') === '/auth/login'`));
  await cdp.axe("sign-in with SSO button, light");
  await setTheme(cdp, "dark"); await cdp.axe("sign-in with SSO button, dark"); await setTheme(cdp, "light");
  await cdp.js(`document.querySelector('#sso-block').hidden = true; true`);
  await cdp.send("Page.navigate", { url: url + "?sso=denied" }); // as the SSO callback sends a refused person back
  await sleep(800);
  check("a refused SSO sign-in shows a fixed message", await cdp.until(`${text("#login-error")}.startsWith('Your single sign-on account has no role')`));
  check("the SSO code is removed from the address", await cdp.js(`location.search === ''`));
  await cdp.js(`document.querySelector('#login-name').value='approver'; document.querySelector('#login-password').value='wrong-password-9';
    document.querySelector('#login-form').requestSubmit(); true`);
  check("wrong password is refused with a clear message", await cdp.until(`${text("#login-error")}.startsWith('The name or password')`));
  check("password field is cleared after a failed sign-in", await cdp.js(`document.querySelector('#login-password').value === ''`));
  check("approver signs in", await signIn(cdp, "approver", PREVIEW_PASSWORD));
  const state = await cdp.js(`fetch('/api/state').then(r => r.json())`);

  // --- live page
  check("page draws every scene from the API", await cdp.until(`document.querySelectorAll('.scene').length === ${state.scenes.length}`));
  check("scene titles come from the catalogue", await cdp.js(`[...document.querySelectorAll('.scene .title')].map(e => e.textContent).join('|')`)
    === state.scenes.map((s) => s.title).join("|"));
  check("target comes from the config", (await cdp.js(text("#target-line"))).includes(state.target.namespace));
  check("cluster status shown", await cdp.until(`${text("#cluster-chip")} === 'Cluster ready'`));
  check("pods table filled", await cdp.until(`document.querySelectorAll('#pods tr').length === 4`));
  check("HTML in agent output stays text", await cdp.until(`document.querySelector('#log').textContent.includes('<img src=x')`)
    && await cdp.js(`!document.querySelector('#log img') && !document.querySelector('#log b') && !window.__xss`));
  await cdp.axe("live, idle, light");
  await cdp.shot("1-live");

  // --- decision
  await cdp.js(click(".scene:nth-child(2) .act .btn"));
  check("decision panel opens", await cdp.until(visible("#dec-body")));
  check("gate band announces the request", await cdp.until(visible("#gate")) && (await cdp.js(text("#gate-what"))).startsWith("Quarantine the pod"));
  check("decision shows action, risk and target", (await cdp.js(text("#dec-action"))) === "Quarantine the pod"
    && (await cdp.js(text("#dec-risk"))).includes("high risk") && (await cdp.js(text("#dec-target"))).includes("batch-0"));
  check("decision shows each safety check", await cdp.js(`document.querySelectorAll('#dec-checks li').length`) === 3);
  check("a guard warning is shown in amber", await cdp.js(`!!document.querySelector('#dec-checks li.warned .warnmark')`)
    && (await cdp.js(text("#dec-checks li.warned"))).includes("possible prompt injection"));
  check("decision shows similar incidents", (await cdp.js(text("#dec-similar"))).includes("isolate_pod"));
  check("countdown runs", await cdp.until(`/^\\d+:\\d\\d$/.test(${text("#ring-t")})`));
  check("incident rail shows the step that waits", await cdp.until(`(document.querySelector('.incident .rail li.active .lbl') || {}).textContent === 'Approved'`));
  check("incident says it waits for a decision", (await cdp.js(text(".incident .chip"))).startsWith("Waiting for a decision"));
  check("run buttons are locked while a scene runs", await cdp.js(`document.querySelector('#run-all').disabled`));
  await cdp.axe("live, decision open, light");
  await setTheme(cdp, "dark"); await cdp.axe("live, decision open, dark"); await cdp.shot("2-decision-dark"); await setTheme(cdp, "light");
  await cdp.shot("2-decision");
  await cdp.js(`document.querySelector('#dec-note').value = 'Scan confirmed in Hubble'; true`);
  await cdp.js(click("#approve-btn"));
  check("high risk asks for a second confirmation", await cdp.until(`document.querySelector('#confirm-dlg').open`));
  await cdp.axe("confirm dialog");
  await cdp.js(click("#confirm-ok"));
  check("scene 2 passes after approval", await cdp.until(`(document.querySelector('.scene:nth-child(2) .chip') || {}).textContent === 'Passed'`));
  check("all six rail plates done", await cdp.until(`document.querySelectorAll('.incident .rail li.done').length === 6`));
  check("gate band closes", await cdp.until(`!${visible("#gate")}`));
  check("log shows a clean receipt line", await cdp.until(`(document.querySelector('#log .receipt .chip') || {}).textContent === 'Fixed and verified'`));
  await cdp.js(click(".incident .incident-foot .btn"));
  check("receipt opens", await cdp.until(`document.querySelector('#receipt-dlg').open`));
  const receipt = await cdp.js(text("#receipt-body"));
  check("receipt names the signed-in approver", receipt.includes("approved by approver (approver) (Kavach console)"));
  check("receipt carries the approver's note", receipt.includes("Note from the approver: Scan confirmed in Hubble"));
  await cdp.axe("receipt dialog");
  await cdp.shot("3-receipt");
  await cdp.js(`document.querySelector('#receipt-dlg').close(); true`);

  // --- incidents, guard, evidence
  await cdp.js(`location.hash = '#/incidents'; true`);
  check("incidents page lists recorded runs", await cdp.until(`document.querySelectorAll('#runs li button').length > 0`));
  await cdp.js(click("#runs button"));
  check("a recorded run shows its incidents with rails", await cdp.until(`document.querySelectorAll('#hist-incidents .rail').length > 0`));
  await cdp.axe("incidents");
  await cdp.js(`location.hash = '#/guard'; true`);
  await cdp.js(`document.querySelector('#check-cmd').value = 'kubectl delete namespace kube-system'; document.querySelector('#check-form').requestSubmit(); true`);
  check("guard denies a protected-namespace delete", await cdp.until(`(document.querySelector('#check-result .verdict') || {}).textContent === 'Denied'`));
  await cdp.js(`document.querySelector('#check-cmd').value = 'kubectl get pods -n shop'; document.querySelector('#check-form').requestSubmit(); true`);
  check("guard allows a read-only command", await cdp.until(`(document.querySelector('#check-result .verdict') || {}).textContent === 'Allowed'`));
  await cdp.axe("guard tools");
  await cdp.js(`location.hash = '#/evidence'; true`);
  check("self-test table filled", await cdp.until(`document.querySelectorAll('#selftest tr').length > 0`));
  await cdp.axe("evidence");
  check("an approver cannot open the admin page", await cdp.js(`location.hash = '#/admin'; new Promise(r => setTimeout(() => r(location.hash === '#/live'), 300))`));

  // --- roles
  check("sign out returns to the sign-in page", await signOut(cdp));
  check("sign-out clears the previous person's data", await cdp.js(`document.querySelectorAll('.incident').length === 0 && !document.querySelector('#log .receipt')`));
  check("viewer signs in", await signIn(cdp, "viewer", PREVIEW_PASSWORD));
  check("viewer has no run buttons", await cdp.until(`document.querySelectorAll('.scene').length > 0`)
    && await cdp.js(`document.querySelectorAll('.scene .act').length === 0 && document.querySelector('#run-all').hidden`));
  check("viewer cannot switch the mode", await cdp.js(`[...document.querySelectorAll('#mode-seg button')].every(b => b.disabled)`));
  const errorsBefore = cdp.errors.length;
  const forbidden = await cdp.js(`fetch('/api/run', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{"scenes":[1]}'}).then(r => r.status)`);
  check("the server refuses a viewer's action even without the page", forbidden === 403);
  await sleep(300);
  const extra = cdp.errors.splice(errorsBefore); // the 403 above is expected; anything else still fails the run
  cdp.errors.push(...extra.filter((e) => !/403 \(Forbidden\)/.test(e)));
  await signOut(cdp);
  check("admin signs in", await signIn(cdp, "admin", PREVIEW_PASSWORD));
  await cdp.js(`location.hash = '#/admin'; true`);
  check("admin sees the accounts", await cdp.until(`document.querySelectorAll('#users tr').length === 4`));
  await cdp.js(`document.querySelector('#nu-name').value='e2e-user'; document.querySelector('#nu-pass').value='Long-enough-pass-1';
    document.querySelector('#nu-role').value='operator'; document.querySelector('#add-user-form').requestSubmit(); true`);
  check("admin adds an account", await cdp.until(`document.querySelectorAll('#users tr').length === 5`));
  check("console audit log records the actions", await cdp.until(`${text("#caudit")}.includes('user add') && ${text("#caudit")}.includes('approve')`));
  await cdp.axe("accounts and audit, light");
  await setTheme(cdp, "dark"); await cdp.axe("accounts and audit, dark"); await setTheme(cdp, "light");
  await cdp.shot("4-admin");

  // --- small screens
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  await cdp.js(`location.hash = '#/live'; true`);
  await sleep(400);
  check("phone width: no sideways scrolling", await cdp.js(`document.documentElement.scrollWidth <= window.innerWidth + 1`),
    String(await cdp.js("document.documentElement.scrollWidth")));
  await cdp.shot("5-phone");
  await cdp.send("Emulation.clearDeviceMetricsOverride");

  check("no JavaScript or CSP errors in the page", cdp.errors.length === 0, cdp.errors.join(" | "));
  const failed = results.filter((r) => !r.ok).length;
  console.log(`\n${results.length - failed}/${results.length} browser checks passed`);
  return failed ? 1 : 0;
}

// ========================================================================== live
async function live() {
  const dir = mkdtempSync(join(tmpdir(), "kavach-live-"));
  const usersFile = join(dir, "users.json");
  const password = `Live-e2e-${Date.now()}`;
  const add = spawnSync(PY, ["-m", "kavach", "users", "--file", usersFile, "add", "e2e-approver", "--role", "approver",
    "--password-stdin"], { input: password + "\n", encoding: "utf8" });
  if (add.status !== 0) throw new Error("could not create the test account: " + add.stdout + add.stderr);
  const url = await startServer(["-W", "ignore", "-m", "kavach", "--config", "deploy/config.json", "ui", "--no-browser",
    "--port", "0", "--sie", LIVE_SIE, "--users", usersFile]);
  const cdp = new Cdp(await startEdge());
  await cdp.open();
  await cdp.send("Runtime.enable"); await cdp.send("Log.enable"); await cdp.send("Page.enable");
  if (RECORD) {
    mkdirSync(join(RECORD, "frames"), { recursive: true });
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1920, height: 1080, deviceScaleFactor: 1, mobile: false });
    // A fixed screenshot loop, not Page.startScreencast: headless Edge sent screencast frames only when a
    // screenshot was taken (found 2026-12-03: 21 frames in 8 minutes).
    recorder = (async () => {
      let last = "";
      while (recording) {
        const started = Date.now();
        try {
          const r = await cdp.send("Page.captureScreenshot", { format: "jpeg", quality: 70 }, 10000);
          if (r.result && r.result.data && r.result.data !== last) {
            last = r.result.data;
            const f = join(RECORD, "frames", `${String(frames.length).padStart(6, "0")}.jpg`);
            writeFileSync(f, Buffer.from(last, "base64"));
            frames.push({ file: f, t: started / 1000 });
          }
        } catch (_) { /* the page is navigating: try again */ }
        await sleep(Math.max(0, 250 - (Date.now() - started)));
      }
    })();
  }
  await cdp.send("Page.navigate", { url });
  mark("sign-in page");
  check("live: approver signs in", await signIn(cdp, "e2e-approver", password));
  check("live: cluster ready", await cdp.until(`${text("#cluster-chip")} === 'Cluster ready'`, 60000), await cdp.js(`document.querySelector('#cluster-chip').title`));
  check("live: real pods listed", await cdp.until(`document.querySelectorAll('#pods tr').length >= 4`, 30000));
  const scenes = (await cdp.js(`fetch('/api/state').then(r => r.json())`)).scenes;
  await cdp.shot("live-0-start");
  mark("console ready");
  if (RECORD) await sleep(3000);
  for (const n of LIVE_SCENES) {
    const scene = scenes.find((s) => s.n === n);
    const started = Date.now();
    await cdp.until(`!document.querySelector('#run-all').disabled`, 60000);
    await cdp.js(`fetch('/api/me').then(() => true)`); // keep the session fresh
    await cdp.js(click(`.scene:nth-child(${n}) .act .btn`));
    mark(`scene ${n} start`);
    let approvals = 0, unexpected = 0, status = "";
    const end = Date.now() + 15 * 60 * 1000;
    while (Date.now() < end) {
      const a = await cdp.js(`fetch('/api/state').then(r => r.json()).then(s => s.approval)`);
      if (a && await cdp.js(visible("#dec-body"))) {
        const ok = scene.expect_approvals.some((e) => e.remedy === a.remedy && a.subject.startsWith(e.subject));
        await cdp.shot(`live-${n}-request-${approvals + unexpected + 1}`);
        mark(`scene ${n} request ${a.remedy} ${a.subject}`);
        if (PACE_MS) await sleep(PACE_MS);
        await cdp.js(`document.querySelector('#dec-note').value = ${JSON.stringify(ok ? "expected for this scene" : "not expected for this scene: rejected by the test")}; true`);
        if (ok) {
          approvals++;
          await cdp.js(click("#approve-btn"));
          if (await cdp.until(`document.querySelector('#confirm-dlg').open`, 1500)) await cdp.js(click("#confirm-ok"));
        } else {
          unexpected++;
          await cdp.js(click("#reject-btn"));
        }
        console.log(`      scene ${n}: ${ok ? "approved" : "REJECTED (unexpected)"} ${a.remedy} on ${a.subject}`);
        mark(`scene ${n} ${ok ? "approved" : "rejected"}`);
        await cdp.until(`!${visible("#dec-body")}`, 20000);
      }
      status = await cdp.js(`(document.querySelector('.scene:nth-child(${n}) .chip') || {}).textContent`);
      if ((Date.now() - started) % 30000 < 1100) console.log(`      ... scene ${n}: ${status}, ${Math.round((Date.now() - started) / 1000)} s`);
      if (!["Running", "Not run"].includes(status) && await cdp.js(`document.querySelector('#stop-btn').disabled`)) break;
      await sleep(1000);
    }
    mark(`scene ${n} end ${status}`);
    if (RECORD) await sleep(4000);
    await cdp.shot(`live-${n}-end`);
    const secs = Math.round((Date.now() - started) / 1000);
    const want = scene.title === "Summary" ? "Done" : "Passed";
    check(`live: scene ${n} ends ${want}, every request expected`, status === want && unexpected === 0,
      `${status}, ${approvals} approved, ${unexpected} unexpected, ${secs} s`);
  }
  const st = await cdp.js(`fetch('/api/state').then(r => r.json())`);
  console.log(`      run: ${st.run}; incidents: ${st.incidents.map((i) => i.outcome).join(", ")}; SIE: ${JSON.stringify(st.sie)}`);
  await cdp.axe("live run, light");
  check("live: no JavaScript or CSP errors in the page", cdp.errors.length === 0, cdp.errors.join(" | "));
  const failed = results.filter((r) => !r.ok).length;
  console.log(`\n${results.length - failed}/${results.length} live browser checks passed`);
  if (RECORD) {
    recording = false;
    await recorder;
    if (frames.length) frames.push({ file: frames[frames.length - 1].file, t: Date.now() / 1000 }); // the end time
    writeFileSync(join(RECORD, "recording.json"), JSON.stringify({ run: st.run, frames, marks,
      checks: results, incidents: st.incidents, sie: st.sie }, null, 1));
    console.log(`      recording: ${frames.length} frames in ${RECORD}`);
  }
  return failed ? 1 : 0;
}

let code = 1;
try { code = await (LIVE ? live() : preview()); } catch (e) { console.error("E2E ERROR:", e.message); code = 1; }
// Close the DevTools socket before exit: exiting with it open crashes libuv on Windows.
for (const ws of sockets) { try { ws.close(); } catch (_) { /* already closed */ } }
await sleep(300);
for (const c of children) { try { c.kill(); } catch (_) { /* already gone */ } }
process.exitCode = code;
