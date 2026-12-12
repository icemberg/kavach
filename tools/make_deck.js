// The Kavach product deck (PowerPoint). Run through tools/make_deck.py, which writes the data file first.
//   node tools/make_deck.js <deck_data.json> <out.pptx>
// Structured deck: theme colours and fonts, slide layouts with placeholders, sections, speaker notes.
const fs = require("fs");
const path = require("path");
const pptxgen = require("pptxgenjs");

const [, , dataPath, outPath] = process.argv;
const D = JSON.parse(fs.readFileSync(dataPath, "utf8"));
const ICONS = path.join(path.dirname(dataPath), "icons");
const icon = (name) => path.join(ICONS, `${name}.png`);

const THEME = {
  name: "Kavach",
  headFontFace: "Calibri",
  bodyFontFace: "Calibri",
  colors: {
    dk1: "0E1216", lt1: "E8ECF0", dk2: "161B21", lt2: "BCC5CF",
    accent1: "D99C55", accent2: "52C48F", accent3: "F07A6E", accent4: "8F5410", accent5: "8D98A5", accent6: "2A323C",
    hlink: "D99C55", folHlink: "BCC5CF",
  },
};
const HEX = THEME.colors;

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.333 x 7.5 in
pres.theme = { headFontFace: THEME.headFontFace, bodyFontFace: THEME.bodyFontFace };
pres.title = "Kavach: the Kubernetes on-call agent that proves a fix before it touches your cluster";
pres.author = "icemberg";
pres.subject = "Product deck";
const C = pres.SchemeColor;
const LIGHT = C.background1, MUTED = C.background2, BG = C.text1, CARD = C.text2;
const BRONZE = C.accent1, GREEN = C.accent2, RED = C.accent3, GREY = C.accent5;
const MONO = "Courier New";

// ---------------------------------------------------------------- layouts
const footer = () => ({ text: { text: "Kavach · the on-call agent for Kubernetes · github.com/icemberg/kavach",
  options: { x: 0.6, y: 6.98, w: 9, h: 0.3, fontSize: 10, color: GREY, margin: 0 } } });
pres.defineSlideMaster({
  title: "CONTENT",
  background: { color: HEX.dk1 },
  objects: [
    { placeholder: { options: { name: "kicker", type: "body", x: 0.6, y: 0.38, w: 12.1, h: 0.35, fontSize: 13, bold: true, align: "left",
      color: BRONZE, charSpacing: 2, margin: 0, valign: "top" }, text: "" } },
    { placeholder: { options: { name: "title", type: "title", x: 0.6, y: 0.72, w: 12.1, h: 0.9, fontSize: 34, bold: true, align: "left",
      color: LIGHT, margin: 0, valign: "top" }, text: "" } },
    footer(),
  ],
  slideNumber: { x: 12.25, y: 6.98, w: 0.5, h: 0.3, fontSize: 10, color: GREY, align: "right" },
});
pres.defineSlideMaster({
  title: "TITLE",
  background: { color: HEX.dk1 },
  objects: [
    { placeholder: { options: { name: "title", type: "title", x: 0.9, y: 3.35, w: 11.5, h: 1.3, fontSize: 72, bold: true, align: "left",
      color: LIGHT, margin: 0, valign: "top" }, text: "" } },
    { placeholder: { options: { name: "subtitle", type: "body", x: 0.9, y: 4.65, w: 11.5, h: 0.6, fontSize: 28, color: MUTED, align: "left",
      margin: 0, valign: "top" }, text: "" } },
  ],
});

// ---------------------------------------------------------------- helpers (fresh option objects every call)
let n = 0;
const name = (k) => `${k}-${++n}`;
function card(s, x, y, w, h, opts = {}) {
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, rectRadius: 0.08, objectName: name("card"),
    fill: { color: opts.fill || CARD }, line: { color: opts.line || HEX.accent6, width: opts.lineW || 1 } });
}
function txt(s, text, x, y, w, h, o = {}) {
  s.addText(text, { x, y, w, h, isTextBox: true, margin: 0, valign: o.valign || "top", objectName: name("text"),
    fontSize: o.size || 15, bold: !!o.bold, italic: !!o.italic, color: o.color || LIGHT, align: o.align || "left",
    fontFace: o.font, paraSpaceAfter: o.after, lineSpacingMultiple: o.lsm, charSpacing: o.cs });
}
function img(s, file, x, y, w, h) { s.addImage({ path: file, x, y, w, h, objectName: name("image") }); }
function slide(sectionTitle, kicker, title, notes) {
  const s = pres.addSlide({ masterName: "CONTENT", sectionTitle });
  s.addText(kicker.toUpperCase(), { placeholder: "kicker" });
  s.addText(title, { placeholder: "title" });
  s.addNotes(notes);
  return s;
}
function tag(s, label, x, y, color) {
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w: 0.95, h: 0.32, rectRadius: 0.06, objectName: name("tag"),
    fill: { color: color || GREEN }, line: { color: color || GREEN, width: 0.5 } });
  txt(s, label, x, y, 0.95, 0.32, { size: 11, bold: true, color: BG, align: "center", valign: "middle", font: MONO });
}

function shortCause(t) {  // the first clause that ends within 170 characters, never a cut word
  const cut = t.slice(0, 170);
  const at = Math.max(cut.lastIndexOf(", while"), cut.lastIndexOf(". "), cut.lastIndexOf("; "));
  return at > 60 ? t.slice(0, at) + "." : cut.slice(0, cut.lastIndexOf(" ")) + "…";
}

// ================================================================ 1. title
pres.addSection({ title: "Kavach" });
{
  const s = pres.addSlide({ masterName: "TITLE", sectionTitle: "Kavach" });
  img(s, icon("logo"), 0.9, 1.25, 1.55, 1.81);
  s.addText("Kavach", { placeholder: "title" });
  s.addText("Proves a fix before it touches your cluster", { placeholder: "subtitle" });
  txt(s, "It fixes what it can prove, and it asks a person when it cannot.", 0.9, 5.45, 11.5, 0.5, { size: 22, italic: true, color: BRONZE });
  txt(s, "Open source · Apache-2.0 · github.com/icemberg/kavach", 0.9, 6.6, 11.5, 0.4, { size: 14, color: GREY });
  s.addNotes("Kavach means armour. It is an on-call agent for Kubernetes: it finds the problem, fixes it safely, and proves that the fix worked. When it cannot prove a fix, it asks a person.");
}

// ================================================================ 2-3. problem
pres.addSection({ title: "The problem" });
{
  const s = slide("The problem", "The problem", "A Kubernetes cluster breaks at night",
    "At two in the morning the pager rings. An engineer finds the cause by hand, applies a fix, and hopes that it worked. There is rarely any proof.");
  img(s, icon("moon"), 0.6, 2.05, 0.95, 0.95);
  txt(s, "02:00", 1.75, 1.9, 3.6, 1.2, { size: 80, bold: true });
  txt(s, "The pager rings. An engineer finds the cause by hand, applies a fix, and hopes that it worked.", 0.6, 3.45, 4.6, 1.6, { size: 20, color: MUTED, lsm: 1.1 });
  txt(s, "Often with no proof that the fix worked.", 0.6, 5.25, 4.6, 0.8, { size: 20, bold: true, color: BRONZE });
  const items = [["bolt", "An attack", "A compromised pod scans or floods the shop"],
    ["memory", "A pod that crashes", "Out of memory, a bad image, a failing probe"],
    ["disk", "A full disk", "Logs or data fill the volume until the pod is evicted"],
    ["node", "A service stops answering", "No endpoints, refused or slow connections"]];
  items.forEach(([ic, h, p], i) => {
    const x = 5.75 + (i % 2) * 3.55, y = 1.95 + Math.floor(i / 2) * 2.45;
    card(s, x, y, 3.3, 2.2);
    img(s, icon(ic), x + 0.3, y + 0.3, 0.7, 0.7);
    txt(s, h, x + 0.3, y + 1.1, 2.8, 0.45, { size: 18, bold: true });
    txt(s, p, x + 0.3, y + 1.55, 2.8, 0.6, { size: 14, color: MUTED });
  });
}
{
  const s = slide("The problem", "The gap", "Most tools stop halfway",
    "Monitoring tells you that something is wrong. An AI assistant explains it, or suggests a command. Then a tired person still has to act, and hope. And an AI that can change your cluster is a new risk of its own. Kavach closes the loop.");
  const boxes = [["MONITORING", "tells you", false], ["AI ASSISTANT", "explains, suggests a command", false], ["A TIRED PERSON", "acts at 2 a.m., and hopes", true]];
  boxes.forEach(([who, does, bad], i) => {
    const x = 0.6 + i * 4.2;
    card(s, x, 1.95, 3.6, 1.85, bad ? { line: RED, lineW: 2 } : {});
    txt(s, who, x + 0.3, 2.2, 3.0, 0.35, { size: 13, color: GREY, font: MONO });
    txt(s, does, x + 0.3, 2.6, 3.0, 1.0, { size: 24, bold: true, color: bad ? RED : LIGHT });
    if (i < 2) txt(s, "→", x + 3.62, 2.45, 0.55, 0.8, { size: 36, color: BRONZE, align: "center" });
  });
  card(s, 0.6, 4.15, 12.1, 0.95, { line: RED, lineW: 2 });
  txt(s, "And an AI that can change your cluster is a new risk of its own.", 0.95, 4.15, 11.5, 0.95, { size: 22, color: RED, valign: "middle" });
  card(s, 0.6, 5.4, 12.1, 1.25, { line: GREEN, lineW: 2 });
  img(s, icon("check"), 0.85, 5.6, 0.85, 0.85);
  txt(s, [{ text: "Kavach closes the loop. ", options: { bold: true, color: GREEN } },
    { text: "It finds the cause, fixes safely, proves the fix on the live cluster, and undoes it if it does not hold. Anything risky waits for a person.", options: { color: LIGHT } }],
  1.95, 5.4, 10.5, 1.25, { size: 18, valign: "middle" });
}

{
  const s = slide("The problem", "What makes it different", "Proves a fix before it touches your cluster",
    "We compared sixteen tools before we claimed anything: k8sgpt, HolmesGPT, Robusta, Komodor, Kubernaut, Azure SRE Agent, AWS DevOps Agent, PagerDuty, Cleric and others. We did not find these four in any of them. First, every fix is proved before a person approves it, and anyone can check the proof offline. Second, accuracy is measured on a public benchmark. Third, an attacker's text in a log has no channel to the model that plans. Fourth, Kavach attacks its own guards every six hours and loses its autonomy if one got weaker.");
  const items = [["shield", "Proof first", "In a copy of the workload, on recorded attack traffic, or a server dry run. A proof bundle anyone can check offline."],
    ["chart", "Measured in public", "Cloud-OpsBench: 0.90 joint accuracy on 40 cases never seen, 0.93 over 120. The paper's best agent: 0.78."],
    ["lock", "No injection channel", "Logs and events reach its AI only as typed fields. Attack texts that reached it: 227/240 → 0/240."],
    ["target", "Self red team", "Attacks its own guards every 6 hours. A weaker guard takes away all autonomy."]];
  items.forEach(([ic, h, p], i) => {
    const x = 0.6 + i * 3.08;
    card(s, x, 1.95, 2.88, 3.55);
    img(s, icon(ic), x + 0.3, 2.2, 0.8, 0.8);
    txt(s, h, x + 0.3, 3.15, 2.4, 0.45, { size: 19, bold: true });
    txt(s, p, x + 0.3, 3.65, 2.35, 1.8, { size: 13.5, color: MUTED });
  });
  txt(s, "Not found in any of the 16 tools we compared first. Also: fixes for Argo CD or Flux objects go to a pull request or a merge request, and fixes learned from people pass the same proof.",
    0.6, 5.8, 12.1, 0.8, { size: 15, color: BRONZE });
}
{
  const s = slide("The problem", "For the developer on call", "What changes every day",
    "This is what Kavach changes for the person who carries the pager. One incident with the cause, the evidence and a proved fix, approved with one click. The deploy or edit that caused it. The exact cause when a restart cannot help. A pull request when GitOps owns the object. A bad manifest stopped in CI. A fix that is verified, and undone if it does not hold.");
  const head = { bold: true, color: BRONZE, fill: { color: BG }, fontSize: 13 };
  const rows = [["2 a.m.: five dashboards and a guess", "one incident: the cause, the evidence and a proved fix; one click to approve"],
    ["“What changed?”", "the Argo CD or Flux deploy, the Git revision, who edited it, and the diff"],
    ["Restart the pod and hope", "the exact cause when a restart cannot help (selector typo, missing Secret, full quota)"],
    ["GitOps undoes your live fix", "a pull request (GitHub) or a merge request (GitLab)"],
    ["A bad manifest reaches production", "kavach check-change in CI, against the live cluster (3/3 planted faults found)"],
    ["Did the fix really work?", "verified on the cluster, and undone if it does not hold"]];
  s.addTable([[{ text: "TODAY, BY HAND", options: head }, { text: "WITH KAVACH", options: head }],
    ...rows.map(([a, b]) => [{ text: a, options: { color: MUTED } }, { text: b, options: { color: GREEN } }])],
  { x: 0.6, y: 1.9, w: 12.1, colW: [4.3, 7.8], fontSize: 15, fill: { color: CARD }, border: { type: "solid", pt: 0.75, color: HEX.accent6 },
    rowH: 0.58, valign: "middle", margin: 0.1, objectName: name("table") });
  txt(s, "For the team: 0 OOM kills with Kavach and 4 without on the same fault · a person approves every change · a receipt and a hash-chained audit log for each incident",
    0.6, 6.15, 12.1, 0.5, { size: 14, color: MUTED });
}

// ================================================================ 4-9. product
pres.addSection({ title: "The product" });
{
  const s = slide("The product", "Meet Kavach", "An on-call agent that proves its fixes",
    "Workflow, input, action and proof. These four lines are also the first lines of the README.");
  const cols = [["person", "Workflow", "The on-call job an engineer does by hand: find the problem, fix it, prove it."],
    ["eye", "Input", "Hubble flows, kernel packet counters, pod status, events, logs, Service endpoints, CPU, memory, disk and nodes."],
    ["shield", "Action", "17 detectors (20 exist), the root cause, a reversible fix from a fixed catalogue, guards and a dry run, then a person approves."],
    ["check", "Proof", "Checked on the live cluster, undone if it does not hold, a plain-English receipt, and a proof file anyone can check."]];
  cols.forEach(([ic, h, p], i) => {
    const x = 0.6 + i * 3.1;
    card(s, x, 1.95, 2.85, 3.85);
    img(s, icon(ic), x + 0.3, 2.25, 0.85, 0.85);
    txt(s, h, x + 0.3, 3.3, 2.3, 0.5, { size: 22, bold: true, color: BRONZE });
    txt(s, p, x + 0.3, 3.9, 2.3, 1.8, { size: 15, color: LIGHT, lsm: 1.05 });
  });
  txt(s, "It fixes what it can prove, and it asks a person when it cannot.", 0.6, 6.15, 12.1, 0.5, { size: 20, italic: true, color: BRONZE });
}
{
  const s = slide("The product", "How it works", "Four steps, every time",
    "Watch, understand, fix safely, prove. Each step uses the part that is best at it: detectors, rules and SIE models, a fixed catalogue with guards, and the cluster itself as the judge.");
  const steps = [["eye", "1 · Watch", "17 detectors read flows, packet counters, events, logs and metrics every 15 s, and forecast trends."],
    ["search", "2 · Understand", "One root cause behind many alarms: rules first, then SIE models; an LLM investigator when the rules are not sure."],
    ["shield", "3 · Fix safely", "One of 9 catalogue remedies, each with an undo, checked by guards and an API dry run, then a person approves."],
    ["check", "4 · Prove", "It replays the recorded attack against the new policy and watches the alarms go quiet. If not, it undoes the fix."]];
  steps.forEach(([ic, h, p], i) => {
    const x = 0.6 + i * 3.15;
    card(s, x, 2.0, 2.75, 3.95, i === 3 ? { line: GREEN, lineW: 1.5 } : {});
    img(s, icon(ic), x + 0.3, 2.3, 0.95, 0.95);
    txt(s, h, x + 0.3, 3.45, 2.2, 0.5, { size: 22, bold: true });
    txt(s, p, x + 0.3, 4.05, 2.2, 1.8, { size: 15, color: MUTED, lsm: 1.05 });
    if (i < 3) txt(s, "→", x + 2.77, 3.6, 0.38, 0.6, { size: 26, color: BRONZE, align: "center" });
  });
  txt(s, "The cluster, not a model, decides whether a fix worked.", 0.6, 6.2, 12.1, 0.5, { size: 20, italic: true, color: BRONZE });
}
{
  const s = slide("The product", "Agentic", "An agent, not a dashboard",
    "Kavach runs its own loop every fifteen seconds, without anyone asking. Different parts decide different things. A model never writes a free-form change to the cluster, and the cluster, not a model, says whether a fix worked.");
  img(s, icon("loop"), 0.2, 2.05, 6.2, 4.09);
  const rows = [["Is something wrong?", "17 detectors: every 15 s, no tokens"],
    ["What is the cause?", "rules and SIE models; the LLM investigator when unsure"],
    ["Which fix?", "the fixed catalogue (9); a model may only choose from it"],
    ["Is it safe?", "guards, the API dry run, the injection screen"],
    ["May it run?", "a person"],
    ["Did it work?", "the cluster: replayed traffic, quiet alarms"]];
  const head = { bold: true, color: BRONZE, fill: { color: BG }, fontSize: 13 };
  s.addTable([[{ text: "DECISION", options: head }, { text: "WHO DECIDES", options: head }],
    ...rows.map(([a, b]) => [{ text: a, options: { bold: true, color: LIGHT } }, { text: b, options: { color: MUTED } }])],
  { x: 6.65, y: 2.0, w: 6.05, colW: [2.1, 3.95], fontSize: 15, fill: { color: CARD }, border: { type: "solid", pt: 0.75, color: HEX.accent6 },
    rowH: 0.6, valign: "middle", margin: 0.08, objectName: name("table") });
}
{
  const s = slide("The product", "Agentic · AI investigator on Superlinked SIE", "It investigates like an engineer",
    "When the rules are not sure, Kavach sends an AI investigator, an open model on Superlinked SIE. These are its real tool calls from the live run: it read the Service, the pods and the deployment, and found the typo in the selector. The tools can only read.");
  card(s, 0.6, 1.95, 7.55, 4.7, { fill: BG });
  const lines = [{ text: `model ${D.inv_model} · read-only tools`, options: { color: GREY, breakLine: true } }];
  D.inv_steps.forEach((t) => lines.push({ text: "tool ", options: { color: BRONZE } }, { text: t, options: { color: LIGHT, breakLine: true } }));
  lines.push({ text: " ", options: { breakLine: true } }, { text: "cause: ", options: { color: GREEN } },
    { text: shortCause(D.inv_cause), options: { color: LIGHT } });
  txt(s, lines, 0.9, 2.2, 7.0, 4.3, { size: 14, font: MONO, lsm: 1.1 });
  const side = [[`${D.investigator.solved}/${D.investigator.of}`, `real faults solved on the benchmark (${D.investigator.model})`, GREEN],
    ["read-only", "its tools can only read: the AI cannot change anything", BRONZE],
    [`${D.inv_evidence.filter((e) => e[2]).length} of ${D.inv_evidence.length}`, "evidence quotes found in the real tool output; none found means \"unsure\"", GREEN]];
  side.forEach(([big, label, col], i) => {
    const y = 1.95 + i * 1.6;
    card(s, 8.45, y, 4.25, 1.4);
    txt(s, big, 8.7, y + 0.15, 3.8, 0.6, { size: 30, bold: true, color: col });
    txt(s, label, 8.7, y + 0.75, 3.8, 0.6, { size: 14, color: MUTED });
  });
}
{
  const s = slide("The product", "A real example on a live cluster", "A hacked pod is isolated, and the fix is proved",
    "A compromised pod scans the shop. Kavach catches it in eight seconds, plans to isolate that pod, and waits for a person. After the fix it replays the recorded attack against the new policy: every attack connection is blocked, and no normal connection is cut.");
  s.addShape(pres.shapes.RECTANGLE, { x: 0.58, y: 1.93, w: 7.64, h: 4.73, fill: { color: HEX.accent6 }, line: { color: HEX.accent6, width: 1 }, objectName: name("frame") });
  img(s, D.screenshot, 0.6, 1.95, 7.6, 4.69);
  const stats = [["8 s", "to detect: three detectors agree", BRONZE], ["1 person", "approved the quarantine", BRONZE],
    [`${D.proof.denied}/${D.proof.total}`, "attack connections blocked after the fix", GREEN], [`${D.proof.cut}/${D.proof.benign}`, "normal connections cut", GREEN]];
  stats.forEach(([big, label, col], i) => {
    const y = 1.95 + i * 1.2;
    card(s, 8.5, y, 4.2, 1.05);
    txt(s, big, 8.75, y + 0.1, 1.9, 0.85, { size: 28, bold: true, color: col, valign: "middle" });
    txt(s, label, 10.65, y + 0.1, 1.9, 0.85, { size: 14, color: MUTED, valign: "middle" });
  });
}
{
  const s = slide("The product", "Many kinds of trouble", "Problem → what Kavach does",
    "Each kind of trouble has its own fix, or a clear hand-over to a person when only a person should change it.");
  const tiles = [["radar", "Port scan, SYN, UDP or ICMP flood", "isolate the pod, prove it is blocked", GREEN],
    ["memory", "Memory leak", "raise the limit before the OOM kill", GREEN],
    ["disk", "Disk filling up", "raise the storage limit before eviction", GREEN],
    ["rollback", "Bad software update", "roll it back", GREEN],
    ["typo", "Service selector typo", "the exact edit, to a person", BRONZE],
    ["chart", "Connections fail more and more", "warn before the outage", BRONZE],
    ["tree", "One cause, many alarms", "one incident with the root cause", BRONZE],
    ["node", "A node goes down", "cordon it, after approval", GREEN]];
  tiles.forEach(([ic, what, act, col], i) => {
    const x = 0.6 + (i % 4) * 3.07, y = 1.95 + Math.floor(i / 4) * 2.4;
    card(s, x, y, 2.85, 2.2);
    img(s, icon(ic), x + 0.25, y + 0.25, 0.65, 0.65);
    txt(s, what, x + 0.25, y + 0.98, 2.4, 0.55, { size: 14, color: MUTED });
    txt(s, act, x + 0.25, y + 1.58, 2.4, 0.58, { size: 16, bold: true, color: col });
  });
}

// ================================================================ 10-11. proof
pres.addSection({ title: "Proof and what is new" });
{
  const total = D.faults.length;
  const s = slide("Proof and what is new", "Measured on a live cluster", `${total}/${total} live faults detected, no false alarms`,
    `We caused ${total} kinds of faults on a live cluster. Kavach detected or predicted all of them, from 2 to 108 seconds, and raised no false alarm in ${D.benign[1]} normal checks. The two slow faults were predicted before the outage.`);
  s.addChart(pres.charts.BAR, [{ name: "Seconds to detect", labels: D.faults.map((f) => f[0]), values: D.faults.map((f) => f[1]) }], {
    x: 0.5, y: 1.85, w: 8.6, h: 5.0, barDir: "bar", chartColors: [HEX.accent1], showLegend: false,
    showTitle: true, title: "Seconds from fault to detection", titleColor: HEX.lt2, titleFontSize: 13, titleFontFace: "+mn-lt",
    showValue: true, dataLabelPosition: "outEnd", dataLabelColor: HEX.lt1, dataLabelFontSize: 10, dataLabelFontFace: "+mn-lt",
    catAxisLabelColor: HEX.lt2, catAxisLabelFontSize: 10, catAxisLabelFontFace: "+mn-lt",
    valAxisLabelColor: HEX.accent5, valAxisLabelFontSize: 10, valAxisLabelFontFace: "+mn-lt",
    valGridLine: { color: HEX.accent6, size: 0.5 }, catGridLine: { style: "none" }, barGapWidthPct: 45, objectName: name("chart") });
  const side = [["2–108 s", "from the fault to the alarm", BRONZE], [`${D.benign[0]}/${D.benign[1]}`, "normal checks with a false alarm", GREEN],
    ["2 predicted", "memory leak ~45 s before the OOM kill; failures rising at 26 %, before the outage at 50 %", GREEN]];
  side.forEach(([big, label, col], i) => {
    const y = 1.95 + i * 1.6;
    card(s, 9.4, y, 3.3, 1.4);
    txt(s, big, 9.6, y + 0.12, 2.9, 0.55, { size: 26, bold: true, color: col });
    txt(s, label, 9.6, y + 0.7, 2.9, 0.65, { size: 12, color: MUTED });
  });
}
if (D.prevention.length) {
  const s = slide("Proof and what is new", "Measured on a live cluster · the same faults, side by side", "It prevents the crash",
    `We ran the same faults in two namespaces at the same time, for ${D.prevention_minutes} minutes. In one, Kavach fixed problems on its own, up to medium risk; in the other, no agent ran. An app that needed more memory crashed ${D.prevention[0][2]} times without Kavach and ${D.prevention[0][1]} times with it. A real memory leak only gets more time: Kavach raises the limit once, then hands the leak to a person. The first runs of this test also found three product bugs, fixed before the final run.`);
  const head = { bold: true, color: BRONZE, fill: { color: BG }, fontSize: 14 };
  s.addTable([[{ text: "CRASHES (OOM KILLS OR EVICTIONS)", options: head }, { text: "WITH KAVACH", options: head }, { text: "WITHOUT", options: head }],
    ...D.prevention.map(([what, on, off]) => [{ text: what, options: { color: LIGHT } },
      { text: String(on), options: { color: on === 0 ? GREEN : BRONZE, bold: true, fontSize: 22 } },
      { text: String(off), options: { color: RED, bold: true, fontSize: 22 } }])],
  { x: 0.6, y: 1.95, w: 12.1, colW: [6.5, 2.8, 2.8], fontSize: 17, fill: { color: CARD }, border: { type: "solid", pt: 0.75, color: HEX.accent6 },
    rowH: 0.75, valign: "middle", margin: 0.1, objectName: name("table") });
  txt(s, "A bigger limit prevents the crash when the app needs a known, larger amount. For a real leak it only buys time, so Kavach raises it once and then asks a person.",
    0.6, 5.3, 12.1, 0.7, { size: 16, color: MUTED });
  txt(s, "Source: tools/prevention_eval.py · runs/prevention_eval_*.json · docs/DETECTION_EVAL.md §28", 0.6, 6.2, 12.1, 0.35, { size: 12, color: GREY });
}
{
  const s = slide("Proof and what is new", "What is new", "Four things we did not find in other tools",
    "We checked 16 existing tools before claiming anything. These four are new. Features that others also have, such as verify after a fix, a memory of failed fixes or an audit log, are not claimed as new.");
  const items = [["A proof anyone can check", "Each network fix ships a proof bundle: policies before and after, the recorded flows and a 100-line checker. Plain Python re-checks it, without Kavach or the cluster.", "Closest: policy tools preview inside their own product; no portable proof found"],
    ["It red-teams its own guards", "New fake attacks every 6 hours. If a guard got weaker, Kavach takes away all of its own autonomy until the guards hold again.", "Closest: one-time red-team tools; no scheduled self-test that controls autonomy"],
    ["Floods that flow logs miss", "Kernel packet counters per pod: a ping flood of 408,127 packets showed as only 4 flow events.", "Closest: flow-based tools count events, not packets"],
    ["Evidence the AI cannot fake", "Each quote is looked up in the real tool output. None found means \"unsure\", and a person decides.", "Closest: AI SRE tools show evidence; none found that rejects ungrounded quotes"]];
  items.forEach(([h, p, close], i) => {
    const x = 0.6 + (i % 2) * 6.15, y = 1.9 + Math.floor(i / 2) * 2.3;
    card(s, x, y, 5.95, 2.1);
    tag(s, "NEW", x + 0.3, y + 0.27);
    txt(s, h, x + 1.4, y + 0.22, 4.3, 0.45, { size: 20, bold: true });
    txt(s, p, x + 0.3, y + 0.8, 5.35, 0.95, { size: 14, color: LIGHT });
    txt(s, close, x + 0.3, y + 1.68, 5.35, 0.35, { size: 11, color: GREY, italic: true });
  });
  txt(s, "Checked against 16 tools, among them k8sgpt, HolmesGPT, Robusta, Komodor, Kubernaut, Datadog Bits and Azure SRE Agent.",
    0.6, 6.48, 12.1, 0.3, { size: 11, color: GREY });
}
{
  const inj = (k) => D.injection[k] || [[0, 0], [0, 0]];
  const r4 = inj("injection_test_r4.jsonl"), r3 = inj("injection_test_r3.jsonl"), v2 = inj("injection_heldout_v2.jsonl");
  const s = slide("Proof and what is new", "What is new · 5 and 6", "Two more things, both measured",
    `First: an attacker can write text into logs and events, and that text used to reach the AI investigator. Now the model that plans gets that text only as typed fields: an error class, names the cluster really has, and one-word slots. Attack texts reaching the model fell from ${r4[0][0]} of ${r4[0][1]} to ${r4[1][0]}, and on two sets not used for the design from ${r3[0][0]} to ${r3[1][0]} and from ${v2[0][0]} to ${v2[1][0]}. Second: when a person fixes the same kind of incident twice, Kavach learns the fix, but it may use it only after the guards, a dry run, a person's approval and a live check. On the live cluster a quota fix was learned this way and verified.`);
  const items = [["Prompt injection has no way in", `The investigator's model sees logs, events and commands only as typed fields. Attack texts reaching it: ${r4[0][0]}/${r4[0][1]} → ${r4[1][0]}/${r4[1][1]}; held-out sets ${r3[0][0]}/${r3[0][1]} → ${r3[1][0]}/${r3[1][1]} and ${v2[0][0]}/${v2[0][1]} → ${v2[1][0]}/${v2[1][1]}.`, "Closest: classifiers flag the text but still pass it on"],
    ["It learns fixes, through proof", `A fix two people repeat becomes a candidate. Live: "${D.learned.what || "ResourceQuota pods x2"}" learned, proposed on the 3rd incident, approved, applied and verified.`, "Closest: tools learn from outcomes or responder steps, without a proof gate"]];
  items.forEach(([h, p, close], i) => {
    const x = 0.6 + i * 6.15, y = 1.9;
    card(s, x, y, 5.95, 3.4);
    tag(s, "NEW", x + 0.3, y + 0.27);
    txt(s, h, x + 1.4, y + 0.22, 4.3, 0.45, { size: 20, bold: true });
    txt(s, p, x + 0.3, y + 0.85, 5.35, 1.8, { size: 15, color: LIGHT });
    txt(s, close, x + 0.3, y + 2.85, 5.35, 0.4, { size: 11, color: GREY, italic: true });
  });
  txt(s, "Also new: a fix the AI proposes may only touch the incident's own namespace, workload, pods or node.",
    0.6, 5.65, 12.1, 0.4, { size: 15, color: MUTED });
  txt(s, "Source: tools/structured_injection_eval.py · tools/learning_live.py · docs/DETECTION_EVAL.md §31-§32", 0.6, 6.3, 12.1, 0.35, { size: 12, color: GREY });
}

// ================================================================ 12-14. safety and scale
pres.addSection({ title: "Safety and scale" });
{
  const s = slide("Safety and scale", "Safety model", "Kavach never acts alone on anything risky",
    "Eight guards stand between a plan and the cluster. The model only reads; every change has an undo; and if Kavach's own red team finds a weaker guard, it takes away its own autonomy.");
  const rows = [["shield", "Protected namespaces", "never touches kube-system or other protected namespaces"],
    ["target", "Blast radius", "replays real recent flows; a policy that cuts normal traffic is refused"],
    ["file", "API dry run", "every change is a server-side dry run first"],
    ["stack", "Fixed catalogue", "9 remedies, each with a snapshot and an undo; no delete, exec or shell"],
    ["person", "A person approves", "the investigator only reads; its plans always need a person"],
    ["lock", "Injection screen", "text from logs and events is screened before a model reads it"],
    ["undo", "Undo on failure", "verification fails: every step is undone and a person is told"],
    ["radar", "Kill switch", "a weaker guard revokes autonomy (red team every 6 h)"]];
  rows.forEach(([ic, h, p], i) => {
    const x = 0.6 + Math.floor(i / 4) * 6.15, y = 1.9 + (i % 4) * 1.2;
    card(s, x, y, 5.95, 1.05);
    img(s, icon(ic), x + 0.2, y + 0.16, 0.72, 0.72);
    txt(s, h, x + 1.1, y + 0.12, 4.6, 0.4, { size: 17, bold: true });
    txt(s, p, x + 1.1, y + 0.52, 4.65, 0.45, { size: 13, color: MUTED });
  });
}
{
  const s = slide("Safety and scale", "Built for production", "From a laptop to a fleet",
    "Every production feature is a setting, off until you switch it on. The watch cache reads three thousand pods in seven hundredths of a second. The Helm chart installs a hardened agent.");
  const stats = [[`${D.load.list_s} s → ${D.load.watch_s} s`, `to read ${D.load.pods.toLocaleString("en-US")} pods with the watch cache`],
    [`${D.investigator.solved}/${D.investigator.of}`, "real faults solved by the AI investigator"],
    [`${D.cordon[0]}/${D.cordon[1]}`, "live checks: a sick node cordoned after approval, then undone"],
    ["691", "automated tests, plus a 64-check browser test"]];
  stats.forEach(([big, label], i) => {
    const x = 0.6 + i * 3.07;
    card(s, x, 1.95, 2.85, 1.85);
    txt(s, big, x + 0.25, 2.15, 2.4, 0.7, { size: i === 0 ? 24 : 34, bold: true, color: GREEN, valign: "middle" });
    txt(s, label, x + 0.25, 2.95, 2.4, 0.75, { size: 13, color: MUTED });
  });
  const chips = ["Leader election with a fence", "Sharding by namespace", "Postgres state for all replicas", "Hubble Relay, Prometheus, Loki",
    "GitOps pull requests", "Slack approvals, PagerDuty", "OIDC single sign-on", "Ed25519-signed proofs",
    "Signed images with an SBOM", "Metrics, traces, Grafana", "Hardened Helm chart", "Python 3.12 with ONNX models"];
  chips.forEach((c, i) => {
    const x = 0.6 + (i % 4) * 3.07, y = 4.15 + Math.floor(i / 4) * 0.82;
    card(s, x, y, 2.85, 0.65, { fill: BG });
    txt(s, c, x + 0.2, y, 2.5, 0.65, { size: 14, valign: "middle" });
  });
}
{
  const s = slide("Safety and scale", "Superlinked SIE", "Seven SIE functions, each where rules are weak",
    "Kavach uses Superlinked SIE for the jobs that rules do badly: open-ended investigation, naming the attack, the failure reason, reading events, choosing the runbook, finding similar incidents, and screening plans. SIE is called per incident, never per flow, with a cache and an hourly budget.");
  const rows = [["Investigate an incident with read-only tools", "chat/completions with tools", "Qwen3.8-27B-FP8 (fallback DeepSeek-V4.1-Flash)"],
    ["Name the attack type", "extract (classify)", "gliclass-instruct-large-v1.0"],
    ["Pick the failure reason", "decisions", "GLiNER2.5-Decide"],
    ["Read container name and exit code from events", "extract (entities)", "gliner_multi-v2.1"],
    ["Choose the runbook", "score (rerank)", "Qwen3-Reranker-0.6B"],
    ["Similar past incidents; injection screen", "encode (dense)", "bge-m3"],
    ["Screen each plan for harmful content", "extract (safe / unsafe)", "gliguard-LLMGuardrails-300M"]];
  const head = { bold: true, color: BRONZE, fill: { color: BG }, fontSize: 13 };
  s.addTable([[{ text: "JOB IN THE AGENT", options: head }, { text: "SIE FUNCTION", options: head }, { text: "MODEL", options: head }],
    ...rows.map(([a, b, c]) => [{ text: a, options: { color: LIGHT } }, { text: b, options: { color: BRONZE } }, { text: c, options: { color: MUTED } }])],
  { x: 0.6, y: 1.9, w: 12.1, colW: [5.0, 3.0, 4.1], fontSize: 14, fill: { color: CARD }, border: { type: "solid", pt: 0.75, color: HEX.accent6 },
    rowH: 0.5, valign: "middle", margin: 0.08, objectName: name("table") });
  txt(s, "Called per incident, never per flow · answers cached · an hourly budget · local stand-ins when SIE does not answer", 0.6, 6.05, 12.1, 0.4, { size: 14, color: GREY });
}

// ================================================================ 15-17. results and next steps
pres.addSection({ title: "Results and next steps" });
{
  const s = slide("Results and next steps", "Results", "Measured, not claimed",
    "Every number on this slide comes from the run files in the repository's runs folder.");
  const nums = [[`${D.faults.length}/${D.faults.length}`, "live faults detected or predicted"], [`${D.benign[0]}/${D.benign[1]}`, "normal checks with a false alarm"],
    [`${D.proof.denied}/${D.proof.total}`, "attack connections blocked, proved offline"], [`${D.investigator.solved}/${D.investigator.of}`, "real faults solved by the investigator"],
    [`${D.e2e[0]}/${D.e2e[1]}`, "end-to-end checks in the real console"]];
  nums.forEach(([big, label], i) => {
    const x = 0.6 + i * 2.46;
    card(s, x, 2.2, 2.26, 2.6);
    txt(s, big, x + 0.15, 2.5, 1.96, 1.0, { size: 40, bold: true, color: GREEN, align: "center", valign: "middle" });
    txt(s, label, x + 0.2, 3.65, 1.86, 1.0, { size: 14, color: MUTED, align: "center" });
  });
  img(s, icon("file"), 0.6, 5.3, 0.75, 0.75);
  txt(s, "Every number here is read from the run files in runs/, and the evaluation notes (docs/DETECTION_EVAL.md) say how each one was measured.", 1.55, 5.3, 11.1, 0.75, { size: 16, color: MUTED, valign: "middle" });
}
{
  const s = slide("Results and next steps", "Public benchmark", "Right component and exact fault type: 0.90 on unseen cases",
    "Cloud-OpsBench gives an agent a broken microservice application and asks for the faulty component and the exact fault type, from a list of 57. On 40 new cases it had never seen, run once, Kavach scores 0.90 joint accuracy; over 120 cases (development, test and the new set) 0.93. An earlier setup scored 0.85 on the first fresh set. The best agent in the benchmark's paper scores 0.78. Read it fairly: Kavach ran three 40-case sets and the paper ran its full set; some rules were added after benchmark misses; Kavach is a system with rules before its model, the paper tests plain model agents.");
  const labels = ["Kavach, 120 cases", "Kavach, 40 never seen", "GLM-5.1 (paper's best)", "DeepSeek-V4-Flash", "Qwen3.5-27B", "GPT-5", "Gemini-2.5-Pro", "Claude-Sonnet-4"];
  const values = [0.93, 0.90, 0.78, 0.73, 0.72, 0.68, 0.67, 0.66];
  s.addChart(pres.charts.BAR, [{ name: "Joint accuracy", labels: labels.slice().reverse(), values: values.slice().reverse() }], {
    x: 0.6, y: 1.85, w: 8.2, h: 4.6, barDir: "bar", objectName: name("chart"),
    chartColors: ["8D98A5", "8D98A5", "8D98A5", "8D98A5", "8D98A5", "8D98A5", "52C48F", "52C48F"],
    showValue: true, dataLabelPosition: "outEnd", dataLabelFormatCode: "0.00", dataLabelColor: "E8ECF0", dataLabelFontSize: 13,
    dataLabelFontFace: "+mn-lt", catAxisLabelColor: "BCC5CF", catAxisLabelFontSize: 13, catAxisLabelFontFace: "+mn-lt",
    valAxisHidden: true, valAxisMinVal: 0, valAxisMaxVal: 1, valGridLine: { style: "none" }, catGridLine: { style: "none" },
    showLegend: false, showTitle: false, barGapWidthPct: 45,
  });
  card(s, 9.1, 1.95, 3.6, 4.4);
  txt(s, "0.90", 9.4, 2.15, 3.0, 0.9, { size: 48, bold: true, color: GREEN });
  txt(s, "on 40 new cases, never seen, run once: the cleanest number", 9.4, 3.05, 3.0, 0.8, { size: 14, color: MUTED });
  txt(s, "Read it fairly", 9.4, 3.95, 3.0, 0.4, { size: 16, bold: true });
  txt(s, "Kavach ran 40-case sets, the paper its full set. Rules run before the model. Some rules were added after benchmark misses.",
    9.4, 4.35, 3.0, 1.9, { size: 12.5, color: MUTED });
  txt(s, "Source: tools/cloud_opsbench_eval.py · docs/DETECTION_EVAL.md §30, §33-§37 · the paper's Table 5 (arXiv 2603.00468)", 0.6, 6.55, 12.1, 0.35, { size: 12, color: GREY });
}
{
  const s = slide("Results and next steps", "Try it", "Three ways to try Kavach",
    "Two minutes with Docker, about fifteen minutes on your own laptop with a real cluster, or the Helm chart for a real cluster.");
  const ways = [["play", "2 minutes · Docker", "The console with stand-in scenes", "docker run --rm \\\n  -p 127.0.0.1:8766:8766 \\\n  ghcr.io/icemberg/kavach:0.8.1 \\\n  preview --host 0.0.0.0"],
    ["node", "15 minutes · your laptop", "minikube, Cilium, the demo shop and the console", "./demo.sh\nWindows: .\\demo.ps1"],
    ["stack", "Production · Helm", "the hardened agent on your cluster", "helm install kavach charts/kavach"]];
  ways.forEach(([ic, h, p, cmd], i) => {
    const x = 0.6 + i * 4.1;
    card(s, x, 1.95, 3.85, 3.6);
    img(s, icon(ic), x + 0.3, 2.2, 0.8, 0.8);
    txt(s, h, x + 0.3, 3.15, 3.3, 0.45, { size: 20, bold: true });
    txt(s, p, x + 0.3, 3.6, 3.3, 0.5, { size: 14, color: MUTED });
    card(s, x + 0.3, 4.1, 3.25, 1.3, { fill: BG });
    txt(s, cmd, x + 0.4, 4.15, 3.1, 1.2, { size: 10, font: MONO, color: BRONZE, valign: "middle" });
  });
  txt(s, [{ text: "Videos in docs/video/: ", options: { bold: true, color: LIGHT } },
    { text: "the product video (4 min 41 s) · the narrated demo (4 min) · the whole console run (3 min 54 s)", options: { color: MUTED } }],
  0.6, 5.85, 12.1, 0.45, { size: 15 });
}
{
  const b = D.bench, bc = b.by_category || {};
  const cat = (k) => (bc[k] ? `${bc[k][0]}/${bc[k][1]}` : "-");
  const s = slide("Results and next steps", "Measured honestly", "A small model, and one run on an unseen set",
    `We tested a small 4-billion-parameter model alone on the same recorded faults: it solved ${D.small.solved} of ${D.small.of} and cost ${D.small.credits.toLocaleString("en-US")} credits, against ${D.big.solved} of ${D.big.of} and ${D.big.credits.toLocaleString("en-US")} credits for the 27-billion model. On SIE both cost about the same per token and the small model needs more, so Kavach keeps the larger model. On 40 new cases of the public Cloud-OpsBench, downloaded after the last change and run once, the investigator solved ${b.solved} of ${b.of}, with the fault type matched exactly: rules run first, then the model.`);
  const head = { bold: true, color: BRONZE, fill: { color: BG }, fontSize: 13 };
  s.addTable([[{ text: "INVESTIGATOR MODEL (25 RECORDED FAULTS)", options: head }, { text: "SOLVED", options: head }, { text: "CREDITS", options: head }],
    [{ text: "Qwen3.8-27B (kept)", options: { color: LIGHT } }, { text: `${D.big.solved}/${D.big.of}`, options: { color: GREEN, bold: true } }, { text: D.big.credits.toLocaleString("en-US"), options: { color: GREEN } }],
    [{ text: "Qwen3.5-4B alone", options: { color: LIGHT } }, { text: `${D.small.solved}/${D.small.of}`, options: { color: RED, bold: true } }, { text: D.small.credits.toLocaleString("en-US"), options: { color: RED } }]],
  { x: 0.6, y: 1.9, w: 5.9, colW: [3.5, 1.1, 1.3], fontSize: 14, fill: { color: CARD }, border: { type: "solid", pt: 0.75, color: HEX.accent6 },
    rowH: 0.55, valign: "middle", margin: 0.08, objectName: name("table") });
  const rows = [["Admission, node components", `${[cat("admission"), cat("infrastructure")].join(" · ")}`],
    ["Runtime, service routing, startup, scheduling", `${[cat("runtime"), cat("service"), cat("startup"), cat("scheduling")].join(" · ")}`],
    ["Performance, code defects", `${[cat("performance"), cat("codedefect")].join(" · ")}`]];
  s.addTable([[{ text: `PUBLIC BENCHMARK, NEW UNSEEN SET, ONE RUN: ${b.solved}/${b.of}`, options: head }, { text: "SOLVED", options: head }],
    ...rows.map(([a, v]) => [{ text: a, options: { color: LIGHT } }, { text: v, options: { color: BRONZE, bold: true } }])],
  { x: 6.8, y: 1.9, w: 5.9, colW: [3.8, 2.1], fontSize: 14, fill: { color: CARD }, border: { type: "solid", pt: 0.75, color: HEX.accent6 },
    rowH: 0.55, valign: "middle", margin: 0.08, objectName: name("table") });
  txt(s, `The small model was worse and more expensive, so Kavach keeps the 27B model. New unseen set, run once: ${b.solved}/40 (joint accuracy 0.90). Development 38/40, test 38/40; started at 18/40. Some rules came from misses on those two sets.`,
    0.6, 4.6, 12.1, 0.8, { size: 16, color: MUTED });
  txt(s, "Source: tools/investigator_eval.py · tools/cloud_opsbench_eval.py (Cloud-OpsBench, MIT) · docs/DETECTION_EVAL.md §29-§30, §33-§37", 0.6, 6.3, 12.1, 0.35, { size: 12, color: GREY });
}
{
  const s = slide("Results and next steps", "Next steps", "What we build next",
    "Done since the last version: a second application on the public benchmark, TrainTicket, at 0.89 on cases never seen, after general checks; latency per node pair, metric history from Prometheus, links from an incident to the Argo CD or Flux deploy, and fixes for GitOps-owned objects sent to a pull request or a GitLab merge request. Next, four steps from the weaknesses we found against other tools. They are plans, not results: each one will be measured the same way as everything else in this deck.");
  const next = [["1", "Traffic in the proof copy", "A proof in a copy shows readiness, not latency or errors: mirror live requests to both copies and compare them."],
    ["2", "A bigger cluster, real integrations", "Today: a laptop cluster, and Slack, PagerDuty and the Git APIs against stand-ins. Next: a managed 3-node cluster and real sandbox accounts."],
    ["3", "Delays on one pod's network", "The hardest fault on both applications (7/10 on TrainTicket): tell a slow pod from a slow node with per-pod network data."],
    ["4", "First users", "A hosted console preview, and teams that run Kavach in suggest mode on their own clusters and report what it gets wrong."]];
  txt(s, "Done since the last version: a second application (TrainTicket 0.89 on unseen cases) · metric history · links to deploys · GitOps pull and merge requests",
    0.6, 6.55, 12.1, 0.4, { size: 13, color: GREEN });
  next.forEach(([n, h, p], i) => {
    const x = 0.6 + (i % 2) * 6.15, y = 1.9 + Math.floor(i / 2) * 2.3;
    card(s, x, y, 5.95, 2.1);
    txt(s, n, x + 0.3, y + 0.2, 0.6, 0.6, { size: 28, bold: true, color: BRONZE });
    txt(s, h, x + 1.0, y + 0.22, 4.7, 0.45, { size: 20, bold: true });
    txt(s, p, x + 0.3, y + 0.85, 5.35, 1.15, { size: 13, color: LIGHT });
  });
}
{
  const s = pres.addSlide({ masterName: "TITLE", sectionTitle: "Results and next steps" });
  img(s, icon("logo"), 0.9, 1.25, 1.55, 1.81);
  s.addText("Kavach", { placeholder: "title" });
  s.addText("It fixes what it can prove, and it asks a person when it cannot.", { placeholder: "subtitle" });
  txt(s, "github.com/icemberg/kavach", 0.9, 5.55, 11.5, 0.5, { size: 22, bold: true, color: BRONZE });
  txt(s, "Open source · Apache-2.0 · Thank you", 0.9, 6.6, 11.5, 0.4, { size: 14, color: GREY });
  s.addNotes("Kavach: an on-call agent that finds the cause, fixes safely, and proves the fix. Thank you.");
}

// pptxgenjs writes Office's stock colour scheme; the slides use scheme colours, so the deck's theme part must carry ours.
async function writeTheme(file) {
  const JSZip = require("jszip"); // comes with pptxgenjs
  const zip = await JSZip.loadAsync(fs.readFileSync(file));
  const part = "ppt/theme/theme1.xml";
  const slots = ["dk1", "lt1", "dk2", "lt2", "accent1", "accent2", "accent3", "accent4", "accent5", "accent6", "hlink", "folHlink"];
  const scheme = `<a:clrScheme name="${THEME.name}">` + slots.map((k) => `<a:${k}><a:srgbClr val="${THEME.colors[k]}"/></a:${k}>`).join("") + "</a:clrScheme>";
  let xml = await zip.file(part).async("string");
  if (!/<a:clrScheme\b[\s\S]*?<\/a:clrScheme>/.test(xml)) throw new Error(`${part} has no colour scheme to replace`);
  xml = xml.replace(/<a:clrScheme\b[\s\S]*?<\/a:clrScheme>/, scheme);
  zip.file(part, xml);
  // A scheme colour given to an option that takes hex only is written as an invalid hex value: refuse such a deck.
  for (const f of Object.keys(zip.files).filter((f) => /^ppt\/(slides|slideLayouts|slideMasters|charts)\/[^/]+\.xml$/.test(f))) {
    const bad = (await zip.file(f).async("string")).match(/<a:srgbClr val="(?![0-9A-Fa-f]{6}")([^"]*)"/);
    if (bad) throw new Error(`${f}: colour "${bad[1]}" is not six hex digits`);
  }
  // No folder entries: decks with them can fail to open through cloud services (OneDrive, SharePoint).
  for (const [k, entry] of Object.entries(zip.files)) if (entry.dir) delete zip.files[k];
  fs.writeFileSync(file, await zip.generateAsync({ type: "nodebuffer", compression: "DEFLATE" }));
}

(async () => {
  await pres.writeFile({ fileName: outPath });
  await writeTheme(outPath);
  console.log("deck", outPath);
})();
