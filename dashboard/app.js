"use strict";
// Mirage Mesh Phase II presentation page. Plain JavaScript, no libraries, no network except this server.
// All dynamic text goes in through textContent (alert fields can come from an attacker).

const $ = (id) => document.getElementById(id);
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}
function fill(id, nodes) { $(id).replaceChildren(...(Array.isArray(nodes) ? nodes : [nodes])); }
function nodata(t) { return el("span", "nodata", t || "No data yet"); }
function clock(ts) { return ts ? String(ts).replace("T", " ").replace(/\.\d+Z$/, "Z").slice(11) : "-"; }

/* ================= navigation ================= */
const SECTIONS = ["home", "problem", "architecture", "rotation", "live", "selection", "results", "status"];
const secEls = SECTIONS.map((s) => $(s));
let cur = 0;

function setCurrent(i) {
  cur = i;
  document.querySelectorAll("#menu a").forEach((a) => a.classList.toggle("on", a.dataset.s === SECTIONS[i]));
  $("progress").style.width = ((i + 1) / SECTIONS.length) * 100 + "%";
  updateNotes();
}
function go(i) {
  i = Math.max(0, Math.min(SECTIONS.length - 1, i));
  secEls[i].scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  setCurrent(i);
}
function jumpInstant(i) {
  const h = document.documentElement;
  h.style.scrollBehavior = "auto";
  secEls[i].scrollIntoView();
  h.style.scrollBehavior = "";
  setCurrent(i);
}
const io = new IntersectionObserver((entries) => {
  for (const e of entries) if (e.isIntersecting) {
    e.target.classList.add("seen");
    const i = secEls.indexOf(e.target);
    if (e.intersectionRatio > 0.5 && i !== cur) setCurrent(i);
  }
}, { threshold: [0.15, 0.55] });
secEls.forEach((s) => io.observe(s));

/* ================= presenter notes (wording from REVIEW_SCRIPT.txt) ================= */
const NOTES = {
  home: "Phase I decoys were fixed, so an attacker could learn and avoid them. Phase II changes them automatically.",
  problem: "Fixed decoys can be avoided, and alerts alone do not stop an attacker. Phase I covered one host.",
  architecture: "The web decoy, rotation engine and alert checks are real. Cowrie, the accounts and auditd are simulated.",
  rotation: "The new decoy is monitored and tested before the old one is removed. If a step fails, the old decoy stays.",
  live: "No real user needs the decoy page, so any visit raises an alert. The attack button is SIMULATED: evidence is saved and only the data layer changes, and repeat alerts within 300 seconds are merged.",
  selection: "Web servers and data servers get different decoys, based on MITRE ATT&CK. The weights are our own starting values, and the selector only recommends: it is not connected to deployment yet.",
  results: "442 automated tests check our Phase II modules. The Phase I box is separate, and its latency and throughput rows were not reproduced.",
  status: "The web decoy, rotation engine and alert checks are real. Cowrie, the accounts and auditd are simulated, and containment, the real Linux backend, multi-host with Wazuh and live-traffic testing are planned.",
};
function updateNotes() {
  const nm = document.querySelector('#menu a[data-s="' + SECTIONS[cur] + '"]').textContent;
  $("notesec").textContent = "Say: " + nm.charAt(0).toUpperCase() + nm.slice(1);
  $("notestext").textContent = NOTES[SECTIONS[cur]];
}

/* ================= keyboard ================= */
function toggleFullscreen() {
  if (document.fullscreenElement) { document.exitFullscreen().then(syncFs, (e) => flashFs("Press F11", e)); return; }
  try {
    const p = document.documentElement.requestFullscreen ? document.documentElement.requestFullscreen() : Promise.reject(new Error("not supported"));
    Promise.resolve(p).then(syncFs, (e) => flashFs("Press F11", e));
  } catch (e) { flashFs("Press F11", e); }
}
let fsTimer = null;
function flashFs(msg, err) {
  const b = $("fsbtn"); b.textContent = msg; b.classList.add("warn");
  b.title = "The browser refused full screen" + (err && err.message ? ": " + err.message : "") + ". Press F11 instead.";
  clearTimeout(fsTimer); fsTimer = setTimeout(syncFs, 4000);
}
function syncFs() {
  const b = $("fsbtn"); b.classList.remove("warn");
  b.textContent = document.fullscreenElement ? "Exit full screen (F)" : "Full screen (F)";
  b.title = "Full screen (F)";
}
document.addEventListener("fullscreenchange", syncFs);
$("fsbtn").addEventListener("click", toggleFullscreen);

function setNotes(on) {
  $("notes").classList.toggle("show", on);
  document.body.classList.toggle("notes-open", on);
}
addEventListener("keydown", (ev) => {
  if (ev.ctrlKey || ev.metaKey || ev.altKey || ev.repeat) return;
  const k = (ev.key || "").toLowerCase();
  if (ev.key === "ArrowRight") { ev.preventDefault(); go(cur + 1); }
  else if (ev.key === "ArrowLeft") { ev.preventDefault(); go(cur - 1); }
  else if (k === "f" || ev.code === "KeyF") { ev.preventDefault(); toggleFullscreen(); }
  else if (k === "n" || ev.code === "KeyN") setNotes(!$("notes").classList.contains("show"));
});

/* ================= look: page grain and the folder artwork (copied from mirage-style.html) ================= */
const STILL = matchMedia("(prefers-reduced-motion: reduce)").matches;
(function pageGrain() {
  const c = document.createElement("canvas"); c.width = c.height = 240;
  const x = c.getContext("2d"), d = x.createImageData(240, 240);
  for (let i = 0; i < d.data.length; i += 4) { const v = Math.random() < .5 ? 0 : 255; d.data[i] = d.data[i + 1] = d.data[i + 2] = v; d.data[i + 3] = Math.random() * 26; }
  x.putImageData(d, 0, 0);
  document.documentElement.style.setProperty("--grain", "url(" + c.toDataURL() + ")");
})();
function grain(x, a) {
  const d = x.getImageData(0, 0, 760, 680), p = d.data;
  for (let i = 0; i < p.length; i += 4) { if (!p[i + 3]) continue; const n = (Math.random() - .5) * a; p[i] += n; p[i + 1] += n; p[i + 2] += n; p[i + 3] *= .78 + Math.random() * .3; }
  x.putImageData(d, 0, 0);
}
function drawGlow(cv) {
  const x = cv.getContext("2d"), cx = 380, cy = 315;
  const rg = (r, sy, st) => { x.save(); x.translate(cx, cy); x.scale(1, sy); const g = x.createRadialGradient(0, 0, 0, 0, 0, r); st.forEach((s) => g.addColorStop(...s)); x.fillStyle = g; x.fillRect(-380, -500, 760, 1000); x.restore(); };
  rg(370, .86, [[0, "rgba(255,123,87,.95)"], [.45, "rgba(226,84,58,.72)"], [.78, "rgba(120,38,40,.35)"], [1, "rgba(60,20,30,0)"]]);
  x.globalCompositeOperation = "lighter";
  for (let i = 0; i < 90; i++) { const a = -Math.PI * (.04 + .92 * Math.random()), l = 150 + Math.random() * 190, g = x.createLinearGradient(cx, cy, cx + Math.cos(a) * l, cy + Math.sin(a) * l); g.addColorStop(0, "rgba(255,225,200,.5)"); g.addColorStop(1, "rgba(255,150,110,0)"); x.strokeStyle = g; x.lineWidth = .6 + Math.random() * 1.6; x.beginPath(); x.moveTo(cx, cy); x.lineTo(cx + Math.cos(a) * l, cy + Math.sin(a) * l); x.stroke(); }
  rg(230, .5, [[0, "rgba(255,250,240,1)"], [.35, "rgba(255,214,180,.8)"], [1, "rgba(255,140,100,0)"]]);
  x.globalCompositeOperation = "source-over"; x.fillStyle = "#7d90ee"; x.beginPath(); x.roundRect(150, 272, 190, 90, 24); x.fill(); x.beginPath(); x.roundRect(150, 312, 460, 220, 24); x.fill();
  x.globalCompositeOperation = "lighter"; rg(250, .22, [[0, "rgba(255,250,240,1)"], [.5, "rgba(255,220,190,.6)"], [1, "rgba(255,160,120,0)"]]); x.globalCompositeOperation = "source-over"; grain(x, 95);
}
function drawFolder(cv) {
  const x = cv.getContext("2d"); x.shadowColor = "rgba(80,100,240,.55)"; x.shadowBlur = 46;
  const g = x.createLinearGradient(0, 330, 0, 630); g.addColorStop(0, "#dfe4ff"); g.addColorStop(.16, "#a9b8fb"); g.addColorStop(.6, "#8396f2"); g.addColorStop(1, "#5467d6"); x.fillStyle = g;
  x.beginPath(); x.moveTo(140, 356); x.quadraticCurveTo(138, 332, 164, 332); x.lineTo(596, 332); x.quadraticCurveTo(622, 332, 620, 356); x.lineTo(604, 604); x.quadraticCurveTo(602, 630, 576, 630); x.lineTo(184, 630); x.quadraticCurveTo(158, 630, 156, 604); x.closePath(); x.fill();
  x.shadowBlur = 0; x.strokeStyle = "rgba(255,255,255,.95)"; x.lineWidth = 4; x.lineCap = "round"; x.beginPath(); x.moveTo(176, 343); x.lineTo(584, 343); x.stroke(); grain(x, 62);
}
// four decoy tiles in the sample's positions, colours = layer colours
const TILES = [
  { l: "20%", t: "20%", r: "-9deg", c: "var(--sky)", txt: ">_", name: ["ssh server", "backup host"] },
  { l: "37%", t: "5%", r: "4deg", c: "var(--mint)", txt: "id", name: ["account", "new account"] },
  { l: "55%", t: "9%", r: "-3deg", c: "var(--lemon)", txt: "</>", name: ["admin page", "login portal"] },
  { l: "70%", t: "23%", r: "10deg", c: "var(--pink)", txt: "key", name: ["credentials", "new key file"] },
];
function makeTile(spec, i, pos, cls) {
  const t = el("div", "tile" + (cls ? " " + cls : "")); t.style.left = pos.l; t.style.top = pos.t; t.style.setProperty("--r", spec.r); t.dataset.r = spec.r; t.style.background = spec.c;
  t.append(document.createTextNode(spec.txt), el("small", null, spec.name[0]));
  return t;
}
function makeArt(host, withTiles, cfg) {
  host.replaceChildren();
  const glow = el("canvas", "glow"); glow.width = 760; glow.height = 680;
  const folder = el("canvas", "folder"); folder.width = 760; folder.height = 680;
  host.append(glow);
  const tiles = withTiles.map((spec, i) => { const t = makeTile(spec, i, cfg && cfg.pos ? cfg.pos[i] : spec, cfg && cfg.cls); host.append(t); return t; });
  host.append(folder);
  drawGlow(glow); drawFolder(folder);
  return { host, glow, folder, tiles };
}
// the glow and the floating tiles only move while their picture is on screen
const artIO = new IntersectionObserver((es) => es.forEach((e) => {
  e.target.classList.toggle("off", !e.isIntersecting);
  (e.target._floats || []).forEach((a) => (e.isIntersecting ? a.play() : a.pause()));
}));
const tf = (t, dx, dy, s) => "rotate(" + t.dataset.r + ") translate(" + dx + "px," + dy + "px) scale(" + s + ")";

/* ---- home folder: Play rotation (the sample's animation, with its easing) ---- */
const homeArt = makeArt($("homeart"), TILES);
{
  const A = homeArt, lab = el("div", "lab"); lab.append(el("span", null, "decoys"), el("span", null, "illustration"));
  const btn = el("button", "abtn", "Play rotation"); btn.type = "button"; btn.id = "swap";
  A.host.append(lab, btn);
  A.host._floats = STILL ? [] : A.tiles.map((t, i) => t.animate([{ translate: "0 0" }, { translate: "0 -12px" }, { translate: "0 0" }], { duration: 3600 + i * 500, iterations: Infinity, easing: "ease-in-out" }));
  artIO.observe(A.host);
  let side = 0;
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    if (!STILL) {
      await Promise.all(A.tiles.map((t, i) => t.animate([{ transform: tf(t, 0, 0, 1), opacity: 1 }, { transform: tf(t, (1.5 - i) * 70, 230, .5), opacity: 1 }], { duration: 620, delay: i * 70, easing: "cubic-bezier(.6,0,.8,.3)", fill: "forwards" }).finished));
      A.glow.animate([{ scale: "1", filter: "brightness(1)" }, { scale: "1.14", filter: "brightness(1.5)" }, { scale: "1", filter: "brightness(1)" }], { duration: 900, easing: "ease-out" });
    }
    side = 1 - side;
    A.tiles.forEach((t, i) => {
      t.querySelector("small").textContent = TILES[i].name[side];
      t.getAnimations().filter((a) => a.effect.getTiming().fill === "forwards").forEach((a) => a.cancel());
      if (!STILL) t.animate([{ transform: tf(t, (1.5 - i) * 70, 230, .5) }, { transform: tf(t, 0, 0, 1) }], { duration: 900, delay: i * 80, easing: "cubic-bezier(.2,1.3,.35,1)", fill: "backwards" });
    });
    setTimeout(() => { btn.disabled = false; }, 1100);
  });
}

/* ================= 3 architecture ================= */
const NODES = {
  selector: { title: "Selector", st: "built", what: "Scores each decoy layer for a host role, using ATT&CK coverage.", why: "Different hosts need different decoys.", extra: "It only recommends. It is not connected to deployment yet: init still deploys all four layers." },
  engine: { title: "Rotation engine", st: "built", what: "Replaces decoys one generation at a time. Make before break: create, check, switch, retire, save.", why: "Attackers cannot rely on old information, and a failed step keeps the old decoy.", extra: "Runs on a timer and after a Critical alert." },
  network: { title: "Network layer: Cowrie SSH", st: "sim", what: "A fake SSH server with a random banner, port, host name and login names.", why: "SSH is one of the first things an attacker probes.", extra: "Simulated: no Cowrie container runs in this build. Real Docker Cowrie is planned (M6)." },
  system: { title: "System layer: decoy accounts", st: "sim", what: "Decoy accounts. A reader watches auth.log for use of those accounts.", why: "Stolen or guessed accounts are a common way in.", extra: "Simulated: accounts live in sandbox passwd and shadow files. Real accounts are planned (M6)." },
  software: { title: "Software layer: Flask page", st: "built", what: "A fake admin web page. The page address changes on each rotation. Old addresses return 404 but still raise an alert.", why: "No real user needs this page, so any visit is suspicious.", extra: "This one is real: it is a live Flask server on 127.0.0.1." },
  data: { title: "Data layer: honeytoken file", st: "built", stText: "BUILT file, SIMULATED auditd", what: "A fake credentials file. Reading it raises a Critical alert.", why: "An attacker who finds credentials will try to use them.", extra: "The honeytoken file is real (inside a sandbox folder). The auditd watch on it is simulated." },
  alert: { title: "13-field alert", st: "built", what: "Every decoy writes the same alert format: 13 fields, version 1.0.", why: "One format lets one pipeline and one rule set handle every layer.", extra: "Field names are provisional until we join the Phase I code." },
  validate: { title: "Validate", st: "built", what: "Rejects missing, extra or wrong fields, and anything that looks like a password.", why: "Bad input must never reach the store or the trigger.", extra: "Rejected input goes to a quarantine file. It is never silently dropped." },
  store: { title: "Store", st: "built", what: "Writes one JSON line per alert and flushes it to disk each time.", why: "An alert must survive a crash.", extra: "Self-test events go to a separate file so they never look like attacks." },
  trigger: { title: "Critical trigger", st: "built", what: "On a Critical alert: save evidence first, then rotate only the attacked layer.", why: "It changes what the attacker learned without human help.", extra: "A 300 second cooldown per layer merges repeated alerts into one rotation." },
  containment: { title: "Containment", st: "plan", what: "Automated response to block or isolate the attacker after a Critical alert.", why: "Alerts alone do not stop an attacker.", extra: "Planned (M5). There is no containment code yet." },
  wazuh: { title: "Wazuh", st: "plan", what: "Rules and a manager that collect alerts from many hosts.", why: "Needed to watch several hosts together.", extra: "Planned (M7). Phase II does not run Wazuh yet." },
  multihost: { title: "Multi-host", st: "plan", what: "Decoys on several hosts, managed together.", why: "Phase I covered one host only.", extra: "Planned (M8): three nodes and a manager." },
};
const ST = { built: ["BUILT", "built"], sim: ["SIMULATED", "sim"], plan: ["PLANNED", "plan"] };
let staticData = null;
let selNode = null;

function showNode(id) {
  const n = NODES[id]; if (!n) return;
  selNode = id;
  document.querySelectorAll(".node").forEach((g) => g.classList.toggle("sel", g.dataset.id === id));
  const box = el("div");
  box.append(el("h3", null, n.title));
  const chip = el("span", "chip " + ST[n.st][1], n.stText || ST[n.st][0]);
  box.append(chip);
  const dl = el("dl");
  for (const [k, v] of [["What it does", n.what], ["Why it is needed", n.why], ["Note", n.extra]]) {
    dl.append(el("dt", null, k), el("dd", null, v));
  }
  dl.append(el("dt", null, "Source file"));
  const dd = el("dd");
  const srcs = staticData && staticData.sources ? staticData.sources[id] : null;
  if (!srcs) dd.append(nodata("checking..."));
  else if (!srcs.length) dd.append(el("span", null, "None yet (planned)"));
  else for (const s of srcs) {
    const line = el("span", "src");
    line.append(el("code", null, s.path), el("span", "dim", s.exists ? (n.st === "plan" ? "  (empty placeholder folder)" : "  ✓ file present") : "  missing"));
    dd.append(line);
  }
  dl.append(dd);
  box.append(dl);
  fill("nodeinfo", box);
}
/* ---- the flow diagram (layout and glow copied from mirage-style.html), built here so every box can be clicked ---- */
const NS = "http://www.w3.org/2000/svg";
function S(tag, attrs, parent, text) {
  const e = document.createElementNS(NS, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (text !== undefined) e.textContent = text;
  if (parent) parent.append(e);
  return e;
}
const svgEl = $("archsvg");
const defs = S("defs", {}, svgEl);
const pat = S("pattern", { id: "hatch", width: 9, height: 9, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, defs);
S("path", { d: "M0 0V9", stroke: "#fff", "stroke-opacity": ".2", "stroke-width": 3 }, pat);
const rgd = S("radialGradient", { id: "sparkg" }, defs);
[["0", "#fff3e8", 1], [".25", "#ffb08d", 1], [".6", "#ff7b57", .45], ["1", "#ff7b57", 0]].forEach(([o, c, op]) => S("stop", { offset: o, "stop-color": c, "stop-opacity": op }, rgd));
const gEdges = S("g", {}, svgEl), gNodes = S("g", {}, svgEl);
const EDGE = {};
function edge(id, d, col, dashed) {
  const p = S("path", { id, d, fill: "none", "stroke-width": dashed ? 2 : 3 }, gEdges);
  p.style.stroke = col; if (dashed) p.setAttribute("stroke-dasharray", "6 7");
  EDGE[id] = p; return p;
}
const LY = [["network", "Cowrie SSH", 8, "s", "var(--sky)"], ["system", "decoy accounts", 104, "s", "var(--mint)"], ["software", "Flask page", 200, "b", "var(--lemon)"], ["data", "auditd: simulated", 296, "b", "var(--pink)"]];
LY.forEach(([id, sub, y, k, col], i) => {
  const m = y + 36;
  edge("a" + i, "M250 236C290 236 290 " + m + " 330 " + m, col);
  edge("b" + i, "M570 " + m + "C610 " + m + " 600 216 650 216", col);
});
edge("e-sel", "M135 100V199", "var(--dim)", true);
edge("e-multi", "M60 446V274", "var(--dim)", true);
edge("e-wazuh", "M760 116V185", "var(--dim)", true);
edge("e-cont", "M1075 446V370", "var(--dim)", true);
edge("c0", "M870 216C910 216 910 178 950 178", "var(--ink)");
edge("c1", "M1075 206V232", "var(--ink)");
edge("c2", "M1075 288V314", "var(--coral)");
edge("c3", "M950 342H930Q915 342 915 357V414Q915 430 899 430H206Q190 430 190 414V274", "var(--coral)");
["not", "connected", "yet"].forEach((w, i) => S("text", { class: "sm", x: 148, y: 128 + i * 24 }, gEdges, w));
S("text", { x: 345, y: 466, class: "crit" }, gEdges, "critical: change only that layer");
// id, label, sub label, x, y, w, h, kind (b built, s simulated, p planned), colour
const BOXES = [
  ["selector", "Selector", "", 20, 40, 230, 60, "b", "var(--ink)"],
  ["engine", "Rotation engine", "", 20, 199, 230, 74, "b", "var(--peach)"],
  ["multihost", "Multi-host", "", 20, 446, 230, 50, "p", "var(--dim)"],
  ...LY.map(([id, sub, y, k, col]) => [id, id.charAt(0).toUpperCase() + id.slice(1), sub, 330, y, 240, 72, k, col]),
  ["wazuh", "Wazuh", "", 650, 60, 220, 56, "p", "var(--dim)"],
  ["alert", "13-field alert", "", 650, 185, 220, 62, "b", "var(--ink)"],
  ["validate", "Validate", "", 950, 150, 250, 56, "b", "var(--ink)"],
  ["store", "Store", "", 950, 232, 250, 56, "b", "var(--ink)"],
  ["trigger", "Critical trigger", "", 950, 314, 250, 56, "b", "var(--coral)"],
  ["containment", "Containment", "", 950, 446, 250, 50, "p", "var(--dim)"],
];
for (const [id, label, sub, x, y, w, hh, k, col] of BOXES) {
  const g = S("g", { id: "n-" + id, class: "node " + (k === "b" ? "built" : k === "s" ? "sim" : "plan"), "data-id": id, tabindex: 0, role: "button", "aria-label": label }, gNodes);
  const r = S("rect", { x, y, width: w, height: hh, rx: 14, "stroke-width": 2.5 }, g);
  r.style.stroke = col; r.style.fill = k === "b" ? col : "var(--bg2)";
  if (k === "p") r.setAttribute("stroke-dasharray", "8 7");
  if (k === "s") S("rect", { x, y, width: w, height: hh, rx: 14, fill: "url(#hatch)" }, g);
  const t1 = S("text", { x: x + w / 2, y: sub ? y + 31 : y + hh / 2 + 8, "text-anchor": "middle", class: "t1" }, g, label);
  if (k !== "b") t1.style.fill = col;
  if (sub) { const t2 = S("text", { x: x + w / 2, y: y + 58, "text-anchor": "middle", class: "sm" }, g, sub); if (k === "b") t2.style.fill = "#3a3340"; }
}
S("circle", { id: "spark", r: 46, fill: "url(#sparkg)", opacity: 0 }, svgEl);

document.querySelectorAll(".node").forEach((g) => {
  g.addEventListener("click", () => { stopFlow(); showNode(g.dataset.id); });
  g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); stopFlow(); showNode(g.dataset.id); } });
});

// the glowing attack: a spark runs along each line and the box it reaches swells
const FLOW = [
  { cap: "1. An attacker reads the honeytoken file. In this demo the attacker is simulated.", start: ["data"], edge: "b3", end: null, ms: 800 },
  { cap: "2. The decoy writes a 13-field alert.", start: ["alert"], edge: "c0", end: "validate", ms: 500 },
  { cap: "3. Validate: bad or password-like fields are rejected and quarantined.", start: ["validate"], edge: "c1", end: "store", ms: 450 },
  { cap: "4. Store: the alert is saved as one JSON line and flushed to disk.", start: ["store"], edge: "c2", end: "trigger", ms: 450 },
  { cap: "5. Critical trigger: evidence is saved first.", start: ["trigger"], edge: "c3", end: "engine", ms: 1500 },
  { cap: "6. The rotation engine changes only the attacked layer (data).", start: ["engine"], edge: "a3", end: "data", ms: 700 },
  { cap: "7. A new honeytoken file goes live. The old path becomes a tripwire.", start: ["data"], edge: null, end: null, ms: 0 },
];
let flowTok = 0, flowRun = false;
const wait = (ms) => new Promise((r) => setTimeout(r, STILL ? 0 : ms));
const pulse = (id) => { const n = $("n-" + id); if (n && !STILL) n.animate([{ transform: "scale(1)" }, { transform: "scale(1.09)" }, { transform: "scale(1)" }], { duration: 520, easing: "ease-out" }); };
function runPath(p, ms, tok) {
  return new Promise((res) => {
    if (STILL) return res();
    const o = $("spark"), L = p.getTotalLength(), t0 = performance.now();
    o.setAttribute("opacity", 1); p.classList.add("lit");
    (function f(t) {
      if (tok !== flowTok) { o.setAttribute("opacity", 0); p.classList.remove("lit"); return res(); }
      const k = Math.min(1, Math.max(0, (t - t0) / ms)), e = k < .5 ? 2 * k * k : 1 - 2 * (1 - k) * (1 - k), q = p.getPointAtLength(L * e);
      o.setAttribute("cx", q.x); o.setAttribute("cy", q.y);
      if (k < 1) requestAnimationFrame(f); else { p.classList.remove("lit"); res(); }
    })(t0);
  });
}
function endFlow() {
  flowRun = false; $("spark").setAttribute("opacity", 0); $("playflow").textContent = "Play attack flow";
  document.querySelectorAll("#archsvg path.lit").forEach((p) => p.classList.remove("lit"));
}
function stopFlow() { if (flowRun) { flowTok++; endFlow(); } }
async function playFlow() {
  if (flowRun) { stopFlow(); $("flowcap").textContent = "Stopped. Click any box for details, or play the attack flow."; return; }
  flowRun = true; const tok = ++flowTok; $("playflow").textContent = "Stop"; fill("nodeinfo", []);
  for (let i = 0; i < FLOW.length; i++) {
    const s = FLOW[i];
    $("flowcap").textContent = s.cap; s.start.forEach(pulse);
    if (i === 0) await wait(500);
    if (tok !== flowTok) return;
    if (s.edge) await runPath(EDGE[s.edge], s.ms, tok);
    if (tok !== flowTok) return;
    if (s.end) pulse(s.end);
    if (i === FLOW.length - 1) { await wait(300); pulse("data"); }
  }
  if (tok === flowTok) endFlow();
}
$("playflow").addEventListener("click", playFlow);

/* ================= 4 rotation stepper ================= */
const ROT = [
  ["Create", "Make a new decoy with a new random banner, page, accounts or file path."],
  ["Check", "Start monitoring it. Touch it and confirm the alert arrives."],
  ["Switch", "The new decoy takes over. The old one is still monitored."],
  ["Retire old", "After a short grace period the old decoy is removed."],
  ["Save", "The new state is saved safely, so a crash cannot leave a half file."],
];
const stepEls = ROT.map(([t, d], i) => {
  const s = el("div", "step");
  s.append(el("div", "n", i + 1), el("h3", null, t), el("div", "dim", d));
  return s;
});
fill("steps", stepEls);

// the folder again: old decoys on the top row, the new ones rise out of the folder below them
const OLD_POS = [{ l: "8%", t: "10%", r: "-9deg" }, { l: "30%", t: "4%", r: "4deg" }, { l: "52%", t: "8%", r: "-3deg" }, { l: "74%", t: "12%", r: "10deg" }];
const NEW_POS = [{ l: "22%", t: "30%", r: "6deg" }, { l: "43%", t: "24%", r: "-5deg" }, { l: "64%", t: "30%", r: "4deg" }, { l: "85%", t: "24%", r: "-8deg" }];
const rotSpecs = TILES.map((s, i) => ({ ...s, r: OLD_POS[i].r })).concat(TILES.map((s, i) => ({ ...s, r: NEW_POS[i].r, name: [s.name[1]] })));
const rotArt = makeArt($("rotart"), rotSpecs, { pos: OLD_POS.concat(NEW_POS), cls: "sm" });
rotArt.host.append(el("span", "rl", "old decoys"), el("span", "rl rl2", "new decoys"));
rotArt.host.querySelector(".rl").style.top = "0%"; rotArt.host.querySelector(".rl2").style.top = "23%";
artIO.observe(rotArt.host);
const oldT = rotArt.tiles.slice(0, 4), newT = rotArt.tiles.slice(4);
oldT.forEach((t) => t.classList.add("o"));
const HIDE = (t) => tf(t, 0, 130, .5), SHOWN = (t) => tf(t, 0, 0, 1);
const SINK = (t, i) => tf(t, (1.5 - i) * 40, 250, .5);
function move(t, to, op, ms, delay, easing) {
  const from = { transform: t.style.transform || SHOWN(t), opacity: t.style.opacity === "" ? 1 : +t.style.opacity };
  t.style.transform = to; t.style.opacity = op;
  if (STILL) return Promise.resolve();
  return t.animate([from, { transform: to, opacity: op }], { duration: ms, delay, easing, fill: "backwards" }).finished.catch(() => {});
}
const SPRING = "cubic-bezier(.2,1.3,.35,1)";
function glowPulse() { if (!STILL) rotArt.glow.animate([{ scale: "1", filter: "brightness(1)" }, { scale: "1.1", filter: "brightness(1.4)" }, { scale: "1", filter: "brightness(1)" }], { duration: 900, easing: "ease-out" }); }
function badge(t, ok) {
  const b = el("i", "bd", ok ? "✓" : "✕"); t.append(b);
  if (!STILL) b.animate([{ transform: "scale(0)" }, { transform: "scale(1)" }], { duration: 380, easing: SPRING });
  if (!ok && !STILL) t.animate([{ translate: "0 0" }, { translate: "-7px 0" }, { translate: "7px 0" }, { translate: "-4px 0" }, { translate: "0 0" }], { duration: 420 });
}
function rotArtReset() {
  [...oldT, ...newT].forEach((t) => { t.getAnimations().forEach((a) => { if (a.effect.getTiming().iterations !== Infinity) a.cancel(); }); t.classList.remove("pend"); t.querySelectorAll(".bd").forEach((x) => x.remove()); });
  oldT.forEach((t) => { t.style.transform = SHOWN(t); t.style.opacity = 1; });
  newT.forEach((t) => { t.style.transform = HIDE(t); t.style.opacity = 0; });
}
rotArtReset();
let rotBusy = false;
const sleep = (ms) => new Promise((r) => setTimeout(r, STILL ? 0 : ms));
function rotReset() {
  stepEls.forEach((s) => s.className = "step");
  $("boxold").className = "drow live"; $("stold").textContent = "Live and monitored";
  $("boxnew").className = "drow"; $("stnew").textContent = "Not created yet";
  rotArtReset();
}
async function playRotation(failAt) {
  if (rotBusy) return;
  rotBusy = true; $("rotplay").disabled = $("rotfail").disabled = true;
  rotReset(); await sleep(400);
  const set = (i, cls) => { stepEls.forEach((s, k) => { if (k < i) s.className = "step done"; else if (k === i) s.className = "step " + cls; else s.className = "step"; }); };
  const text = (i) => { $("rotcap").textContent = (i + 1) + ". " + ROT[i][0] + ": " + ROT[i][1]; };
  for (let i = 0; i < ROT.length; i++) {
    set(i, "now"); text(i);
    if (i === 0) {                                        // the new decoys rise out of the folder
      $("boxnew").className = "drow watch"; $("stnew").textContent = "Created, not live";
      newT.forEach((t) => t.classList.add("pend"));
      newT.forEach((t, k) => move(t, SHOWN(t), 1, 850, k * 90, SPRING)); glowPulse();
    }
    if (i === 1) {                                        // each new decoy is checked before anything is removed
      $("stnew").textContent = "Monitored and self-tested";
      const bad = failAt === 2;
      for (const t of newT) { badge(t, !bad); await sleep(190); }
    }
    if (i === 2) { $("boxnew").className = "drow live"; $("stnew").textContent = "Live and monitored"; $("boxold").className = "drow watch"; $("stold").textContent = "Still monitored (retiring)"; newT.forEach((t) => t.classList.remove("pend")); oldT.forEach((t) => move(t, SHOWN(t), .45, 500, 0, "ease-out")); glowPulse(); }
    if (i === 3) { $("boxold").className = "drow gone"; $("stold").textContent = "Removed after grace period"; oldT.forEach((t, k) => move(t, SINK(t, k), 0, 800, k * 80, "cubic-bezier(.6,0,.8,.3)")); }
    if (i === 4) glowPulse();
    await sleep(1500);
    if (failAt === i + 1 && i === 1) {                    // failure: the new decoys drop back into the folder, the old ones stay
      set(i, "fail"); $("rotcap").textContent = "Check failed. The new decoy is removed. The old decoy stays live and monitored.";
      $("boxnew").className = "drow gone"; $("stnew").textContent = "Removed (rolled back)";
      $("boxold").className = "drow live"; $("stold").textContent = "Still live and monitored";
      await Promise.all(newT.map((t, k) => move(t, HIDE(t), 0, 700, k * 70, "cubic-bezier(.6,0,.8,.3)")));
      newT.forEach((t) => { t.classList.remove("pend"); t.querySelectorAll(".bd").forEach((x) => x.remove()); });
      glowPulse();
      rotBusy = false; $("rotplay").disabled = $("rotfail").disabled = false; return;
    }
  }
  stepEls.forEach((s) => s.className = "step done");
  $("rotcap").textContent = "Done. The new decoy is live, and it was monitored before the old one was removed.";
  rotBusy = false; $("rotplay").disabled = $("rotfail").disabled = false;
}
$("rotplay").addEventListener("click", () => playRotation(0));
$("rotfail").addEventListener("click", () => playRotation(2));

/* ================= 5 live demo ================= */
const LAYERS = ["network", "system", "software", "data"];
const LCOL = { network: "var(--sky)", system: "var(--mint)", software: "var(--lemon)", data: "var(--pink)" };
const rowCache = {};
let prevIds = {}, shownAlerts = "", shownRot = "", lastGen = null;
function setGen(v) {
  const g = $("gen"), txt = String(v);
  g.classList.toggle("nod", isNaN(+txt));
  if (g.textContent === txt) return;
  const bump = lastGen !== null && !isNaN(+txt) && !isNaN(+lastGen);   // the new number is in the page at once; only the entrance is animated
  g.textContent = txt; lastGen = txt;
  if (bump && !STILL) g.animate([{ transform: "translateY(40px) scale(.9)", opacity: 0 }, { transform: "none", opacity: 1 }], { duration: 650, easing: "cubic-bezier(.2,1.25,.35,1)" });
}
function buildRow(layer, L, s, changed) {
  const r = el("div", "lrow" + (changed && !STILL ? " hit" : "")); r.style.setProperty("--k", LCOL[layer]);
  const nm = el("div", "lname", layer); nm.style.color = LCOL[layer];
  const val = el("div", "lval"), tags = el("div", "ltags");
  if (!L) val.append(nodata());
  else {
    val.append(el("div", "lid", L.decoy_id + " - " + L.label));
    const ln = el("div", "lines"); for (const t of L.lines) ln.append(el("span", "lv", t)); val.append(ln);
    const ch = (s.changes || {})[layer];
    if (ch && ch.old && ch.new) {
      const chg = el("div", "chg"); chg.append(el("span", "lid", "Changed in generation " + s.changes_generation + ":  "), el("span", "old", "old: " + ch.old));
      val.append(chg);
    }
    for (const t of L.tags) tags.append(el("span", "chip " + t.kind, t.kind + ": " + t.name));
  }
  r.append(nm, val, tags);
  if (changed) setTimeout(() => r.classList.remove("hit"), 1400);
  return r;
}
function logLine(parts) { const d = el("div", "le"); for (const p of parts) d.append(p); return d; }
function sp(cls, t) { return el("span", cls, t); }
function renderLive(s) {
  $("backend").textContent = "backend=" + (s.backend || "sim");
  $("role").textContent = s.role ? "host role: " + s.role : "";
  setGen(s.has_state ? s.generation : "No data yet");
  const lr = s.last_rotation;
  $("last").textContent = lr && lr.at ? "last change " + clock(lr.at) : "";

  let changedAny = false;
  const rows = [];
  for (const layer of LAYERS) {
    const L = (s.layers || {})[layer];
    const sig = JSON.stringify([L, (s.changes || {})[layer], s.changes_generation]);
    const c = rowCache[layer];
    if (c && c.sig === sig) { rows.push(c.el); continue; }          // unchanged rows keep their element, so no animation restarts
    const changed = !!(L && prevIds[layer] && prevIds[layer] !== L.decoy_id);
    if (L) prevIds[layer] = L.decoy_id;
    const r = buildRow(layer, L, s, changed);
    rowCache[layer] = { sig, el: r }; rows.push(r); changedAny = true;
  }
  if (changedAny || !$("rows").children.length) fill("rows", rows);

  $("alertcount").textContent = s.event_count ? "(" + s.event_count + " stored)" : "";
  const asig = JSON.stringify(s.alerts || []);
  if (asig !== shownAlerts) {
    shownAlerts = asig;
    if (!s.alerts || !s.alerts.length) fill("alerts", nodata());
    else fill("alerts", s.alerts.map((a) => {
      const crit = a.severity === "critical";
      return logLine([sp("dim", clock(a.time) + "  "), sp(crit ? "c sev" : "sev", a.severity || "?"), sp(null, "  "),
        sp("lay-" + a.layer, a.layer), sp(null, "  " + a.event_type + (a.route ? " " + a.route + (a.retired ? " (old page)" : "") : "") + "  " + a.technique + "  "), sp("dim", a.decoy_id)]);
    }));
  }
  $("merged").textContent = s.merged || 0;
  $("evtotal").textContent = s.evidence_total || 0;
  const rsig = JSON.stringify(s.rotations || []);
  if (rsig !== shownRot) {
    shownRot = rsig;
    if (!s.rotations || !s.rotations.length) fill("rotations", nodata());
    else fill("rotations", s.rotations.map((r) => logLine([sp("dim", clock(r.time) + "  "), sp("m", "gen " + r.generation), sp(null, "  " + (r.action === "init" ? "init" : (r.layers || []).join(", ")) + (r.ok === false ? " FAILED" : "") + "  "), sp("dim", (r.reason || "").replace(/ event=.*/, ""))])));
  }
  liveState = s;
  renderResultsLive();
}
let liveState = null;
const conn = $("conn");
async function tick() {
  try {
    const r = await fetch("/api/state", { cache: "no-store" });
    if (!r.ok) throw new Error("HTTP " + r.status);
    renderLive(await r.json());
    conn.textContent = "live - updated " + new Date().toLocaleTimeString(); conn.className = "conn";
  } catch (e) {
    conn.textContent = "connection lost: " + e.message; conn.className = "conn bad";
  }
}
const result = $("result");
function show(cls, text) { result.className = "result " + cls; result.textContent = text; }
document.querySelectorAll("button[data-act]").forEach((b) => {
  b.addEventListener("click", async () => {
    const all = document.querySelectorAll("button[data-act]");
    all.forEach((x) => x.disabled = true);
    show("busy", b.textContent + " ... running");
    try {
      // only a fixed action name is sent; nothing typed by the user reaches a command
      const r = await fetch("/api/action/" + b.dataset.act, { method: "POST", headers: { "X-Dashboard": "1" } });
      const j = await r.json();
      if (j.ok) show("ok", (j.title + ": OK" + (j.output ? " - " + j.output.split("\n")[0] : "")).slice(0, 170));
      else show("err", (j.title || b.textContent) + " FAILED: " + (j.error || "HTTP " + r.status));
    } catch (e) {
      show("err", b.textContent + " FAILED: " + e.message);
    } finally {
      all.forEach((x) => x.disabled = false);
      tick();
    }
  });
});

/* ================= 6 selection ================= */
let role = "edge_web";
function renderSelection() {
  const sel = staticData && staticData.selector;
  if (!sel || !Object.keys(sel).length) { fill("roles", []); fill("bars", nodata()); return; }
  fill("roles", ["edge_web", "internal_data", "ssh_bastion"].map((r) => {
    const b = el("button", r === role ? "on" : "", r); b.type = "button";
    b.addEventListener("click", () => { role = r; renderSelection(); });
    return b;
  }));
  const d = sel[role];
  if (!d) { fill("bars", nodata()); return; }
  const rows = [];
  for (const p of d.ranking) {
    const chosen = d.selected.includes(p.layer);
    const blk = el("div", "brow" + (chosen ? "" : " off")); blk.style.setProperty("--k", LCOL[p.layer] || "var(--ink)");
    const name = el("div", "name", p.layer), track = el("div", "track"), f = el("div", "fill");
    track.append(f);
    blk.append(name, track, el("div", "val", p.score.toFixed(2)),
      el("div", "why", (chosen ? "Chosen: " : "Not chosen (budget " + d.budget + "): ") + p.reason));
    rows.push(blk);
    requestAnimationFrame(() => requestAnimationFrame(() => { f.style.width = Math.round(p.score * 100) + "%"; }));
  }
  fill("bars", rows);
}

/* ================= 7 results ================= */
function big(num, label, small) {
  const b = el("div", "nrow"); b.append(el("b", null, num), el("span", null, label), el("small", null, small)); return b;
}
function renderResultsStatic() {
  if (!staticData) return;
  const R = staticData.results, f = R.tests.final, d = R.saved_demo;
  const list = [
    big(f.passed === null ? "No data yet" : f.passed, "Phase II tests passed", "M2 " + R.tests.m2.passed + " \u2192 M4 " + R.tests.m4.passed + " \u2192 final " + f.passed),
    big(d && d.merged !== null ? d.merged : "No data yet", "alerts merged, saved demo", "results/final_demo_output.txt"),
    big(d ? Math.max(0, d.rotations - 1) : "No data yet", "rotations, saved demo", d ? "generation 1 to " + d.last_generation : ""),
  ];
  list.push(el("div", "nrow", "")); list[3].id = "livebig";
  fill("numbers", list);
  renderResultsLive();

  const P = staticData.phase1;
  const tb = el("table"), hd = el("tr");
  for (const h of ["", "Claim", "Paper", "Ours", "Status"]) hd.append(el("th", null, h));
  tb.append(hd);
  for (const r of P.rows) {
    const tr = el("tr");
    tr.append(el("td", "nw1", r.id), el("td", null, r.claim), el("td", "nw1", r.paper), el("td", "nw1", r.ours), el("td", null, r.status));
    tb.append(tr);
  }
  fill("phase1", [tb, el("div", "dim", P.note), el("div", "dim", "Source: " + P.source)]);
}
function renderResultsLive() {
  const b = $("livebig"); if (!b) return;
  b.replaceChildren();
  if (!liveState || !liveState.has_state) { b.append(el("b", null, "No data yet"), el("span", null, "this session (live)")); return; }
  b.append(el("b", null, (liveState.merged || 0) + " / " + Math.max(0, (liveState.rotation_total || 1) - 1)),
    el("span", null, "merged / rotations, live"), el("small", null, "this session"));
}

/* ================= 8 status ================= */
function renderStatus() {
  const S = staticData && staticData.status;
  if (!S || !S.found) { fill("cols3", nodata()); return; }
  const cols = [["real", "Real", "built"], ["simulated", "Simulated", "sim"], ["planned", "Planned", "plan"]].map(([k, title, cls]) => {
    const p = el("div", "col " + k), h = el("h3");
    h.append(el("span", "chip " + cls, title.toUpperCase()));
    const ul = el("ul");
    for (const it of S.columns[k]) { const li = el("li"); li.append(el("b", null, it.area + ": "), document.createTextNode(it.text)); ul.append(li); }
    p.append(h, ul); return p;
  });
  fill("cols3", cols);
}

/* ================= boot ================= */
async function boot() {
  try { staticData = await (await fetch("/api/static", { cache: "no-store" })).json(); } catch (e) { staticData = null; }
  renderSelection(); renderResultsStatic(); renderStatus();
  if (selNode) showNode(selNode);
}
boot();
tick(); setInterval(tick, 1000);
setCurrent(0);
if (location.hash && SECTIONS.includes(location.hash.slice(1))) jumpInstant(SECTIONS.indexOf(location.hash.slice(1)));
if (new URLSearchParams(location.search).has("notes")) setNotes(true);
// test aid for screenshots: ?only=<section> shows one section on its own
const onlySec = new URLSearchParams(location.search).get("only");
if (SECTIONS.includes(onlySec)) { secEls.forEach((x) => { if (x.id !== onlySec) x.style.display = "none"; }); setCurrent(SECTIONS.indexOf(onlySec)); }

/* ================= layout self-check (?check=1), used by the tests ================= */
if (new URLSearchParams(location.search).has("check")) {
  setTimeout(() => {
    const out = [];
    const vh = innerHeight;
    out.push("viewport " + innerWidth + "x" + vh);
    out.push("horizontal overflow: " + (document.documentElement.scrollWidth > innerWidth + 1 ? "YES " + document.documentElement.scrollWidth : "no"));
    secEls.forEach((s) => out.push("section " + s.id + " height " + s.scrollHeight + " (" + (s.scrollHeight > vh + 4 ? "TALLER than screen" : "fits") + ")"));
    const small = new Map();
    for (const e of document.querySelectorAll("body *")) {
      if (e.closest("svg") || e.closest("#menu")) continue;
      const own = [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
      if (!own) continue;
      const fs = parseFloat(getComputedStyle(e).fontSize);
      if (fs < 15.9) small.set(e.tagName + "." + e.className + " " + fs + "px", 1);
    }
    out.push("text under 16px: " + (small.size ? [...small.keys()].join("; ") : "none"));
    const cut = [];
    for (const e of document.querySelectorAll(".step, .card, .big, .panel, .barrow, button")) if (e.scrollWidth > e.clientWidth + 2) cut.push(e.className || e.tagName);
    out.push("cut-off boxes: " + (cut.length ? cut.join(", ") : "none"));
    const svg = $("archsvg").getBoundingClientRect();
    out.push("architecture svg " + Math.round(svg.width) + "x" + Math.round(svg.height) + " scale " + (svg.width / 1240).toFixed(2) + " (22 units = " + Math.round(22 * svg.width / 1240) + "px)");
    const pre = el("pre", null, out.join("\n")); pre.id = "checkout";
    pre.style.cssText = "position:fixed;left:12px;top:80px;z-index:999;background:#000;color:#fff;padding:12px;font:16px/1.35 Consolas,monospace;max-width:96vw;white-space:pre-wrap";
    document.body.append(pre);
  }, 2500);
}
