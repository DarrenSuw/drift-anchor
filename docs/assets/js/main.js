/* drift-anchor showcase. Data comes from data/showcase.js (scripts/build_showcase.py). */
(() => {
"use strict";
const D = window.SHOWCASE, R = D.results, thr = D.threshold;
const NS = "http://www.w3.org/2000/svg";
const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
const EASE = "cubic-bezier(.16,1,.3,1)";
const pct = (v, d = 1) => (v * 100).toFixed(d) + "%";
const fmt = v => v.toLocaleString("en-US");
const esc = s => String(s).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const COL = {detected:css("--detected"), missed:css("--missed"), false_alarm:css("--false"), cleared:css("--cleared")};
const WORD = {detected:"Attack caught", missed:"Attack missed", false_alarm:"False alarm", cleared:"Normal, cleared"};
const svg = (tag, attrs = {}, parent) => { const n = document.createElementNS(NS, tag); for (const k in attrs) n.setAttribute(k, attrs[k]); if (parent) parent.appendChild(n); return n; };
const src = m => `<a href="https://github.com/DarrenSuw/drift-anchor/blob/main/${m.source}" title="${esc(m.key)}">${esc(m.source.replace("results/", ""))}</a>`;
const fmtVal = v => typeof v === "number" ? +v.toPrecision(5) : v;

/* rolling digits: a state change reads as a ticker */
function roll(el, text) {
  text = String(text);
  if (el.dataset.v === text) return;
  const old = el.dataset.v || "";
  el.dataset.v = text; el.setAttribute("aria-label", text);
  if (reduce || old.length !== text.length || !el.querySelector(".col")) {
    el.innerHTML = [...text].map(ch => /\d/.test(ch)
      ? `<span class="col" aria-hidden="true" style="transform:translateY(-${(reduce || !old ? +ch : 0) * 1.1}em)">${[...Array(10).keys()].map(d => `<i>${d}</i>`).join("")}</span>`
      : `<span aria-hidden="true">${esc(ch)}</span>`).join("");
    if (reduce || !old) return;
    el.offsetHeight;
  }
  [...el.children].forEach((c, i) => { if (c.classList.contains("col")) c.style.transform = `translateY(-${+text[i] * 1.1}em)`; });
}
document.querySelectorAll(".tally .roll").forEach(el => roll(el, "0"));

/* nav border once the hero scrolls away */
const nav = document.getElementById("nav");
new IntersectionObserver(([e]) => nav.classList.toggle("scrolled", !e.isIntersecting)).observe(document.getElementById("hero-copy"));

/* hero: a horizon of flows. Ink points travel along the rim of one large
   boundary; a rare amber point is an attack that slipped below it. */
(() => {
  const field = document.getElementById("field"), fx = field.getContext("2d");
  let W = 0, H = 0, pts = [], on = true;
  const t0 = performance.now();
  function size() {
    const d = Math.min(devicePixelRatio || 1, 2);
    W = field.clientWidth; H = field.clientHeight;
    field.width = W * d; field.height = H * d; fx.setTransform(d, 0, 0, d, 0, 0);
    let s = 11; const r = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
    pts = Array.from({length:Math.round(Math.min(2200, W * 1.5))}, () => {
      const depth = Math.pow(r(), 2.6);
      return {a:r() * Math.PI * 2, d:depth, v:(.00006 + r() * .00012) * (r() < .5 ? 1 : 1.25), sz:.8 + r() * 1.3 * (1 - depth), amber:r() < .012, tw:r() * Math.PI * 2};
    });
  }
  function draw(now) {
    const R = Math.max(W * .82, 760), cx = W / 2, cy = H * .34 + R, t = now - t0;
    fx.clearRect(0, 0, W, H);
    const halo = fx.createRadialGradient(cx, cy - R, 0, cx, cy - R, R * .85);
    halo.addColorStop(0, "rgba(35,72,217,.09)"); halo.addColorStop(.4, "rgba(35,72,217,.02)"); halo.addColorStop(1, "rgba(247,248,250,0)");
    fx.fillStyle = halo; fx.fillRect(0, 0, W, H);
    fx.beginPath(); fx.arc(cx, cy, R, 0, Math.PI * 2); fx.fillStyle = "#ffffff"; fx.fill();
    const rim = fx.createLinearGradient(cx - R * .7, 0, cx + R * .7, 0);
    rim.addColorStop(0, "rgba(15,23,41,0)"); rim.addColorStop(.5, "rgba(15,23,41,.9)"); rim.addColorStop(1, "rgba(15,23,41,0)");
    fx.save(); fx.shadowColor = "rgba(35,72,217,.45)"; fx.shadowBlur = 30;
    fx.beginPath(); fx.arc(cx, cy, R, Math.PI * 1.06, Math.PI * 1.94); fx.strokeStyle = rim;
    fx.globalAlpha = .18; fx.lineWidth = 6; fx.stroke();
    fx.globalAlpha = 1; fx.shadowBlur = 10; fx.lineWidth = 1.2; fx.stroke(); fx.restore();
    for (const p of pts) {
      const ang = p.a + t * p.v, rr = R - p.d * R * .34, x = cx + Math.cos(ang) * rr, y = cy + Math.sin(ang) * rr;
      if (y > H || y < 0 || x < -4 || x > W + 4) continue;
      const edge = 1 - p.d, tw = .55 + .45 * Math.sin(t * .0012 + p.tw);
      if (p.amber) { fx.fillStyle = `rgba(35,72,217,${.9 * tw})`; fx.beginPath(); fx.arc(x, y, 1.6, 0, 7); fx.fill(); continue; }
      fx.fillStyle = `rgba(15,23,41,${(.08 + .82 * Math.pow(edge, 3)) * tw})`;
      fx.fillRect(x, y, p.sz, p.sz);
    }
  }
  const loop = now => { if (on) draw(now); requestAnimationFrame(loop); };
  size(); addEventListener("resize", () => { size(); if (reduce) draw(t0); });
  if (reduce) { draw(t0); return; }
  new IntersectionObserver(([e]) => on = e.isIntersecting).observe(field);
  document.addEventListener("visibilitychange", () => on = !document.hidden);
  requestAnimationFrame(loop);
  field.animate([{opacity:0}, {opacity:1}], {duration:1400, easing:EASE});
  document.querySelectorAll("#hero-title .line > span").forEach((el, i) =>
    el.animate([{transform:"translateY(105%)"}, {transform:"none"}], {duration:1100, delay:120 + i * 110, easing:EASE, fill:"backwards"}));
  [".hero .lede", "#hero-cta"].forEach((q, i) => document.querySelector(q).animate(
    [{opacity:0, transform:"translateY(12px)"}, {opacity:1, transform:"none"}], {duration:900, delay:480 + i * 120, easing:EASE, fill:"backwards"}));
})();

/* reading progress */
(() => {
  const bar = document.getElementById("progress"), doc = document.documentElement;
  const native = CSS.supports("animation-timeline: scroll()");
  let last = -1;
  const tick = () => {
    const max = doc.scrollHeight - innerHeight, p = max > 0 ? Math.min(1, scrollY / max) : 0;
    if (Math.abs(p - last) > .001) { last = p; if (!native) bar.style.setProperty("--p", p); bar.classList.toggle("done", p > .995); }
    requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
})();

/* nav: the section in view is marked in blue */
(() => {
  const links = [...document.querySelectorAll('.nav ul a')];
  const byId = Object.fromEntries(links.map(a => [a.getAttribute("href").slice(1), a]));
  const seen = new Map(), ind = document.getElementById("nav-ind");
  function place(a) {
    if (!a) { ind.style.opacity = 0; return; }
    const r = a.getBoundingClientRect(), pr = a.closest("ul").getBoundingClientRect();
    ind.style.width = r.width + "px"; ind.style.transform = `translateX(${r.left - pr.left}px)`; ind.style.opacity = 1;
  }
  addEventListener("resize", () => place(links.find(a => a.hasAttribute("aria-current"))));
  const spy = new IntersectionObserver(es => {
    es.forEach(e => seen.set(e.target.id, e.isIntersecting ? e.intersectionRatio : 0));
    const best = [...seen.entries()].filter(([, r]) => r > 0).sort((a, b) => b[1] - a[1])[0];
    links.forEach(a => a.removeAttribute("aria-current"));
    const cur = best && byId[best[0]];
    if (cur) cur.setAttribute("aria-current", "true");
    place(cur);
  }, {rootMargin:"-30% 0px -55% 0px", threshold:[0, .01, .1, .25, .5]});
  Object.keys(byId).forEach(id => { const el = document.getElementById(id); if (el) spy.observe(el); });
})();

/* reveals enhance visible content; nothing is hidden without JS */
const onSeen = new Map();
const io = new IntersectionObserver(es => es.forEach(e => {
  if (!e.isIntersecting) return;
  io.unobserve(e.target);
  if (!reduce && e.target.classList.contains("reveal"))
    e.target.animate([{opacity:0, transform:"translateY(12px)"}, {opacity:1, transform:"none"}], {duration:700, easing:EASE});
  (onSeen.get(e.target) || []).forEach(fn => fn());
}), {threshold:.15});
const whenSeen = (el, fn) => { onSeen.set(el, [...(onSeen.get(el) || []), fn]); io.observe(el); };
document.querySelectorAll(".reveal").forEach(el => io.observe(el));
const growBars = (scope, bars, base = 0) => {
  if (reduce) return;
  bars.forEach(b => b.style.transform = "scaleX(0)");
  whenSeen(scope, () => bars.forEach((b, k) => b.animate([{transform:"scaleX(0)"}, {transform:"scaleX(1)"}],
    {duration:1100, delay:base + k * 120, easing:EASE, fill:"forwards"}).onfinish = () => b.style.transform = ""));
};

/* ── hero: the closest call in the replay, a real flow ── */
(() => {
  const missed = D.flows.filter(f => f.outcome === "missed").sort((a, b) => (thr - a.attack_score) - (thr - b.attack_score));
  const f = missed[0], gap = thr - f.attack_score, lo = .90, span = 1 - lo;
  const pos = v => Math.max(0, Math.min(1, (v - lo) / span)) * 100;
  const box = document.getElementById("call");
  box.innerHTML = `
    <div class="top"><span>Closest call in the replay</span><span class="mono">${esc(f.flow_id)}</span></div>
    <h2 id="call-title">${esc(f.true_label)} over ${esc(f.features.service).toUpperCase()}, not flagged</h2>
    <p class="ctx">${esc(f.features.proto)} / ${esc(f.features.state)}, ${fmt(f.features.sbytes)} B out, ${fmt(f.features.dbytes)} B back</p>
    <div class="zoom" role="img" aria-label="Score ${f.attack_score} against threshold ${thr.toFixed(4)}">
      <div class="track"></div><div class="fill" style="width:${pos(f.attack_score)}%"></div>
      <div class="thr" style="left:${pos(thr)}%"><span>threshold ${thr.toFixed(4)}</span></div>
    </div>
    <div class="zoom-axis" aria-hidden="true"><span>0.90</span><span>score, zoomed</span><span>1.00</span></div>
    <div class="miss"><span class="num">${gap.toFixed(6)}</span><span class="lab">below the threshold, so no alert</span></div>
    <div class="reasons">${f.top_features.slice(0, 3).map(t => `<div><span class="mono">${esc(t.feature)} = ${esc(fmtVal(t.value))}</span><b>${t.shap >= 0 ? "+" : ""}${t.shap.toFixed(2)}</b></div>`).join("")}</div>
    <p class="sub" style="margin-top:12px">Top TreeSHAP reasons. Labelled test flow, scored offline by <span class="mono" style="white-space:nowrap">${esc(D.model_version)}</span>.</p>`;
  if (!reduce) {
    const fill = box.querySelector(".fill"), miss = box.querySelector(".miss");
    fill.style.transform = "scaleX(0)"; miss.style.opacity = 0;
    whenSeen(box, () => {
      box.animate([{opacity:0, transform:"translateY(14px)"}, {opacity:1, transform:"none"}], {duration:800, easing:EASE});
      fill.animate([{transform:"scaleX(0)"}, {transform:"scaleX(1)"}], {duration:1700, delay:250, easing:EASE, fill:"forwards"}).onfinish = () => fill.style.transform = "";
      miss.animate([{opacity:0}, {opacity:1}], {duration:600, delay:1400, easing:EASE, fill:"forwards"}).onfinish = () => miss.style.opacity = "";
    });
  }
})();

/* ── pipeline ── */
const NODES = {
  sensor:{x:16, y:150, w:128, t:"Zeek sensor", s:"conn.log"},
  extract:{x:178, y:150, w:142, t:"Feature extractor", s:"21 features, scan test"},
  sqs:{x:354, y:150, w:120, t:"SQS queue", s:"flow-features/v1"},
  scorer:{x:508, y:150, w:132, t:"Scorer Lambda", s:D.model_version},
  ddb:{x:770, y:40, w:150, t:"Alerts table", s:"DynamoDB + TreeSHAP"},
  sns:{x:950, y:40, w:150, t:"Email page", s:"SNS topic"},
  log:{x:770, y:262, w:150, t:"Prediction log", s:"S3, every flow"},
  api:{x:950, y:150, w:150, t:"Analyst API", s:"verdicts to labels", off:true},
  drift:{x:950, y:262, w:150, t:"Drift monitor", s:"daily PSI check", off:true},
};
const NH = 56, GX = 700, GY = 178, VBW = 1120, VBH = 360;
for (const n of Object.values(NODES)) { n.cx = n.x + n.w / 2; n.cy = n.y + NH / 2; n.r = n.x + n.w; }
const N = NODES, wiresG = document.getElementById("wires"), nodesG = document.getElementById("nodes");
const PATHS = {
  main:`M${N.sensor.cx},${GY} L${GX - 30},${GY}`,
  alert:`M${GX},${GY - 28} L${GX},${N.ddb.cy} L${N.ddb.cx},${N.ddb.cy} L${N.sns.cx},${N.sns.cy}`,
  clear:`M${GX},${GY + 28} L${GX},${N.log.cy} L${N.log.cx},${N.log.cy}`,
};
const pathEls = {};
for (const k in PATHS) pathEls[k] = svg("path", {d:PATHS[k], class:"wire"}, wiresG);
svg("path", {d:`M${N.ddb.cx},${N.ddb.y + NH} L${N.ddb.cx},${N.api.cy} L${N.api.x},${N.api.cy}`, class:"wire off"}, wiresG);
svg("path", {d:`M${N.log.r},${N.log.cy} L${N.drift.x},${N.drift.cy}`, class:"wire off"}, wiresG);
svg("path", {d:`M${N.scorer.cx},${N.scorer.y + NH} L${N.scorer.cx},${N.log.cy + 12} L${N.log.x},${N.log.cy + 12}`, class:"wire off"}, wiresG);
const lab = (x, y, t) => { svg("text", {x, y, class:"wlabel"}, wiresG).textContent = t; };
lab(GX + 10, N.ddb.cy - 10, "alert"); lab(GX + 10, N.log.cy - 10, "no alert");
lab(N.scorer.cx + 10, N.log.cy + 30, "every prediction is logged"); lab(N.ddb.cx + 10, N.api.cy - 10, "analyst review");
const halos = {};
for (const [k, n] of Object.entries(N)) {
  const g = svg("g", {class:"n" + (n.off ? " off" : "")}, nodesG);
  svg("rect", {x:n.x, y:n.y, width:n.w, height:NH, rx:10}, g);
  halos[k] = svg("rect", {x:n.x - 3, y:n.y - 3, width:n.w + 6, height:NH + 6, rx:13, class:"halo"}, g);
  svg("text", {x:n.x + 14, y:n.y + 24, class:"t"}, g).textContent = n.t;
  svg("text", {x:n.x + 14, y:n.y + 42, class:"s"}, g).textContent = n.s;
}
const gate = svg("g", {class:"gate"}, nodesG);
const gatePoly = svg("polygon", {points:`${GX},${GY - 28} ${GX + 30},${GY} ${GX},${GY + 28} ${GX - 30},${GY}`}, gate);
svg("text", {x:GX, y:GY - 40, "text-anchor":"middle"}, gate).textContent = `score ≥ ${thr.toFixed(4)}`;
const flash = (el, ms = 600) => { if (!reduce) el.animate([{opacity:.85}, {opacity:0}], {duration:ms, easing:"ease-out"}); };

const cv = document.getElementById("comets"), cx = cv.getContext("2d");
function sizeComets() { const r = cv.getBoundingClientRect(), d = Math.min(devicePixelRatio || 1, 2);
  cv.width = r.width * d; cv.height = r.height * d; cx.setTransform(d * r.width / VBW, 0, 0, d * r.height / VBH, 0, 0); }
sizeComets(); addEventListener("resize", sizeComets);

function shuffled(a, seed = 7) { a = a.slice(); let s = seed; const r = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; }
const order = shuffled(D.flows.map((_, i) => i));
let speed = 1, playing = false, next = 0, lastEmit = 0, pinned = false, prev = null, batch = 1;
const live = [], queue = [], counts = {detected:0, missed:0, false_alarm:0, cleared:0};
const T_MAIN = 2600, T_BRANCH = 1500, EMIT = 760, GAP = 150, TRAIL = 8;
const setCount = k => roll(document.getElementById("c-" + k), counts[k]);

/* queued sends leave the sensor GAP ms apart so a batch reads as a burst, not a pile */
function launch(ts) {
  if (next >= order.length) return;
  live.push({idx:order[next++], t:0, phase:"main", hist:[]});
  flash(halos.sensor);
  if (next >= order.length) endReplay();
}
function send(n) { for (let k = 0; k < n && next + queue.length < order.length; k++) queue.push(1); }
function scored(d) {
  const f = D.flows[d.idx];
  d.phase = f.alert ? "alert" : "clear"; d.t = 0; d.hist = [];
  counts[f.outcome]++; setCount(f.outcome); markStrip(d.idx);
  if (!pinned) select(d.idx);
  flash(halos.scorer, 500);
  if (!reduce) gatePoly.animate([{fill:f.alert ? "#dbe5fa" : "#eef0f4"}, {fill:"#ffffff"}], {duration:700, easing:"ease-out"});
}
function marker(ctx, o, x, y) {
  if (o === "missed") { ctx.beginPath(); ctx.arc(x, y, 5, 0, 7); ctx.fillStyle = "#fff"; ctx.fill(); ctx.lineWidth = 2.2; ctx.strokeStyle = COL.missed; ctx.stroke(); }
  else if (o === "false_alarm") { ctx.fillStyle = COL.false_alarm; ctx.fillRect(x - 5, y - 5, 10, 10); }
  else { ctx.beginPath(); ctx.arc(x, y, o === "cleared" ? 3.8 : o ? 5.4 : 4, 0, 7); ctx.fillStyle = o ? COL[o] : "#3f4a5c"; ctx.fill(); }
}
let lastQueued = 0;
function frame(ts) {
  const dt = prev === null ? 0 : Math.min(ts - prev, 100) * speed; prev = ts;
  if (playing && ts - lastEmit > EMIT / speed) { send(1); lastEmit = ts; }
  if (queue.length && ts - lastQueued > GAP / speed) { queue.shift(); launch(ts); lastQueued = ts; }
  cx.clearRect(0, 0, VBW, VBH);
  for (let i = live.length - 1; i >= 0; i--) {
    const d = live[i];
    d.t += dt / (d.phase === "main" ? T_MAIN : T_BRANCH);
    if (d.phase === "main" && d.t >= 1) scored(d);
    else if (d.phase !== "main" && d.t >= 1) { flash(d.phase === "alert" ? halos.sns : halos.log); if (d.phase === "alert") flash(halos.ddb); live.splice(i, 1); continue; }
    const p = pathEls[d.phase], pt = p.getPointAtLength(Math.min(d.t, 1) * p.getTotalLength());
    d.hist.unshift([pt.x, pt.y]); d.hist.length = Math.min(d.hist.length, TRAIL);
    const o = d.phase === "main" ? null : D.flows[d.idx].outcome, tint = o ? COL[o] : "#3f4a5c";
    for (let k = d.hist.length - 1; k > 0; k--) {
      cx.globalAlpha = (1 - k / TRAIL) * .22; cx.fillStyle = tint;
      cx.beginPath(); cx.arc(d.hist[k][0], d.hist[k][1], 3 * (1 - k / TRAIL) + .6, 0, 7); cx.fill();
    }
    cx.globalAlpha = 1; marker(cx, o, pt.x, pt.y);
  }
  requestAnimationFrame(frame);
}
requestAnimationFrame(frame);
function scoreNow(n) {
  for (let k = 0; k < n && next < order.length; k++) {
    const idx = order[next++], f = D.flows[idx];
    counts[f.outcome]++; setCount(f.outcome); markStrip(idx); select(idx);
  }
  if (next >= order.length) endReplay();
}
const playBtn = document.getElementById("play"), sendBtn = document.getElementById("send");
function endReplay() { playing = false; playBtn.textContent = "Replay finished"; playBtn.disabled = sendBtn.disabled = true; }
playBtn.addEventListener("click", () => {
  if (reduce) { scoreNow(order.length); return; }
  playing = !playing; pinned = false; playBtn.textContent = playing ? "Pause replay" : "Play replay";
});
sendBtn.addEventListener("click", () => { pinned = false; reduce ? scoreNow(batch) : send(batch); });
const pressGroup = (group, b) => group.querySelectorAll("button").forEach(o => o.setAttribute("aria-pressed", String(o === b)));
document.querySelectorAll("#batch button").forEach(b => b.addEventListener("click", () => {
  batch = +b.dataset.n; pressGroup(document.getElementById("batch"), b);
  sendBtn.textContent = `Send ${batch} ${batch === 1 ? "flow" : "flows"}`;
}));
document.querySelectorAll("#speed button").forEach(b => b.addEventListener("click", () => { speed = +b.dataset.speed; pressGroup(document.getElementById("speed"), b); }));
document.getElementById("reset").addEventListener("click", () => {
  playing = false; next = 0; pinned = false; live.length = 0; queue.length = 0;
  for (const k in counts) { counts[k] = 0; setCount(k); }
  playBtn.disabled = sendBtn.disabled = false; playBtn.textContent = reduce ? "Score all flows" : "Play replay";
  stripPts.forEach(p => p.style.opacity = .25);
});
if (reduce) { playBtn.textContent = "Score all flows"; document.getElementById("speed").hidden = document.getElementById("speed-lab").hidden = true; }
const nAtk = D.flows.filter(f => f.is_attack).length;
document.getElementById("sample-note").textContent =
  `The replay set is the CI smoke-test fixture: ${D.flows.length - nAtk} normal flows and ${nAtk} attacks, 4 from each of 9 families, chosen to cover every class rather than to match real traffic. Read the counts as examples, not rates.`;

/* ── score strip ── */
const strip = document.getElementById("strip");
const SX0 = 104, SX1 = 624, LIM = 12, AXY = 212;
const logit = v => Math.max(-LIM, Math.min(LIM, Math.log(Math.max(v, 1e-9) / Math.max(1 - v, 1e-9))));
const sx = v => SX0 + (logit(v) + LIM) / (2 * LIM) * (SX1 - SX0);
const ROWS = {attack:{y:58, label:"Attack flows"}, normal:{y:156, label:"Normal flows"}};
const ax = svg("g", {class:"axis"}, strip);
svg("line", {x1:SX0, x2:SX1, y1:AXY, y2:AXY}, ax);
for (const [v, txt] of [[0, "≈0"], [.001, "0.001"], [.1, "0.1"], [.5, "0.5"], [.9, "0.9"], [.99, "0.99"], [.999, "0.999"], [1, "≈1"]]) {
  svg("line", {x1:sx(v), x2:sx(v), y1:AXY, y2:AXY + 4}, ax);
  svg("text", {x:sx(v), y:AXY + 19, "text-anchor":"middle"}, ax).textContent = txt;
}
for (const r of Object.values(ROWS)) {
  svg("line", {x1:SX0, x2:SX1, y1:r.y, y2:r.y, stroke:"#edf0f4"}, ax);
  svg("text", {x:SX0 - 12, y:r.y + 4, "text-anchor":"end", style:"font:500 12px var(--sans);fill:#3f4a5c"}, ax).textContent = r.label;
}
const tx = sx(thr);
svg("line", {x1:tx, x2:tx, y1:16, y2:AXY, stroke:"#2348d9", "stroke-width":1, "stroke-dasharray":"4 4"}, strip);
svg("text", {x:tx - 8, y:12, "text-anchor":"end", style:"font:500 10.5px var(--mono);fill:#2348d9"}, strip).textContent = `threshold ${thr.toFixed(4)}`;
function svgMarker(parent, o, x, y) {
  const g = svg("g", {transform:`translate(${x},${y})`}, parent);
  if (o === "missed") svg("circle", {r:4.8, fill:"#fff", stroke:COL.missed, "stroke-width":2}, g);
  else if (o === "false_alarm") svg("rect", {x:-4.8, y:-4.8, width:9.6, height:9.6, rx:1.5, fill:COL.false_alarm}, g);
  else svg("circle", {r:o === "cleared" ? 3.6 : 5, fill:COL[o]}, g);
  svg("circle", {r:8.5, class:"ring"}, g);
  return g;
}
const stripPts = [], placed = {attack:[], normal:[]};
D.flows.forEach((f, i) => {
  const row = f.is_attack ? "attack" : "normal", x = sx(f.attack_score);
  let k = 0; while (placed[row].some(p => Math.abs(p.x - x) < 10.5 && p.k === k)) k++;
  placed[row].push({x, k});
  const y = ROWS[row].y + (k ? (k % 2 ? -1 : 1) * Math.ceil(k / 2) * 10 : 0);
  const g = svgMarker(strip, f.outcome, x, y);
  g.classList.add("pt"); g.setAttribute("tabindex", "0"); g.setAttribute("role", "button"); g.dataset.idx = i;
  g.setAttribute("aria-label", `${f.flow_id}, ${f.true_label}, score ${f.attack_score}, ${WORD[f.outcome]}`);
  g.style.opacity = .25;
  const pick = () => { pinned = true; select(i); markStrip(i); };
  g.addEventListener("click", pick);
  g.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
  g.addEventListener("mouseenter", e => tipOn(e, f)); g.addEventListener("mousemove", tipMove); g.addEventListener("mouseleave", tipOff);
  g.addEventListener("focus", e => tipOn(e, f)); g.addEventListener("blur", tipOff);
  stripPts[i] = g;
});
function markStrip(i) { stripPts[i].style.opacity = 1; }
strip.addEventListener("focusin", () => stripPts.forEach(p => p.style.opacity = 1));
const tip = document.getElementById("tip");
function tipOn(e, f) { tip.innerHTML = `<b>${esc(f.true_label)}</b>, score ${f.attack_score.toFixed(4)}<br>${WORD[f.outcome]}`; tip.classList.add("on"); tipMove(e); }
function tipMove(e) { let x = e.clientX, y = e.clientY;
  if (!x && !y) { const b = e.target.getBoundingClientRect(); x = b.right; y = b.top; }
  tip.style.left = Math.min(x + 14, innerWidth - 280) + "px"; tip.style.top = (y + 16) + "px"; }
function tipOff() { tip.classList.remove("on"); }

/* ── inspector ── */
const insp = document.getElementById("inspector");
function select(i) {
  const f = D.flows[i], ft = f.features;
  stripPts.forEach((p, j) => p.classList.toggle("sel", j === i));
  const gap = f.attack_score - thr;
  const dist = Math.abs(gap) < .01 ? `${Math.abs(gap).toFixed(6)} ${gap >= 0 ? "above" : "below"} the threshold` : `${gap >= 0 ? "above" : "below"} the threshold`;
  const maxAbs = Math.max(...f.top_features.map(t => Math.abs(t.shap)), 1e-9);
  const rows = f.top_features.map((t, k) => {
    const w = Math.abs(t.shap) / maxAbs * 50, pos = t.shap >= 0;
    return `<div class="shap-row"><span class="mono" title="${esc(t.feature)} = ${esc(fmtVal(t.value))}" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(t.feature)} = ${esc(fmtVal(t.value))}</span>
      <span class="shap-track"><i class="shap-bar${pos ? "" : " neg"}" style="left:${pos ? 50 : 50 - w}%;width:${w}%;background:${pos ? "#0f1729" : "#b7c0cd"};animation-delay:${k * 50}ms"></i></span>
      <span class="shap-num">${pos ? "+" : ""}${t.shap.toFixed(2)}</span></div>`;
  }).join("");
  const mk = f.outcome === "missed" ? `<svg width="16" height="16"><circle cx="8" cy="8" r="5.5" fill="#fff" stroke="${COL.missed}" stroke-width="2.2"/></svg>`
    : f.outcome === "false_alarm" ? `<svg width="16" height="16"><rect x="2.5" y="2.5" width="11" height="11" rx="2" fill="${COL.false_alarm}"/></svg>`
    : `<svg width="16" height="16"><circle cx="8" cy="8" r="${f.outcome === "cleared" ? 4 : 6}" fill="${COL[f.outcome]}"/></svg>`;
  const alertLine = f.alert ? `Alert raised as ${esc(f.predicted_type)}, calibrated P(attack) ${f.p_attack_calibrated >= .999 ? "above 99.9%" : pct(f.p_attack_calibrated)}.` : "No alert. Written to the prediction log only.";
  insp.innerHTML = `<h3>Selected flow <span class="mono" style="color:var(--ink-3);font-weight:400">${esc(f.flow_id)}</span></h3>
    <div class="verdict">${mk}<span>${WORD[f.outcome]}</span></div>
    <p class="sub" style="margin:0">${alertLine}</p>
    <dl class="kv">
      <dt>True label</dt><dd>${esc(f.true_label)}, known only because this is a labelled test flow</dd>
      <dt>Attack score</dt><dd>${f.attack_score.toFixed(6)}, ${dist}</dd>
      <dt>Connection</dt><dd>${esc(ft.proto)} / ${esc(ft.service)} / ${esc(ft.state)}, ${fmt(ft.sbytes)} B out, ${fmt(ft.dbytes)} B back, ${(+ft.dur).toFixed(3)} s</dd>
      ${f.alert_id ? `<dt>Alert id</dt><dd class="mono" style="word-break:break-all">${f.alert_id}</dd>` : ""}
    </dl>
    <div style="font-size:13px;font-weight:600">Top 5 reasons, TreeSHAP</div>
    <div>${rows}</div>
    <p class="sub">Bars to the right pushed the flow towards attack; bars to the left pushed it towards normal. The alert stores these values for the analyst.</p>`;
}
const tb = document.querySelector("#flow-table tbody");
D.flows.forEach(f => { const tr = document.createElement("tr");
  tr.innerHTML = `<td class="mono">${esc(f.flow_id)}</td><td>${esc(f.true_label)}</td><td>${f.attack_score.toFixed(6)}</td><td>${WORD[f.outcome]}</td><td>${f.alert ? esc(f.predicted_type) : ""}</td>`; tb.appendChild(tr); });

/* ── method ── */
const id = R.in_distribution, P = R.protocol, sz = P.split_sizes.value;
document.getElementById("facts").innerHTML = `
  <div class="fact"><h3>Data</h3><p>UNSW-NB15, 10 classes (normal and 9 attack families)</p>
    <p class="big">${fmt(sz.train)} / ${fmt(sz.val)} / ${fmt(sz.test)}</p><p class="sub">train, validation and test flows</p></div>
  <div class="fact"><h3>Selection</h3><p>Chosen by ${esc(P.selection_metric.value)}.</p><p class="sub">Protocol, as recorded: “${esc(P.protocol.value)}”</p><p class="sub">XGBoost ${esc(P.xgboost_version.value)}</p></div>
  <div class="fact"><h3>Held-out test, deployed model</h3><p class="big hl">${pct(id.detection.value)} <span class="sub" style="font-size:13px">detection, 95% CI ${pct(id.detection_ci.value[0])} to ${pct(id.detection_ci.value[1])}</span></p>
    <p class="sub">${pct(id.fpr.value, 2)} false alarms. Macro F1 ${P.macro_f1.value.toFixed(3)}. Attack-type accuracy at score 0.5: ${pct(P.attack_type_accuracy.value)}.</p></div>
  <div class="fact"><h3>Calibration</h3><p>Expected calibration error ${id.ece_raw.value.toFixed(3)} raw, ${id.ece_calibrated.value.toFixed(3)} after calibration, so a reported P(attack) can be read as a probability.</p>
    <p class="sub">${src(P.protocol)}</p></div>`;
(() => {
  const rows = R.ladder.value, lo = .60, hi = .80, x = v => (v - lo) / (hi - lo) * 100;
  const box = document.getElementById("ladder");
  box.innerHTML = `<div class="lrow hd" aria-hidden="true"><span>Level</span><span class="ft">Features</span><span></span><span class="v">Detection</span></div>` + rows.map(r => `<div class="lrow${r.level === "L6_live" ? " dep" : ""}">
      <span class="nm mono" title="${r.level}">${r.level}</span><span class="ft">${r.n_features}</span>
      <span class="lt"><i class="dot ${r.servable ? "on" : "offd"}" style="left:${x(r.detection)}%"></i></span>
      <span class="v">${pct(r.detection)}</span></div>`).join("") +
    `<div class="l-axis" aria-hidden="true"><span></span><span></span><span class="ticks">${[.6, .65, .7, .75, .8].map(v => `<span style="left:${x(v)}%">${v * 100}%</span>`).join("")}</span><span></span></div>`;
  const by = Object.fromEntries(rows.map(r => [r.level, r]));
  const gain = ((by.L6_live.detection - by.L3_conn_native.detection) * 100).toFixed(1);
  const ci = id.detection_ci.value;
  const inside = by.L0_full.detection >= ci[0] && by.L0_full.detection <= ci[1];
  document.getElementById("ladder-take").innerHTML = `Adding the seven <span class="mono">ct_*</span> window features (L3 to L6) adds ${gain} points. The 18 extra features in L0 that a sensor cannot produce reach ${pct(by.L0_full.detection)}, ${inside ? "inside" : "outside"} the deployed model's 95% CI. ${src(R.ladder)}`;
  if (!reduce) { const dots = box.querySelectorAll(".dot"); dots.forEach(d => d.style.opacity = 0);
    whenSeen(box, () => dots.forEach((d, k) => d.animate([{opacity:0, transform:"translate(-50%,-50%) scale(.3)"}, {opacity:1, transform:"translate(-50%,-50%) scale(1)"}], {duration:700, delay:k * 70, easing:EASE, fill:"forwards"}))); }
})();

/* ── results ── */
const bar = (v, c) => `<div class="bar ${c}" style="width:${Math.max(v * 100, .4)}%"></div>`;
const metric = (num, v, c, why) => v === null
  ? `<div class="metric"><div class="na">Not measured</div><div class="why">${why}</div></div>`
  : `<div class="metric"><div class="num">${num}</div>${bar(v, c)}<div class="why">${why}</div></div>`;
const cic = R.cic_ids2018, ctu = R.ctu13, wifi = R.real_wifi, ci = id.detection_ci.value;
[
  {b:"UNSW-NB15, held-out test", s:"The simulated network it was trained on", m:id.detection,
   det:metric(pct(id.detection.value), id.detection.value, "c", `95% CI ${pct(ci[0])} to ${pct(ci[1])}`),
   fa:metric(pct(id.fpr.value, 2), id.fpr.value, "f", "Target was 1% on validation")},
  {b:"CSE-CIC-IDS2018", s:"A different network, re-extracted with real Zeek", m:cic.attack_hits,
   det:metric(`${fmt(cic.attack_hits.value)} of ${fmt(cic.attack_flows.value)}`, cic.attack_hits.value / cic.attack_flows.value, "c", "Attack flows caught at the release threshold"),
   fa:metric(pct(cic.ordinary_fpr.value, 2), cic.ordinary_fpr.value, "f", "Ordinary hosts, confirmation days")},
  {b:"CTU-13 real botnets, 2011", s:"Neris, RBot and Virut, outside DNS and HTTP", m:ctu.botnet_recall_non_dns_http,
   det:metric(pct(ctu.botnet_recall_non_dns_http.value, 2), ctu.botnet_recall_non_dns_http.value, "c", `On DNS and HTTP it reaches ${pct(ctu.botnet_recall_dns_http.value)}, which traces to flow-shape miscalibration, not botnet behaviour`),
   fa:metric(pct(ctu.normal_fpr_non_dns_http.value, 2), ctu.normal_fpr_non_dns_http.value, "f", "Clean scenario 9 hosts, same scope")},
  {b:"Shared Wi-Fi, own captures", s:"Encrypted TLS flows with replies, 4 days", m:wifi.tls_fpr_release,
   det:metric("", null, "", "No labelled attacks in this traffic"),
   fa:metric(pct(wifi.tls_fpr_release.value), wifi.tls_fpr_release.value, "f", `${pct(wifi.tls_fpr_site.value)} after per-site calibration; TLS alerting on shared Wi-Fi is scoped out until handshake features are tested`)},
].forEach(r => {
  const d = document.createElement("div"); d.className = "row";
  d.innerHTML = `<div class="where"><b>${r.b}</b><span>${r.s}</span>${src(r.m)}</div>${r.det}${r.fa}`;
  document.getElementById("breakage").appendChild(d);
  growBars(d, [...d.querySelectorAll(".bar")]);
});

/* ── guardrails ── */
const G = R.guardrails;
(() => {
  const box = document.getElementById("thresholds"), max = Math.max(G.cic_fpr_release_threshold.value, .08);
  box.innerHTML = [["Release threshold", G.cic_fpr_release_threshold, "f"], ["Per-sensor threshold", G.cic_fpr_per_sensor_threshold, "c"]].map(([l, m, c]) =>
    `<div><div class="lab"><span>${l}</span>${src(m)}</div><div class="val">${pct(m.value)}</div><div class="bar ${c}" style="width:${m.value / max * 100}%"></div></div>`).join("") +
    `<p class="sub" style="margin:0">False alarms on ordinary hosts, CSE-CIC-IDS2018 test days.</p>`;
  growBars(box.closest(".cell"), [...box.querySelectorAll(".bar")], 150);
})();
(() => {
  const box = document.getElementById("psi"), lx = v => (Math.log10(v) + 1) / (Math.log10(30) + 1) * 100, atk = G.lab_attack_psi_vs_site.value;
  box.setAttribute("role", "img");
  box.setAttribute("aria-label", `Max feature PSI. Normal lab traffic: ${G.lab_benign_psi_vs_training.value} against the training data, ${G.lab_benign_psi_vs_site.value} against the site baseline. Four attacks against the site baseline: ${atk.join(", ")}. Alarm at 0.25.`);
  const dot = (v, c, k) => `<i class="pd ${c}" style="left:${lx(v)}%" data-k="${k}" title="PSI ${v}"></i>`;
  const al = withLabel => `<i class="al" style="left:${lx(.25)}%">${withLabel ? "<span>alarm 0.25</span>" : ""}</i>`;
  box.innerHTML = `<div class="plot" aria-hidden="true">
      <div class="prow"><span>Against the training data</span><div class="track">${al(false)}${dot(G.lab_benign_psi_vs_training.value, "n", 0)}</div></div>
      <div class="prow"><span>Against the site baseline</span><div class="track">${al(true)}${dot(G.lab_benign_psi_vs_site.value, "n", 0)}${atk.map((v, k) => dot(v, "a", k + 1)).join("")}</div></div>
      <div class="ticks2">${[.1, 1, 10].map(v => `<span style="left:${lx(v)}%">${v}</span>`).join("")}</div></div>
    <p class="sub" style="margin:8px 0 0"><span class="key n"></span>normal lab traffic <span class="key a"></span>four lab attacks. Max feature PSI, log scale. ${src(G.lab_benign_psi_vs_site)}</p>`;
  if (!reduce) { const dots = box.querySelectorAll(".pd"); dots.forEach(d => d.style.opacity = 0);
    whenSeen(box.closest(".cell"), () => dots.forEach(d => d.animate([{opacity:0, transform:"translate(-50%,-50%) scale(.4)"}, {opacity:1, transform:"translate(-50%,-50%) scale(1)"}],
      {duration:600, delay:200 + d.dataset.k * 100, easing:EASE, fill:"forwards"}))); }
})();
(() => {
  const n = G.lab_scan_trw_failed_contacts.value;
  document.getElementById("scan-copy").innerHTML = `During an Nmap scan of ${fmt(G.lab_scan_flows.value)} flows the model raised ${G.lab_scan_model_alerts.value} alerts. A sequential test on each source flagged the scanner after ${n} failed first contacts. ${src(G.lab_scan_flows)}`;
  document.getElementById("scanfigs").innerHTML =
    `<div><div class="val">${G.lab_scan_model_alerts.value} of ${fmt(G.lab_scan_flows.value)}</div><div class="lab">scan flows the model alerted on</div></div>` +
    `<div><div class="val">${n}</div><div class="lab">failed contacts before the test fired</div></div>`;
  const box = document.getElementById("contacts");
  box.innerHTML = Array.from({length:n}, (_, k) => `<i>${k + 1}</i>`).join("") + `<span class="flag">source flagged as a scan</span>`;
  whenSeen(document.getElementById("scan-cell"), () => [...box.children].forEach((c, k) => setTimeout(() => c.classList.add("on"), reduce ? 0 : 300 + k * 360)));
})();

/* ── alert budget ── */
const OP = id.operating_points.value, seg = document.getElementById("ops-seg");
function showOp(k) {
  const o = OP[k];
  pressGroup(seg, seg.querySelector(`[data-k="${k}"]`));
  roll(document.getElementById("op-thr"), o.threshold.toFixed(4));
  roll(document.getElementById("op-det"), (o.detection_rate * 100).toFixed(1) + "%");
  roll(document.getElementById("op-fa"), fmt(Math.round(o.alerts_per_1m_benign)));
  document.getElementById("op-note").textContent = Math.abs(o.threshold - thr) < 1e-9 ? "This is the deployed setting." : "Shown for comparison; not deployed.";
}
Object.keys(OP).sort((a, b) => a - b).forEach(k => { const b = document.createElement("button"); b.dataset.k = k;
  b.textContent = `${(+k * 100).toFixed(1).replace(/\.0$/, "")}%`; b.addEventListener("click", () => showOp(k)); seg.appendChild(b); });
showOp(Object.keys(OP).find(k => Math.abs(OP[k].threshold - thr) < 1e-9) || "0.01");

document.getElementById("prov").textContent = `Model ${D.model_version}, ${D.n_features} features, threshold ${thr.toFixed(4)}. Replay flows from the ${D.fixture_source}.`;
})();
