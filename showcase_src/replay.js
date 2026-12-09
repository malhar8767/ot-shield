// OT-Shield showcase: replays telemetry recorded from real runs (scripts/record_showcase.py) in place of the
// live backend. It overrides fetch() for /api/* so the demo UI runs unchanged on a static host.
(function () {
  const realFetch = window.fetch.bind(window);
  const now = () => Date.now() / 1000;
  const TS = new Set(["ts", "now", "report_at", "start", "end"]);
  let D = null;
  const E = { mode: "OTSHIELD", play: null, hold: null, mit: {}, released: new Set(), history: [], events: [],
              reports: [], lastReport: null, idleStart: now(), seen: new Set(), lastHist: 0 };

  const ready = realFetch("replay.json").then((r) => r.json()).then((d) => {
    D = d;
    ev("Showcase ready: replaying recorded OT-Shield runs (pipeline pump station, AI sensor, defence ON)", "good");
  });

  function shift(o, d) {
    if (Array.isArray(o)) return o.map((x) => shift(x, d));
    if (o && typeof o === "object") {
      const r = {};
      for (const [k, v] of Object.entries(o)) r[k] = TS.has(k) && typeof v === "number" ? v + d : shift(v, d);
      return r;
    }
    return o;
  }
  function ev(text, kind = "info", ts = now()) { E.events.push({ ts, kind, text }); E.events = E.events.slice(-60); }
  function pick(frames, elapsed) {
    const t0 = frames[0].now;
    let i = 0;
    while (i + 1 < frames.length && frames[i + 1].now - t0 <= elapsed) i++;
    return frames[i];
  }

  function state() {
    const t = now();
    let f, d, playing = false;
    if (E.play) {
      const p = E.play, el = t - p.t0;
      if (el > p.frames[p.frames.length - 1].now - p.recStart) finish();
      else {
        playing = true;
        f = pick(p.frames, el);
        d = p.t0 - p.recStart;
        for (const e of f.events) {
          const key = e.ts + e.text;
          if (e.ts >= p.recStart - 1.0 && !E.seen.has(key)) { E.seen.add(key); ev(e.text, e.kind, e.ts + d); }
        }
        E.events.sort((a, b) => a.ts - b.ts);
      }
    }
    if (!playing) {
      if (E.hold) { f = E.hold; }
      else {
        const idle = D.idle[E.mode], dur = idle[idle.length - 1].now - idle[0].now;
        f = pick(idle, (t - E.idleStart) % dur);
      }
    }
    const s = shift(f, t - f.now);
    s.now = t;
    s.controller = true;
    s.mode = E.mode;
    s.last_report = E.lastReport;
    if (!playing) { s.attack = null; s.attack_left = 0; s.incident = null; s.mitigations = { ...E.mit }; }
    for (const ip of E.released) delete s.mitigations[ip];
    s.events = E.events.slice(-40);
    if (t - E.lastHist >= 0.5) {
      E.lastHist = t;
      E.history.push([t, s.plant.level, s.plant.low_sp, s.plant.high_sp]);
      E.history = E.history.filter((h) => h[0] > t - 180);
    }
    s.history = E.history;
    return s;
  }

  function finish() {
    const p = E.play; E.play = null;
    const last = p.frames[p.frames.length - 1];
    const rep = D.reports.find((r) => r.id === p.report);
    if (rep) { E.reports.unshift({ ...rep, start: rep.start + (p.t0 - p.recStart) }); E.lastReport = rep.id; }
    E.mit = { ...last.mitigations };
    E.released = new Set();
    E.hold = last.pipeline.overpressure || last.pipeline.manual ? last : null;
    E.idleStart = now();
  }

  function reset(text, kind) {
    E.play = null; E.hold = null; E.mit = {}; E.released = new Set(); E.idleStart = now();
    ev(text, kind);
  }

  function cmd(c) {
    if (c === "mode_OTSHIELD" || c === "mode_ALERT_ONLY") {
      E.mode = c.slice(5);
      reset(`Defence ${E.mode === "OTSHIELD" ? "ON (OT-Shield tiered response)" : "OFF (alerts only)"}; plant reset`, E.mode === "OTSHIELD" ? "good" : "alert");
    } else if (c === "reset") {
      reset("Plant reset: line pressure 50 % of MAOP, automatic control, trip 70 %, all OpenFlow mitigations removed", "good");
    } else if (c.startsWith("attack_") && !E.play) {
      const sc = D.scenarios[`${E.mode}_${c.slice(7)}`];
      if (!sc) return;
      E.hold = null; E.mit = {}; E.released = new Set();
      // drop frames captured before the controller processed the command (they still show the previous state)
      const i0 = Math.max(0, sc.frames.findIndex((f) => f.incident));
      const frames = sc.frames.slice(i0);
      E.play = { frames, t0: now(), recStart: frames[0].now, report: sc.report };
    }
  }

  window.fetch = async (url, opts = {}) => {
    const u = String(url), method = (opts.method || "GET").toUpperCase();
    if (!u.startsWith("/api/")) return realFetch(url, opts);
    await ready;
    const json = (o) => new Response(JSON.stringify(o), { headers: { "Content-Type": "application/json" } });
    if (u.startsWith("/api/state")) return json(state());
    if (u.startsWith("/api/reports")) return json(E.reports);
    let m = u.match(/^\/api\/cmd\/(\w+)/);
    if (m && method === "POST") { cmd(m[1]); return json({ ok: true }); }
    m = u.match(/^\/api\/release\/([\d.]+)/);
    if (m && method === "POST") { E.released.add(m[1]); ev(`Mitigation for ${m[1]} released by the operator`, "release"); return json({ ok: true }); }
    return new Response("not found", { status: 404 });
  };
})();
