import { useEffect, useState } from "react";
import NetworkMap from "./NetworkMap.jsx";
import { useDefense } from "./useDefense.js";

const MAP_LIMIT = 24; // more nodes than this become unreadable

// A device without an agent is not "safe": we simply cannot measure it.
const tone = (d) =>
  d.isolated ? "isolated" : d.red ? "red" : d.suspicious ? "warn"
  : !d.agent ? "off" : d.status.startsWith("learning") ? "learning" : "ok";
const word = {
  isolated: "Isolated",
  red: "Breached",
  warn: "Check",
  ok: "Protected",
  off: "Not monitored",
  learning: "Learning",
};
const rank = (d) =>
  (d.decision?.severity ?? 0) * 10 + (d.red ? 4 : 0) + (d.suspicious ? 2 : 0) + (d.agent ? 1 : 0);
const size = (n = 0) =>
  n > 1e6 ? `${(n / 1e6).toFixed(1)} MB` : n > 1e3 ? `${(n / 1e3).toFixed(1)} KB` : `${n} B`;

// Round gauge showing the current threat score.
function Dial({ score }) {
  return (
    <div className={`dial ${score > 60 ? "hot" : ""}`} style={{ "--v": score ?? 0 }}>
      <strong>{score == null ? "–" : Math.round(score)}</strong>
      <span>threat score</span>
    </div>
  );
}

// One moving graph. It fills from the first reading, even while the model is learning.
function Chart({ title, series, field, limit, idle }) {
  const values = series.map((p) => p[field]);
  const top = Math.max(limit ? 100 : 1, ...values.map((v) => v ?? 0));
  const points = values
    .map((v, i) => (v == null ? null : `${(i / 149) * 300},${66 - (v / top) * 62}`))
    .filter(Boolean)
    .join(" ");
  const last = values.at(-1);
  return (
    <figure>
      <figcaption>
        {title} <b>{last == null ? idle : field === "bytes_out_per_s" ? size(last) : Math.round(last)}</b>
      </figcaption>
      <svg viewBox="0 0 300 70" role="img" aria-label={title}>
        {limit && <line x1="0" x2="300" y1={66 - (limit / top) * 62} y2={66 - (limit / top) * 62} className="limit" />}
        <polyline points={points} />
      </svg>
    </figure>
  );
}

// Live graphs for every monitored device, side by side.
function Monitor({ devices, age }) {
  const watched = devices.filter(([, d]) => d.agent);
  return (
    <section className="card">
      <h2>Continuous monitor <small>updated {age}s ago</small></h2>
      {watched.length === 0 && <p>Graphs appear as soon as an agent connects.</p>}
      {watched.map(([ip, d]) => (
        <div key={ip}>
          <h3>{d.hostname || ip}: {d.status}</h3>
          <div className="charts">
            <Chart title="Threat score" series={d.series} field="score" limit={60}
              idle={d.isolated ? "paused" : "learning"} />
            <Chart title="Packets/s" series={d.series} field="packets_per_s" />
            <Chart title="Sent/s" series={d.series} field="bytes_out_per_s" />
            <Chart title="Connections" series={d.series} field="connections" />
          </div>
        </div>
      ))}
    </section>
  );
}

// Keep the map readable: show what matters, group the rest into one node.
function forMap(elements, devices, selected) {
  const ids = Object.keys(devices).sort((a, b) => rank(devices[b]) - rank(devices[a]));
  if (ids.length <= MAP_LIMIT) return elements;
  const hubs = elements.filter((e) => e.data.kind === "gateway").map((e) => e.data.source);
  const keep = new Set([selected, hubs[0], ...ids].filter((i) => devices[i]).slice(0, MAP_LIMIT));
  const shown = elements.filter((e) =>
    e.data.source ? keep.has(e.data.source) && keep.has(e.data.target) : keep.has(e.data.id),
  );
  const hub = keep.has(hubs[0]) ? hubs[0] : ids[0];
  return [
    ...shown,
    { data: { id: "rest", label: `+${ids.length - keep.size} more devices`, hex: "#a7a3c2" } },
    { data: { source: hub, target: "rest", kind: "gateway" } },
  ];
}

// Side panel: details and actions for the selected device.
function Device({ ip, d, online, send }) {
  const button = (action, text, enabled) => (
    <button
      disabled={!online || !enabled}
      onClick={() => {
        if (action === "isolate" && !window.confirm(`Cut ${ip} off for 2 minutes?`)) return;
        send(action, ip);
      }}
    >
      {text}
    </button>
  );
  const live = d.agent && !d.isolated;
  const plan = d.decision;
  return (
    <section>
      <h2>{d.hostname || ip}</h2>
      <p>{ip} · <b className={tone(d)}>{word[tone(d)]}</b> · {d.status}</p>
      {d.agent ? (
        <>
          <Dial score={d.score} />
          <div className="tiles">
            <div><b>{d.live.packets_per_s ?? "–"}</b>packets/s</div>
            <div><b>{size(d.live.bytes_out_per_s)}</b>sent/s</div>
            <div><b>{d.live.connections ?? "–"}</b>connections</div>
          </div>
        </>
      ) : (
        <p className="empty">No agent on this device, so it has no threat score. Start agent.py on it.</p>
      )}
      <p>Open ports: {d.ports.join(", ") || "none found"}</p>
      <p>Importance: {d.level} {button("importance", "Change", true)}</p>
      {plan && (
        <div className={`decision ${plan.action}`}>
          <h3>Recommended: {plan.action} (severity {plan.severity})</h3>
          <ul>{plan.why.map((w) => <li key={w}>{w}</li>)}</ul>
          <div className="actions">
            {plan.action === "isolate" && !d.isolated && button("approve", "Approve isolation", d.agent)}
            {plan.action !== "watch" && button("reject", "Reject", true)}
          </div>
        </div>
      )}
      {d.agent && (
        <>
          {d.processes.length > 0 && <p>Programs: {d.processes.join(", ")}</p>}
          <div className="actions">
            {d.isolated ? button("release", "Release", true) : button("isolate", "Isolate", true)}
            {d.rogue.length > 0 && button("stop", "Stop unknown program", true)}
            {button("resolve", "Mark recovered", d.incident)}
            {button("false_alarm", "False alarm", d.incident)}
          </div>
          <h3>Run a simulated attack</h3>
          <div className="actions">
            {button("flood", "Flood or scan", live)}
            {button("theft", "Data theft", live)}
            {button("rogue", "Rogue program", live)}
          </div>
        </>
      )}
    </section>
  );
}

// Events grouped by incident.
function History({ events }) {
  const groups = new Map();
  for (const e of events) {
    const key = e.incident ? `${e.device} #${e.incident}` : `note ${e.id}`;
    groups.set(key, [e, ...(groups.get(key) || [])]);
  }
  return (
    <section className="card">
      <h2>Incident history</h2>
      {events.length === 0 && <p>No incidents yet.</p>}
      <div className="history">
        {[...groups].map(([key, steps]) => (
          <article key={key}>
            <b>{steps[0].incident ? `Incident ${steps[0].incident} on ${steps[0].device}` : steps[0].device}</b>
            <ol>
              {steps.map((e) => (
                <li key={e.id} className={/detected|failed/.test(e.stage) ? "bad" : ""}>
                  <time>{new Date(e.ts * 1000).toLocaleTimeString()}</time> <b>{e.stage}</b>: {e.detail}
                </li>
              ))}
            </ol>
          </article>
        ))}
      </div>
    </section>
  );
}

// Login screen first, then the live dashboard.
export default function App() {
  const [token, setToken] = useState("");
  const [draft, setDraft] = useState("");
  const [error, setError] = useState("");
  const [picked, setSelected] = useState(null);
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("all");
  const [age, setAge] = useState(0);
  const { state, online, send } = useDefense(token, () => {
    setToken("");
    setError("The server rejected that token. Check DOOMSDAY_TOKEN and try again.");
  });

  useEffect(() => {
    // seconds since the server last sent data
    const updated = Date.now();
    setAge(0);
    const timer = setInterval(() => setAge(Math.round((Date.now() - updated) / 1000)), 1000);
    return () => clearInterval(timer);
  }, [state]);

  if (!token)
    return (
      <form className="login" onSubmit={(e) => { e.preventDefault(); setError(""); setToken(draft); }}>
        <div className="portal" aria-hidden="true" />
        <h1>Multiverse Defense</h1>
        <label htmlFor="token">Access token</label>
        <input id="token" type="password" value={draft} onChange={(e) => setDraft(e.target.value)} required />
        <button>Connect</button>
        {error && <p className="red" role="alert">{error}</p>}
      </form>
    );
  if (!state) return <p className="login">Connecting to the server…</p>;

  const devices = Object.entries(state.devices).sort((a, b) => rank(b[1]) - rank(a[1]));
  const count = (test) => devices.filter(([, d]) => test(d)).length;
  const agents = count((d) => d.agent);
  const breached = count((d) => d.red && !d.isolated);
  const selected = state.devices[picked] ? picked : devices[0]?.[0];
  const device = state.devices[selected];
  const top = Math.max(0, ...devices.map(([, d]) => (d.agent ? (d.score ?? 0) : 0)));
  // several devices can need isolating at once: approve them together
  const urgent = devices
    .filter(([, d]) => d.agent && !d.isolated && d.decision?.action === "isolate")
    .map(([ip]) => ip);
  const approveAll = () => {
    if (window.confirm(`Isolate ${urgent.join(", ")}?`)) urgent.forEach((ip) => send("approve", ip));
  };
  const listed = devices.filter(
    ([ip, d]) =>
      `${ip} ${d.hostname}`.toLowerCase().includes(search.toLowerCase()) &&
      (filter === "all" || (filter === "agents" ? d.agent : d.red || d.suspicious)),
  );
  const headline = !online
    ? "Signal lost. Reconnecting…"
    : breached
      ? `${breached} ${breached === 1 ? "timeline" : "timelines"} breached`
      : agents
        ? "No active breaches"
        : "Nothing is being monitored yet";

  return (
    <main>
      <header className={!online || !agents ? "stale" : breached ? "alarm" : ""}>
        <div>
          <h1>Multiverse Defense</h1>
          <p className="headline" role="status">{headline}</p>
          <p>Network {state.network || "scan in progress"}</p>
        </div>
        <dl>
          {[["Devices found", devices.length], ["Monitored", agents], ["Breached", breached],
            ["Isolated", count((d) => d.isolated)], ["Top score", agents ? Math.round(top) : "–"]].map(([name, n]) => (
            <div key={name}><dt>{name}</dt><dd>{n}</dd></div>
          ))}
        </dl>
      </header>
      {state.simulation && (
        <p className="banner">
          <b>VIRTUAL SIMULATION.</b> These devices, their traffic and the attacks are made up.
        </p>
      )}
      {!agents && (
        <p className="banner">
          No agent is connected, so there are no threat scores. Run <code>python agent.py --server 127.0.0.1:8000 --cafile cert.pem</code> in a second window.
        </p>
      )}
      <aside className="card">
        <input aria-label="Search devices" placeholder="Search IP or name" value={search} onChange={(e) => setSearch(e.target.value)} />
        <div className="actions">
          {[["all", "All"], ["agents", "Monitored"], ["alerts", "Alerts"]].map(([key, text]) => (
            <button key={key} aria-pressed={filter === key} onClick={() => setFilter(key)}>{text}</button>
          ))}
        </div>
        {urgent.length > 1 && (
          <button disabled={!online} onClick={approveAll}>Approve all {urgent.length} isolations</button>
        )}
        <nav aria-label="Devices">
          {listed.map(([ip, d]) => (
            <button key={ip} aria-pressed={ip === selected} onClick={() => setSelected(ip)}>
              <span>{d.hostname || ip}<small>{ip}</small></span>
              <b className={tone(d)}>{d.agent && d.score != null ? `${Math.round(d.score)} · ` : ""}{word[tone(d)]}</b>
            </button>
          ))}
          {listed.length === 0 && <p>No devices match.</p>}
        </nav>
      </aside>
      <div className="centre">
        <NetworkMap elements={forMap(state.elements, state.devices, selected)} selected={selected}
          onSelect={(id) => id !== "rest" && setSelected(id)} />
        <Monitor devices={devices} age={age} />
        <p className="forecast">
          {Object.keys(state.risk).length
            ? `At risk next: ${Object.entries(state.risk).sort((x, y) => y[1] - x[1]).slice(0, 4).map(([ip, r]) => `${ip} (${Math.round(r * 100)}%)`).join(", ")}. Estimated from assumed spread weights.`
            : "No spread predicted."}
        </p>
      </div>
      <aside className="card">
        {device ? <Device ip={selected} d={device} online={online} send={send} /> : <p>Scanning the network…</p>}
      </aside>
      <History events={state.events} />
    </main>
  );
}
