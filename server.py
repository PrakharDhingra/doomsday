"""Multiverse Defense backend.

    set/export DOOMSDAY_TOKEN=<long random secret>
    uvicorn server:app --host 0.0.0.0 --port 8000
Open http://localhost:8000
"""

import asyncio
import json
import math
import os
import secrets
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

import decision
import history
from config import FEATURES, MIN_STD
from anomaly_detector import AnomalyDetector
from graph_logic import MultiverseGraph
from scanner import local_network, scan
from security import device_token

TOKEN = os.environ.get("DOOMSDAY_TOKEN", "")
BASELINE = int(os.environ.get("BASELINE_SAMPLES", "150"))  # ~5 minutes at 2 s
SCAN_EVERY = int(os.environ.get("SCAN_SECONDS", "60"))
if BASELINE < 10:
    raise RuntimeError("BASELINE_SAMPLES must be at least 10.")
if SCAN_EVERY < 1:
    raise RuntimeError("SCAN_SECONDS must be at least 1.")
BULK_CHANGES = 30  # files changed between two readings
RISKY_PORTS = {23, 445, 3389}
SIMULATION = False  # set by simulate.py
STORE = Path("baselines.json")

devices, detectors, agents, dashboards = {}, {}, {}, set()
PROCS = Path("processes.json")  # programs seen while learning
known = json.loads(PROCS.read_text()) if PROCS.exists() else {}
baselines = json.loads(STORE.read_text()) if STORE.exists() else {}
net_info = {"gateway": None, "my_ip": None, "network": None, "scans": 0}


def save_json_atomic(path, data):
    """Persist JSON via replace so an interrupted write cannot truncate state."""
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(data, allow_nan=False),
        encoding="utf-8",
    )
    temporary.replace(path)


# Get a device's record, creating it the first time it is seen.
def device(ip):
    return devices.setdefault(
        ip,
        {
            "hostname": None,
            "ports": None,
            "peers": [],
            "agent": False,
            "score": None,
            "status": "scan-only",
            "reasons": [],
            "red": False,
            "suspicious": False,
            "isolated": False,
            "recent": deque(maxlen=10),
            "series": deque(maxlen=150),  # kept here so a page reload loses nothing
            "incident": None,
            "decision": None,
            "types": [],
            "importance": None,
            "unknown": {},
            "rogue": [],
        },
    )


# Add a line to the incident history.
def log(ip, message, stage="info", simulated=False):
    d = devices.get(ip)
    history.add(ip, stage, message, d and d["incident"], simulated)


# Connections for the map: via the router, or seen by an agent.
def links():
    hub, found = net_info["gateway"], {}
    if hub in devices:
        found = {(hub, ip): "gateway" for ip in devices if ip != hub}
    for ip, d in devices.items():
        for peer in d["peers"]:
            if peer in devices and peer != ip:
                found.pop((peer, ip), None)
                found[(ip, peer)] = "traffic"
    return found


# Main alert path: every kind of detection ends up here.
def raise_alert(ip, score, types, simulated=False):
    """Open or escalate this device's incident and record the recommendation."""
    d = devices[ip]
    new = d["incident"] is None
    fresh = [t for t in types if t not in d["types"]]
    if not new and not fresh and score < d["top"] + 10:
        return
    d["types"] += fresh
    unknown = "unusual behaviour, cause unknown"
    if len(d["types"]) > 1 and unknown in d["types"]:  # a specific cause replaces it
        d["types"].remove(unknown)
        fresh = [t for t in fresh if t != unknown] or d["types"][-1:]
    if new:
        d["incident"] = history.next_incident()
        d["top"] = 0
    d["top"] = max(d["top"], score)
    degree = sum(ip in pair for pair in links())
    level = decision.importance(ip, net_info["gateway"], d["ports"], d["importance"])
    d["decision"] = decision.decide(d["top"], level, degree, ip in agents, d["types"])
    d["red"] = d["red"] or d["top"] >= 60
    d["suspicious"] = True
    label = "SIMULATED: " if simulated else ""
    log(ip, label + "; ".join(fresh or ["score increased"]), "detected", simulated)
    log(
        ip,
        f"Recommend {d['decision']['action']} (severity {d['decision']['severity']})",
        "decided",
        simulated,
    )


# Close a device's incident.
def clear(ip):
    d = devices[ip]
    d.update(
        red=False,
        suspicious=False,
        score=None,
        status=(
            "isolated"
            if d["isolated"]
            else "monitoring" if ip in agents else "scan-only"
        ),
        reasons=[],
        incident=None,
        decision=None,
        types=[],
        unknown={},
        rogue=[],
    )


def profile(ip):
    """Baselines belong to a machine on a network, not to a reusable IP address."""
    return f"{net_info['network']}|{devices[ip]['hostname']}"


# Build the model from a finished baseline.
def train(key):
    detectors[key] = AnomalyDetector(
        baselines[key],
        features=FEATURES,
        history_size=5,
        required_anomalies=3,
        min_std=MIN_STD,
    )


# Update the device list from a network scan.
def apply_scan(result):
    if net_info["network"] not in (None, result["network"]):  # changed Wi-Fi
        for ip in [i for i in devices if i not in agents]:
            del devices[ip]
        net_info["scans"] = 0
        log("-", f"Network changed to {result['network']}")
    net_info.update({k: result[k] for k in ("gateway", "my_ip", "network")})
    seen = {node["ip"] for node in result["nodes"]}
    for ip, d in list(devices.items()):
        d["missed"] = 0 if ip in seen else d.get("missed", 0) + 1
        # forget devices that left, but keep anything under alert
        if d["missed"] >= 3 and ip not in agents and not (d["red"] or d["isolated"]):
            del devices[ip]
            log(ip, "Device left the network")
    first = net_info["scans"] == 0
    for node in result["nodes"]:
        ip = node["ip"]
        is_new = ip not in devices
        d = device(ip)
        ports = {p["port"] for p in node["open_ports"]}
        if ip not in agents:  # an agent's own name keys its saved baseline
            d["hostname"] = node["hostname"] or d["hostname"]
        if is_new and not first:
            raise_alert(ip, 45, ["new device joined the network"])
        if d["ports"] is not None and ports - d["ports"]:
            opened = ports - d["ports"]
            raise_alert(
                ip,
                90 if opened & RISKY_PORTS else 65,
                [f"newly opened ports {sorted(opened)}"],
            )
        d["ports"] = ports
    net_info["scans"] += 1


def update_unknown_processes(previous, names, known_names):
    """Count unknown programs only across consecutive telemetry observations."""
    known_set = set(known_names)
    current_unknown = {name for name in names if name not in known_set}
    return {name: previous.get(name, 0) + 1 for name in current_unknown}


# Handle one reading sent by an agent: learn from it or score it.
def apply_sample(ip, msg):
    """Validate and process one telemetry sample from an authenticated agent."""
    if not isinstance(msg, dict):
        raise ValueError("Agent sample must be a JSON object.")
    raw_metrics = msg.get("metrics")
    if not isinstance(raw_metrics, dict):
        raise ValueError("Agent sample metrics must be an object.")

    metrics = {}
    for feature in FEATURES:
        if feature not in raw_metrics:
            raise ValueError(f"Missing telemetry metric: {feature}")
        try:
            value = float(raw_metrics[feature])
        except (TypeError, ValueError, OverflowError):
            raise ValueError(f"Invalid telemetry metric: {feature}") from None
        if not math.isfinite(value):
            raise ValueError(f"Telemetry metric {feature} must be finite.")
        metrics[feature] = math.log1p(max(0.0, value))

    raw_peers = msg.get("peers", [])
    if not isinstance(raw_peers, list):
        raise ValueError("Agent peers must be a list.")
    d = device(ip)
    d["peers"] = [str(peer)[:64] for peer in raw_peers[:200]]
    live = {name: round(math.expm1(value)) for name, value in metrics.items()}
    d["series"].append({"score": None, **live})

    raw_processes = msg.get("processes", {})
    if not isinstance(raw_processes, dict):
        raise ValueError("Agent processes must be an object.")
    names = [str(name)[:60] for name in list(raw_processes)[:60]]

    raw_changes = msg.get("file_changes", 0)
    if (
        isinstance(raw_changes, bool)
        or not isinstance(raw_changes, int)
        or raw_changes < 0
    ):
        raise ValueError("file_changes must be a non-negative integer.")
    decoy_hits = msg.get("decoy_hits", [])
    if not isinstance(decoy_hits, list):
        raise ValueError("decoy_hits must be a list.")
    # sensor alerts are checked first, so they also work during isolation and learning
    changed = raw_changes
    if changed >= BULK_CHANGES:
        raise_alert(ip, 100, ["possible ransomware-like activity: many files changed"])
    for source in decoy_hits[:20]:
        if source in devices:  # the caller is the suspect, not the decoy's owner
            raise_alert(source, 100, [f"connected to the decoy service on {ip}"])
        else:
            log(ip, f"Decoy contacted by unlisted address {source}", "detected")
    isolated_now = msg.get("isolated", False)
    if not isinstance(isolated_now, bool):
        raise ValueError("isolated must be a boolean.")
    if d["isolated"] and not isolated_now:
        log(ip, "Network access restored automatically", "released")
    d["isolated"] = isolated_now
    raw_attack = msg.get("attack")
    attack = raw_attack if raw_attack in ("flood", "theft", "rogue") else None
    if d["isolated"]:
        d["status"] = "isolated"
        return
    if not net_info["network"]:
        return  # wait for the first scan
    key = profile(ip)
    if key not in detectors:
        if attack:
            return
        known[key] = sorted(set(known.get(key, [])) | set(names))
        samples = baselines.setdefault(key, [])
        samples.append(metrics)
        d["status"] = f"learning {len(samples)}/{BASELINE}"
        if len(samples) >= BASELINE:
            save_json_atomic(STORE, baselines)
            save_json_atomic(PROCS, known)
            train(key)
        return
    d["recent"].append((metrics, bool(attack), names))
    # coordination: watch devices next to a breach more closely
    detectors[key].required_anomalies = 2 if d.get("risk", 0) >= 0.5 else 3
    report = detectors[key].analyze(ip, metrics)
    d["score"], d["status"] = report["score"], "monitoring"
    d["series"][-1]["score"] = report["score"]
    # A program is suspicious only after appearing in consecutive samples.
    d["unknown"] = update_unknown_processes(d["unknown"], names, known.get(key, []))
    rogue = sorted(
        n for n, count in d["unknown"].items() if count >= 3 and key in known
    )
    history.reading(ip, attack, report["anomalous"] or bool(rogue))
    if report["anomalous"]:
        d["reasons"] = report["reasons"]
        raise_alert(
            ip, report["score"], decision.attack_types(report["reasons"]), bool(attack)
        )
    if rogue:
        d["rogue"] = rogue
        raise_alert(
            ip, 70, [f"possible rogue program: {', '.join(rogue)}"], bool(attack)
        )


# Everything the dashboard needs, rebuilt every second.
def snapshot():
    found = links()
    graph = MultiverseGraph.from_state(
        {ip: d["hostname"] or ip for ip, d in devices.items()},
        found,
        red={i for i, d in devices.items() if d["red"]},
        suspicious={i for i, d in devices.items() if d["suspicious"]},
        isolated={i for i, d in devices.items() if d["isolated"]},
    )
    risk, critical = decision.spread(
        devices,
        found,
        [i for i, d in devices.items() if d["red"] and not d["isolated"]],
        {i for i, d in devices.items() if d["isolated"]},
    )
    for i, d in devices.items():
        d["risk"] = risk.get(i, 0)
    elements = graph.get_cytoscape_data()
    for element in elements:
        data = element["data"]
        if "source" in data:
            pair = (data["source"], data["target"])
            data["kind"] = found.get(pair) or found.get(pair[::-1])
        else:
            data["risk"] = risk.get(data["id"], 0)
            data["critical"] = data["id"] == critical
    keys = (
        "agent",
        "score",
        "status",
        "reasons",
        "red",
        "suspicious",
        "isolated",
        "incident",
        "decision",
        "rogue",
    )
    info = {i: {k: d[k] for k in keys} for i, d in devices.items()}
    for i, d in devices.items():
        reading = d["recent"][-1][0] if d["recent"] else {}
        info[i]["live"] = {name: round(math.expm1(v)) for name, v in reading.items()}
        info[i]["hostname"] = d["hostname"]
        info[i]["series"] = list(d["series"])
        info[i]["ports"] = sorted(d["ports"] or [])
        info[i]["level"] = decision.LEVELS[
            decision.importance(i, net_info["gateway"], d["ports"], d["importance"])
        ]
        info[i]["processes"] = d["recent"][-1][2][:6] if d["recent"] else []
    return {
        "network": net_info["network"],
        "simulation": SIMULATION,
        "elements": elements,
        "devices": info,
        "risk": risk,
        "critical": critical,
        "events": history.recent(),
    }


# Rescan the network regularly.
async def scan_loop():
    while True:
        try:
            apply_scan(await asyncio.to_thread(scan))
        except (Exception, SystemExit) as exc:
            log("-", f"Scan failed: {exc}")
        await asyncio.sleep(SCAN_EVERY)


# Send fresh state to every dashboard each second.
async def push_loop():
    while True:
        state = snapshot()
        for ws in list(dashboards):
            try:
                await asyncio.wait_for(ws.send_json(state), 2)
            except Exception:
                dashboards.discard(ws)
        await asyncio.sleep(1)


# Start and stop the background tasks.
@asynccontextmanager
async def lifespan(app):
    if len(TOKEN) < 32:
        raise RuntimeError(
            "Set DOOMSDAY_TOKEN to a strong secret of at least 32 characters."
        )
    for key, samples in baselines.items():
        if len(samples) >= BASELINE:
            train(key)
    tasks = [asyncio.create_task(scan_loop()), asyncio.create_task(push_loop())]
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


app = FastAPI(lifespan=lifespan)
app.mount(
    "/assets",
    StaticFiles(directory=Path(__file__).parent / "static" / "assets", check_dir=False),
    name="assets",
)


@app.get("/health")
def health():
    """Minimal liveness endpoint for demos and deployment checks."""
    return {"status": "ok", "devices_seen": len(devices)}


# Serve the dashboard page.
@app.get("/")
def index():
    return FileResponse(Path(__file__).parent / "static" / "index.html")


# The first message on every connection must carry a valid token.
async def authenticate(ws, agent=False):
    await ws.accept()
    try:
        hello = await asyncio.wait_for(ws.receive_json(), 5)
        expected = device_token(TOKEN, str(hello["hostname"])) if agent else TOKEN
        if secrets.compare_digest(str(hello["token"]).encode(), expected.encode()):
            return hello
    except Exception:
        pass
    await ws.close(code=1008)
    return None


# One connection per monitored device.
@app.websocket("/ws/agent")
async def agent_socket(ws: WebSocket):
    hello = await authenticate(ws, agent=True)
    if not hello:
        return
    ip = ws.client.host  # trust the connection, not what the agent claims
    if ip.startswith("127."):
        ip = local_network()[1]
    d = device(ip)
    d["agent"], d["hostname"] = True, str(hello.get("hostname", ip))[:60]
    agents[ip] = ws
    try:
        while True:
            msg = await ws.receive_json()
            if not isinstance(msg, dict):
                log(ip, "Rejected malformed agent message", "failed")
                continue
            if msg.get("type") == "sample":
                try:
                    apply_sample(ip, msg)
                except (KeyError, TypeError, ValueError) as exc:
                    log(ip, f"Rejected invalid telemetry sample: {exc}", "failed")
            elif msg.get("type") == "ack":
                if msg["action"] == "stop" and not msg["error"]:
                    log(ip, f"Stopped program: {msg['detail']}", "stopped")
                elif msg["error"]:
                    log(ip, f"{msg['action']} FAILED: {msg['error']}", "failed")
                else:
                    d["isolated"] = msg["action"] == "isolate"
                    stage = "isolated" if d["isolated"] else "released"
                    log(ip, f"Device firewall: {stage}", stage)
    except (WebSocketDisconnect, KeyError, ValueError, TypeError, AttributeError):
        pass
    finally:
        if agents.get(ip) is ws:
            del agents[ip]
            d["agent"], d["status"] = False, "agent offline"


# Carry out a button pressed on the dashboard.
async def handle(action, ip):
    d = devices.get(ip)
    if not d:
        return
    if action in ("approve", "isolate", "release", "flood", "theft", "rogue"):
        if ip not in agents:
            log(ip, f"Cannot {action}: no agent on this device", "failed")
            return
        if action in ("approve", "isolate"):
            log(ip, "Operator approved isolation", "approved")
            action = "isolate"
        await agents[ip].send_json({"action": action})
    elif action == "stop" and d["rogue"]:
        if ip not in agents:
            log(ip, "Cannot stop: no agent on this device", "failed")
            return
        log(ip, f"Operator approved stopping {', '.join(d['rogue'])}", "approved")
        await agents[ip].send_json({"action": "stop", "programs": d["rogue"]})
    elif action == "reject" and d["decision"]:
        log(ip, "Operator rejected the recommendation", "rejected")
        d["decision"] = {**d["decision"], "action": "watch"}
    elif action == "importance":
        current = decision.importance(
            ip, net_info["gateway"], d["ports"], d["importance"]
        )
        d["importance"] = current % 3 + 1
    elif action in ("resolve", "false_alarm"):
        key = profile(ip)
        if action == "false_alarm" and key in baselines:
            real = [r for r in d["recent"] if not r[1]]
            baselines[key] = (baselines[key] + [r[0] for r in real])[-2000:]
            known[key] = sorted(
                set(known.get(key, []))
                | {n for r in real for n in r[2]}
                | set(d["rogue"])
            )
            save_json_atomic(STORE, baselines)
            save_json_atomic(PROCS, known)
            train(key)
        elif key in detectors:
            detectors[key].history.clear()
        if action == "resolve":
            log(ip, "Operator confirmed recovery", "recovered")
        else:
            log(ip, "Operator marked it a false alarm", "dismissed")
        clear(ip)
        d["recent"].clear()


# Live connection to one browser.
@app.websocket("/ws/dashboard")
async def dashboard_socket(ws: WebSocket):
    if not await authenticate(ws):
        return
    dashboards.add(ws)
    try:
        while True:
            msg = await ws.receive_json()
            try:
                await handle(msg.get("action"), msg.get("ip"))
            except Exception as exc:  # one failed action must not drop the dashboard
                log("-", f"Action failed: {exc}", "failed")
    except (WebSocketDisconnect, ValueError, AttributeError):
        pass
    finally:
        dashboards.discard(ws)
