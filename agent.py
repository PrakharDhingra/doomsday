"""Run on every device you want monitored (including the server laptop).

set/export DOOMSDAY_AGENT_TOKEN=<from: python security.py token HOSTNAME>
python agent.py --server 192.168.1.10:8000 [--allow-isolation]
"""

import argparse
import asyncio
import json
import os
import socket
import ssl
import time

import psutil
import websockets

import firewall
from sensors import FileWatcher, start_decoy

MAX_ISOLATION = 120  # seconds; safety net so a device is never cut off for good


# Measure this device's traffic over a few seconds.
def sample(interval, server_port):
    before = psutil.net_io_counters()
    start = time.monotonic()
    time.sleep(interval)
    after = psutil.net_io_counters()
    secs = time.monotonic() - start
    try:
        conns = [
            c
            for c in psutil.net_connections("inet")
            if c.status == psutil.CONN_ESTABLISHED and c.raddr
        ]
    except (psutil.AccessDenied, OSError):
        # Continue collecting aggregate traffic metrics even when the OS
        # does not grant permission to inspect per-process connections.
        conns = []
    metrics = {
        "packets_per_s": (
            after.packets_sent
            + after.packets_recv
            - before.packets_sent
            - before.packets_recv
        )
        / secs,
        "bytes_out_per_s": (after.bytes_sent - before.bytes_sent) / secs,
        "connections": len(conns),
    }
    peers = sorted(
        {
            c.raddr.ip.replace("::ffff:", "")
            for c in conns
            if c.raddr.port != server_port
        }
    )
    names = {}
    for c in conns:
        if c.pid and c.raddr.port != server_port:
            try:
                name = psutil.Process(c.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            names[name] = names.get(name, 0) + 1
    top = dict(sorted(names.items(), key=lambda kv: -kv[1])[:50])
    return metrics, peers, top


# Never stopped, even if flagged: ending these can crash or lock the computer.
PROTECTED = {
    "system",
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "explorer.exe",
    "systemd",
    "sshd",
}


def stop_programs(names):
    """Terminate processes with these names (never this agent or its parent)."""
    stopped = []
    requested = {n.lower() for n in names}
    for p in psutil.process_iter(["name"]):
        name = p.info["name"] or ""
        if (
            name.lower() in requested
            and name.lower() not in PROTECTED
            and p.pid not in (os.getpid(), os.getppid())
        ):
            try:
                p.terminate()
                stopped.append(p.info["name"])
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    if not stopped:
        raise RuntimeError("no running program could be stopped")
    return ", ".join(sorted(set(stopped)))


# Connect to the server, send readings and obey approved commands.
async def run(args):
    host, port = args.server.rsplit(":", 1)
    server_ip = socket.gethostbyname(host)
    state = {"until": 0, "simulate_until": 0, "attack": None}

    watcher = FileWatcher(args.watch) if args.watch else None
    hits = set()
    decoy = await start_decoy(args.decoy, hits) if args.decoy else None  # noqa: F841

    # Actions sent by the server. Risky ones need an --allow flag.
    async def commands(ws):
        async for raw in ws:
            command = json.loads(raw)
            action = command.get("action")
            error = detail = None
            try:
                if action == "isolate":
                    if not args.allow_isolation:
                        raise RuntimeError("agent started without --allow-isolation")
                    try:
                        firewall.isolate(server_ip)
                    except Exception:
                        firewall.release()  # never leave a half-applied block
                        raise
                    state["until"] = time.monotonic() + MAX_ISOLATION
                elif action == "stop":
                    if not args.allow_stop:
                        raise RuntimeError("agent started without --allow-stop")
                    detail = stop_programs(set(command["programs"]))
                elif action == "release":
                    firewall.release()
                    state["until"] = 0
                elif action in ("flood", "theft", "rogue"):
                    state["attack"] = action
                    state["simulate_until"] = time.monotonic() + 20
                    continue
            except Exception as exc:
                error = str(exc)
            await ws.send(
                json.dumps(
                    {"type": "ack", "action": action, "error": error, "detail": detail}
                )
            )

    while True:
        try:
            tls = (
                ssl.create_default_context(cafile=args.cafile) if args.cafile else None
            )
            scheme = "wss" if tls else "ws"
            async with websockets.connect(
                f"{scheme}://{args.server}/ws/agent", ssl=tls
            ) as ws:
                await ws.send(
                    json.dumps({"token": args.token, "hostname": socket.gethostname()})
                )
                listener = asyncio.create_task(commands(ws))
                try:
                    while True:
                        metrics, peers, processes = await asyncio.to_thread(
                            sample, args.interval, int(port)
                        )
                        # fake readings only, nothing is sent out
                        attack = (
                            state["attack"]
                            if time.monotonic() < state["simulate_until"]
                            else None
                        )
                        if attack == "flood":
                            for k in ("packets_per_s", "connections"):
                                metrics[k] = (metrics[k] + 100) * 50
                        elif attack == "theft":
                            metrics["bytes_out_per_s"] = (
                                metrics["bytes_out_per_s"] + 2000
                            ) * 500
                        elif attack == "rogue":
                            processes["simulated_rogue_ai"] = 25
                        if state["until"] and time.monotonic() > state["until"]:
                            firewall.release()
                            state["until"] = 0
                        changed = (
                            await asyncio.to_thread(watcher.changes) if watcher else 0
                        )
                        sources = sorted(hits)
                        hits.clear()
                        await ws.send(
                            json.dumps(
                                {
                                    "type": "sample",
                                    "metrics": metrics,
                                    "peers": peers,
                                    "attack": attack,
                                    "file_changes": changed,
                                    "decoy_hits": sources,
                                    "processes": processes,
                                    "isolated": bool(state["until"]),
                                }
                            )
                        )
                finally:
                    listener.cancel()
        except (OSError, websockets.WebSocketException) as exc:
            print("Disconnected, retrying:", exc)
            if state["until"] and time.monotonic() > state["until"]:
                firewall.release()
                state["until"] = 0
            await asyncio.sleep(3)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True, help="host:port of server.py")
    ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--allow-isolation", action="store_true")
    ap.add_argument("--allow-stop", action="store_true")
    ap.add_argument("--cafile", help="server's cert.pem, to use encrypted wss://")
    ap.add_argument("--watch", help="folder to watch for bulk file changes")
    ap.add_argument("--decoy", type=int, help="port for a decoy service, e.g. 2323")
    args = ap.parse_args()
    if args.interval <= 0 or args.interval > 300:
        ap.error("--interval must be greater than 0 and no more than 300 seconds")
    if args.decoy is not None and not 1 <= args.decoy <= 65535:
        ap.error("--decoy must be a TCP port between 1 and 65535")
    args.token = os.environ.get("DOOMSDAY_AGENT_TOKEN") or ap.error(
        "set DOOMSDAY_AGENT_TOKEN"
    )
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        pass
    finally:
        if args.allow_isolation:
            firewall.release()
