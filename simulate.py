"""VIRTUAL SIMULATION: the full dashboard with made-up devices. No real network is touched.

    python simulate.py          then open http://localhost:8010

The detector, decisions, spread prediction and history are the real code. The devices,
their traffic and the attacks are invented.
"""

import asyncio
import os
import random
import tempfile

import uvicorn

TOKEN = "simulation-only-token-not-for-real-use"
os.environ.update(DOOMSDAY_TOKEN=TOKEN, BASELINE_SAMPLES="30")
os.chdir(tempfile.mkdtemp())  # keep simulated history away from real history

import server  # noqa: E402  (must come after the two lines above)

NETWORK = "10.0.0.0/24"
ROUTER = "10.0.0.1"
# name: (ip, open ports, packets/s, bytes out/s, connections)
DEVICES = {
    "web-server": ("10.0.0.2", [80, 443], 220, 60000, 40),
    "database": ("10.0.0.3", [3306], 90, 20000, 15),
    "ai-node": ("10.0.0.4", [8000], 150, 40000, 20),
    "admin-pc": ("10.0.0.5", [3389], 60, 9000, 12),
    "auth-server": ("10.0.0.6", [443], 80, 12000, 18),
}
PEERS = {"web-server": ["database", "auth-server"], "ai-node": ["database"]}


# Pretend network scan.
def fake_scan():
    nodes = [{"ip": ROUTER, "hostname": "router", "open_ports": [{"port": 53}]}]
    for name, (ip, ports, *_) in DEVICES.items():
        nodes.append(
            {"ip": ip, "hostname": name, "open_ports": [{"port": p} for p in ports]}
        )
    return {"network": NETWORK, "gateway": ROUTER, "my_ip": ROUTER, "nodes": nodes}


class VirtualAgent:
    """Behaves like agent.py, but invents its readings."""

    def __init__(self, name):
        self.name, self.attack, self.left, self.isolated_for = name, None, 0, 0
        self.ip = DEVICES[name][0]

    # Obey a command, as a real agent would.
    async def send_json(self, command):
        action = command["action"]
        d = server.devices[self.ip]
        if action in ("flood", "theft", "rogue"):
            self.attack, self.left = action, 12
        elif action in ("isolate", "release"):
            self.isolated_for = 60 if action == "isolate" else 0
            d["isolated"] = action == "isolate"
            stage = "isolated" if d["isolated"] else "released"
            server.log(self.ip, f"Virtual firewall: {stage}", stage, True)
        elif action == "stop":
            self.attack = None
            server.log(self.ip, "Virtual program stopped", "stopped", True)

    # Invent one reading, inflated during an attack.
    def reading(self):
        _, _, packets, sent, conns = DEVICES[self.name]
        noise = lambda base: base * random.uniform(0.9, 1.1)  # noqa: E731
        metrics = {
            "packets_per_s": noise(packets),
            "bytes_out_per_s": noise(sent),
            "connections": noise(conns),
        }
        processes = {"python": 5, "system": 3}
        if self.attack == "flood":
            metrics["packets_per_s"] *= 40
            metrics["connections"] *= 30
        elif self.attack == "theft":
            metrics["bytes_out_per_s"] *= 200
        elif self.attack == "rogue":
            processes["rogue_ai"] = 25
        message = {
            "metrics": metrics,
            "processes": processes,
            "peers": [DEVICES[p][0] for p in PEERS.get(self.name, [])],
            "attack": self.attack,
            "isolated": self.isolated_for > 0,
        }
        self.left -= 1
        self.isolated_for = max(0, self.isolated_for - 1)
        if self.left <= 0:
            self.attack = None
        return message


# Feed readings to the server every second.
async def traffic():
    agents = [VirtualAgent(name) for name in DEVICES]
    server.apply_scan(fake_scan())
    for agent in agents:
        d = server.device(agent.ip)
        d["agent"], d["hostname"] = True, agent.name
        server.agents[agent.ip] = agent
    tick = 0
    while True:
        tick += 1
        if tick % 60 == 45:  # an unprompted attack about once a minute
            free = [a for a in agents if not a.isolated_for]
            if free:  # skip when every device is already isolated
                action = random.choice(["flood", "theft", "rogue"])
                await random.choice(free).send_json({"action": action})
        for agent in agents:
            server.apply_sample(agent.ip, agent.reading())
        await asyncio.sleep(1)


# Start the server and the virtual traffic.
async def main():
    server.scan = fake_scan
    server.SIMULATION = True
    web = uvicorn.Server(uvicorn.Config(server.app, port=8010, log_level="warning"))
    task = asyncio.create_task(traffic())
    print(f"VIRTUAL SIMULATION\nOpen http://localhost:8010\nAccess token: {TOKEN}")
    await web.serve()
    task.cancel()


if __name__ == "__main__":
    asyncio.run(main())
