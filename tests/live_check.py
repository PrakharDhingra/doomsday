"""Scripted dashboard for live_netns.sh. Exits non-zero on the first failed step."""

import asyncio
import json
import os
import ssl
import subprocess
import time

import websockets

A, B = "10.77.0.2", "10.77.0.3"


def reachable():
    """Can device A ping device B?"""
    command = ["ip", "netns", "exec", "dd-a", "ping", "-c1", "-W1", B]
    # 'ip netns exec' from inside another namespace still finds dd-a by name
    return subprocess.run(command, capture_output=True).returncode == 0


async def main():
    tls = ssl.create_default_context(cafile="cert.pem")
    url = "wss://10.77.0.1:8000/ws/dashboard"
    async with websockets.connect(url, ssl=tls, max_size=None) as ws:
        await ws.send(json.dumps({"token": os.environ["DOOMSDAY_TOKEN"]}))

        async def until(step, test, seconds=90):
            start = time.monotonic()
            async with asyncio.timeout(seconds):
                while True:
                    state = json.loads(await ws.recv())
                    if test(state):
                        print(
                            f"PASS  {step} ({time.monotonic() - start:.0f}s)",
                            flush=True,
                        )
                        return state

        def has(state, ip, key, value):
            return state["devices"].get(ip, {}).get(key) == value

        state = await until(
            "both agents connected and monitored",
            lambda s: has(s, A, "status", "monitoring")
            and has(s, B, "status", "monitoring"),
        )
        print("      devices found by the scan:", sorted(state["devices"]))
        assert reachable(), "A cannot ping B before isolation"
        print("PASS  A can reach B before isolation")

        await ws.send(json.dumps({"action": "flood", "ip": B}))
        await until("simulated attack on B detected", lambda s: has(s, B, "red", True))

        await ws.send(json.dumps({"action": "approve", "ip": B}))
        await until(
            "B reports firewall isolation", lambda s: has(s, B, "isolated", True)
        )
        assert not reachable(), "B is still reachable while isolated"
        print("PASS  A cannot reach B while B is isolated")

        await ws.send(json.dumps({"action": "release", "ip": B}))
        await until("B released", lambda s: has(s, B, "isolated", False))
        assert reachable(), "B unreachable after release"
        print("PASS  A can reach B again")


asyncio.run(main())
