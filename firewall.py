"""Real host isolation: block all traffic except to the defense server.

Needs admin/root. Linux (nftables) and Windows (Defender Firewall).
Emergency undo:  python firewall.py release
"""

import ipaddress
import platform
import subprocess
import sys

NAME = "doomsday_guard"


# Run one firewall command.
def _run(args, text=None, check=True):
    try:
        subprocess.run(
            args,
            input=text,
            text=True,
            check=check,
            capture_output=True,
        )
    except FileNotFoundError:
        if check:
            raise RuntimeError(
                f"Required firewall utility is unavailable: {args[0]}"
            ) from None


# Cut this computer off from everything except the server.
def isolate(server_ip):
    ip = ipaddress.ip_address(server_ip)
    if ip.version != 4 or ip.is_loopback:
        raise ValueError("isolation needs the server's IPv4 LAN address")
    release()
    system = platform.system()
    if system == "Linux":
        _run(
            ["nft", "-f", "-"],
            f"""table inet {NAME} {{
  chain out {{ type filter hook output priority -10; policy drop;
    oifname "lo" accept; ip daddr {ip} accept; }}
  chain in {{ type filter hook input priority -10; policy drop;
    iifname "lo" accept; ip saddr {ip} accept; }}
}}""",
        )
    elif system == "Windows":
        # Block rules beat allow rules, so block every range except the server.
        others = ",".join(
            str(n)
            for n in ipaddress.ip_network("0.0.0.0/0").address_exclude(
                ipaddress.ip_network(f"{ip}/32")
            )
        )
        for direction in ("in", "out"):
            rule = [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={NAME}",
                f"dir={direction}",
                "action=block",
            ]
            _run(rule + [f"remoteip={others}"])
            _run(rule + ["remoteip=::/1,8000::/1"], check=False)  # IPv6
    else:
        raise RuntimeError(f"isolation is not supported on {system}")


# Remove only the rules that we added.
def release():
    system = platform.system()
    if system == "Linux":
        _run(["nft", "delete", "table", "inet", NAME], check=False)
    elif system == "Windows":
        _run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={NAME}"],
            check=False,
        )


if __name__ == "__main__":
    if sys.argv[1:] == ["release"]:
        release()
        print("Released.")
