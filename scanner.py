"""Project Doomsday - local network scanner.
Scan only networks you own or have permission to test.

Install:  pip install psutil scapy
Run:      python scanner.py        (admin/sudo enables the Scapy ARP scan)
"""

import argparse
import ipaddress
import json
import platform
import re
import socket
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import psutil

PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    53: "dns",
    80: "http",
    139: "netbios",
    443: "https",
    445: "smb",
    3306: "mysql",
    3389: "rdp",
    8000: "http-alt",
    8080: "http-proxy",
}


def local_network(max_prefix=24):
    """Return (interface, my_ip, network) for the active connection."""
    if (
        isinstance(max_prefix, bool)
        or not isinstance(max_prefix, int)
        or not 22 <= max_prefix <= 30
    ):
        raise ValueError("max_prefix must be an integer between 22 and 30")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("8.8.8.8", 80))  # picks the outgoing interface; sends nothing
        except OSError:
            raise SystemExit("No route found. Connect to a network first.") from None
        my_ip = s.getsockname()[0]
    for name, addrs in psutil.net_if_addrs().items():
        for a in addrs:
            if a.family == socket.AF_INET and a.address == my_ip and a.netmask:
                net = ipaddress.ip_network(f"{my_ip}/{a.netmask}", strict=False)
                if net.prefixlen < max_prefix:  # cap the scan size
                    net = ipaddress.ip_network(f"{my_ip}/{max_prefix}", strict=False)
                if not net.is_private:
                    raise SystemExit("Not a private network, refusing to scan.")
                return name, my_ip, net
    raise SystemExit("No active network interface found.")


# Ask every address for its MAC (needs admin rights).
def arp_scan(iface, net):
    from scapy.all import ARP, Ether, srp

    answered, _ = srp(
        Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(net)),
        iface=iface,
        timeout=2,
        retry=1,
        verbose=False,
    )
    return {r.psrc: r.hwsrc.lower() for _, r in answered}


def ping_scan(net):
    """Fallback without admin rights: ping everything, then read the ARP table."""
    system = platform.system()
    count = "-n" if system == "Windows" else "-c"

    # Return the address if it really replied.
    def ping(ip):
        try:
            r = subprocess.run(
                ["ping", count, "1", str(ip)], capture_output=True, timeout=2
            )
            # Windows returns success even for "host unreachable"; a real reply has TTL=
            replied = r.returncode == 0 and (
                system != "Windows" or b"TTL=" in r.stdout.upper()
            )
            return str(ip) if replied else None
        except subprocess.TimeoutExpired:
            return None

    with ThreadPoolExecutor(64) as pool:
        alive = {ip for ip in pool.map(ping, net.hosts()) if ip}

    found = {ip: None for ip in alive}
    try:
        table = subprocess.run(
            ["arp", "-a"] if system != "Linux" else ["ip", "neigh"],
            capture_output=True,
            text=True,
            errors="ignore",
        ).stdout
    except FileNotFoundError:
        return found
    for line in table.splitlines():
        ip = re.search(r"\d+\.\d+\.\d+\.\d+", line)
        mac = re.search(r"(?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}", line)
        if ip and mac and ipaddress.ip_address(ip[0]) in net.hosts():
            clean = ":".join(p.zfill(2) for p in re.split("[:-]", mac[0].lower()))
            if clean != "ff:ff:ff:ff:ff:ff":
                found[ip[0]] = clean
    return found


def default_gateway():
    """The router address from this machine's routing table, or None."""
    try:
        from scapy.all import conf

        gateway = conf.route.route("0.0.0.0")[2]
        return None if gateway == "0.0.0.0" else gateway
    except Exception:
        return None


# Can we open a TCP connection to this port?
def is_open(ip, port):
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex((ip, port)) == 0


# Collect name and open ports for one device.
def inspect(ip, mac, ports_to_scan=PORTS):
    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except OSError:
        hostname = None
    ports = [
        {"port": p, "service": n} for p, n in ports_to_scan.items() if is_open(ip, p)
    ]
    return {"id": ip, "ip": ip, "mac": mac, "hostname": hostname, "open_ports": ports}


def telemetry():
    """Live stats for THIS machine only."""
    io = psutil.net_io_counters()
    try:
        conns = [
            f"{c.raddr.ip}:{c.raddr.port}"
            for c in psutil.net_connections("inet")
            if c.status == psutil.CONN_ESTABLISHED and c.raddr
        ]
    except psutil.AccessDenied:  # common on macOS without sudo
        conns = []
    return {
        "cpu": psutil.cpu_percent(interval=0.5),
        "ram": psutil.virtual_memory().percent,
        "bytes_sent": io.bytes_sent,
        "bytes_recv": io.bytes_recv,
        "connections": conns,
    }


def parse_ports(text):
    """'22,80,5000' -> {port: service name}"""
    result = {}
    for port in (int(p) for p in text.split(",")):
        if not 0 < port < 65536:
            raise ValueError(f"invalid port: {port}")
        result[port] = PORTS.get(port, "unknown")
    return result


# Find devices and their open ports on the current network.
def drop_proxy_arp(hosts, gateway, limit=4):
    """Some routers and hotspots answer ARP for every address with one MAC.

    Those entries are not real devices, so only the gateway is kept from them.
    """
    seen = Counter(mac for mac in hosts.values() if mac)
    return {ip: mac for ip, mac in hosts.items() if ip == gateway or seen[mac] <= limit}


def scan(ports_to_scan=PORTS, max_prefix=24):
    iface, my_ip, net = local_network(max_prefix)
    try:
        hosts, method = arp_scan(iface, net), "arp"
        if not hosts:
            raise RuntimeError("no ARP replies")
    except Exception:  # no admin rights, or Scapy/Npcap missing
        hosts, method = ping_scan(net), "ping"
    hosts = drop_proxy_arp(hosts, default_gateway())
    hosts.setdefault(my_ip, None)
    with ThreadPoolExecutor(32) as pool:
        nodes = list(pool.map(lambda h: inspect(*h, ports_to_scan), hosts.items()))
    nodes.sort(key=lambda n: ipaddress.ip_address(n["ip"]))
    return {
        "network": str(net),
        "my_ip": my_ip,
        "gateway": default_gateway(),
        "method": method,
        "nodes": nodes,
        "host": telemetry(),
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ports", type=parse_ports, default=PORTS, help="e.g. 22,80,5000")
    ap.add_argument("--max-prefix", type=int, default=24, choices=range(22, 31))
    args = ap.parse_args()
    print(json.dumps(scan(args.ports, args.max_prefix), indent=2))
