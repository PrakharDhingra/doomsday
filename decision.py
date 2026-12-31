"""Explainable rules: attack type, severity, recommendation and spread prediction."""

import math

import networkx as nx

# Assumed chance of spread across one link. Heuristics, not measured values.
SPREAD = {"traffic": 0.7, "gateway": 0.3}
SERVER_PORTS = {21, 22, 80, 443, 445, 3306, 3389, 8000, 8080}
LEVELS = {1: "normal", 2: "server", 3: "critical"}


# Guess the likely cause from which measures rose.
def attack_types(reasons):
    high = {r["metric"] for r in reasons if r["direction"] == "above"}
    found = []
    if "bytes_out_per_s" in high:
        found.append("possible data theft")
    if high & {"packets_per_s", "connections"}:
        found.append("possible flooding or scanning")
    return found or ["unusual behaviour, cause unknown"]


# 1 normal, 2 server, 3 router; the operator can override.
def importance(ip, gateway, ports, override=None):
    if override:
        return override
    if ip == gateway:
        return 3
    return 2 if (ports or set()) & SERVER_PORTS else 1


# Turn score and context into a severity and a recommendation.
def decide(score, level, degree, has_agent, types):
    severity = min(100, round(0.7 * score + 10 * (level - 1) + 2 * min(degree, 5)))
    action = (
        "isolate" if severity >= 70 else "investigate" if severity >= 45 else "watch"
    )
    why = [
        f"Threat score {score:.0f} of 100",
        f"Device importance: {LEVELS[level]}",
        f"Directly linked to {degree} device(s)",
        "Likely cause: " + "; ".join(types),
    ]
    if action == "isolate" and not has_agent:
        action = "investigate"
        why.append("No agent here, so it cannot be isolated from this dashboard")
    return {"severity": severity, "action": action, "why": why}


def spread(nodes, links, sources, isolated=()):
    """Return ({device: chance it is reached next}, most central device)."""
    g = nx.Graph()
    g.add_nodes_from(n for n in nodes if n not in isolated)
    for (a, b), kind in links.items():
        if a in g and b in g:
            g.add_edge(a, b, cost=-math.log(SPREAD[kind]))
    risk = {}
    for source in sources:
        if source not in g:
            continue
        for node, cost in nx.single_source_dijkstra_path_length(
            g, source, weight="cost"
        ).items():
            chance = math.exp(-cost)
            if node not in sources and chance >= 0.08:
                risk[node] = max(risk.get(node, 0), round(chance, 2))
    central = nx.betweenness_centrality(g) if len(g) > 2 else {}
    critical = (
        max(central, key=central.get) if central and max(central.values()) > 0 else None
    )
    return risk, critical
