import argparse
import random
from enum import Enum

import networkx as nx


class NodeColor(str, Enum):
    GREEN = "GREEN"  # Safe / Healthy
    YELLOW = "YELLOW"  # At risk / Neighbor in blast radius
    RED = "RED"  # Compromised / Attacked
    GRAY = "GRAY"  # Isolated / Disconnected


COLOR_HEX = {
    NodeColor.GREEN: "#22c55e",
    NodeColor.YELLOW: "#eab308",
    NodeColor.RED: "#ef4444",
    NodeColor.GRAY: "#6b7280",
}

DEFAULT_TYPES = ["Core", "AI-Node", "Database", "Firewall", "Relay", "Auth"]


class MultiverseGraph:
    def __init__(self, num_nodes, k=4, p=0.4, node_types=None, seed=None):
        if k < 2:
            raise ValueError("k must be at least 2")
        if num_nodes <= k:
            raise ValueError(f"num_nodes must be greater than k ({k})")
        if not 0 <= p <= 1:
            raise ValueError("p must be between 0 and 1")

        self.rng = random.Random(seed)
        self.node_types = node_types or DEFAULT_TYPES
        self.G = nx.Graph()
        self._build(num_nodes, k, p)

    # Random demo network (command-line mode only).
    def _build(self, num_nodes, k, p):
        base = nx.connected_watts_strogatz_graph(
            num_nodes, k, p, tries=1000, seed=self.rng
        )
        for n in base.nodes():
            label = f"{self.rng.choice(self.node_types)}-{n + 1}"
            self.G.add_node(f"NODE-{n + 1}", label=label, color=NodeColor.GREEN)
        self.G.add_edges_from(
            (f"NODE-{u + 1}", f"NODE-{v + 1}") for u, v in base.edges()
        )

    @classmethod
    def from_state(cls, labels, edges, red=(), suspicious=(), isolated=()):
        """Build a coloured graph from observed devices and links."""
        self = cls.__new__(cls)
        self.rng = random.Random()
        self.G = nx.Graph()
        for n, label in labels.items():
            color = NodeColor.RED if n in red else NodeColor.GREEN
            self.G.add_node(n, label=label, color=color)
        self.G.add_edges_from((u, v) for u, v in edges if u in labels and v in labels)
        self.refresh_risk()
        for n in isolated:
            if n in self.G:
                self.isolate_node(n)
        for n in suspicious:  # last, because isolating recalculates the colours
            if n in self.G and self.G.nodes[n]["color"] == NodeColor.GREEN:
                self.G.nodes[n]["color"] = NodeColor.YELLOW
        return self

    def refresh_risk(self):
        """Recompute YELLOW from the nodes that are RED right now."""
        for n, color in self.G.nodes(data="color"):
            if color in (NodeColor.GREEN, NodeColor.YELLOW):
                near_red = any(
                    self.G.nodes[m]["color"] == NodeColor.RED
                    for m in self.G.neighbors(n)
                )
                self.G.nodes[n]["color"] = (
                    NodeColor.YELLOW if near_red else NodeColor.GREEN
                )

    # Mark a node compromised and its neighbours at risk.
    def trigger_attack(self, node_id=None):
        if node_id is None:
            healthy = [n for n, c in self.G.nodes(data="color") if c == NodeColor.GREEN]
            if not healthy:
                return None
            node_id = self.rng.choice(healthy)
        elif node_id not in self.G or self.G.nodes[node_id]["color"] == NodeColor.GRAY:
            return None

        self.G.nodes[node_id]["color"] = NodeColor.RED
        for neighbor in self.G.neighbors(node_id):
            if self.G.nodes[neighbor]["color"] == NodeColor.GREEN:
                self.G.nodes[neighbor]["color"] = NodeColor.YELLOW
        return node_id

    # Cut a node's links and recalculate risk.
    def isolate_node(self, node_id):
        if node_id not in self.G:
            return False
        self.G.nodes[node_id]["color"] = NodeColor.GRAY
        self.G.remove_edges_from(list(self.G.edges(node_id)))
        self.refresh_risk()
        return True

    # Nodes and links in the format the map expects.
    def get_cytoscape_data(self):
        nodes = [
            {
                "data": {
                    "id": n,
                    "label": d["label"],
                    "color": d["color"].value,
                    "hex": COLOR_HEX[d["color"]],
                }
            }
            for n, d in self.G.nodes(data=True)
        ]
        edges = [{"data": {"source": u, "target": v}} for u, v in self.G.edges()]
        return nodes + edges


# Command-line demo.
def main():
    parser = argparse.ArgumentParser(description="Network attack simulation")
    parser.add_argument("-n", "--nodes", type=int, help="Number of nodes")
    parser.add_argument("-k", type=int, default=4, help="Initial neighbors per node")
    parser.add_argument("-p", type=float, default=0.4, help="Rewiring probability")
    parser.add_argument("--types", nargs="+", help="Node type labels")
    parser.add_argument("--seed", type=int, help="Random seed for reproducibility")
    args = parser.parse_args()

    try:
        count = args.nodes if args.nodes is not None else int(input("How many nodes? "))
        net = MultiverseGraph(count, args.k, args.p, args.types, args.seed)
    except (ValueError, nx.NetworkXError) as error:
        parser.error(str(error))

    attacked = net.trigger_attack()
    print(f"\n[ALERT] Attack on: {attacked}")

    if input(f"Isolate {attacked}? (yes/no): ").strip().lower() in ("yes", "y"):
        net.isolate_node(attacked)
        print(f"[ACTION] {attacked} isolated (GRAY).")

    print("\nCurrent state:")
    for node, data in net.G.nodes(data=True):
        color = data["color"]
        print(f"  {node:<10} {data['label']:<16} {color.value:<8} {COLOR_HEX[color]}")


if __name__ == "__main__":
    main()
