"""
Renders VulnCorrelator's /attack-paths JSON output into a PNG graph for the README.

Usage:
    curl localhost:8000/attack-paths > paths.json
    python render_graph.py paths.json graph.png
"""
import json
import re
import sys

import matplotlib.pyplot as plt
import networkx as nx


def short_name(asset_str):
    """'10.0.1.10 (web01.corp.local)' -> 'web01.corp.local'; falls back to the raw string."""
    if not asset_str:
        return "?"
    m = re.search(r"\(([^)]+)\)", asset_str)
    return m.group(1) if m else asset_str


def main(json_path, out_path):
    with open(json_path) as f:
        data = json.load(f)

    paths = data.get("items", data.get("paths", data if isinstance(data, list) else []))
    if not paths:
        print("No paths found in JSON — nothing to draw.")
        return

    G = nx.DiGraph()
    G.add_node("internet", kind="entry")

    for path in paths:
        prev_node = "internet"
        for step in path.get("steps", []):
            asset_label = short_name(step.get("asset"))
            action = step.get("action", "")

            # Skip self-loops (e.g. privilege_escalation stays on the same host)
            # but tag the existing node so the escalation is still visible.
            if asset_label == prev_node:
                existing = G.nodes[asset_label].get("tags", "")
                G.nodes[asset_label]["tags"] = (existing + f"\n+ {action}").strip()
                continue

            G.add_node(asset_label, kind="host")
            G.add_edge(prev_node, asset_label, action=action)
            prev_node = asset_label

        # mark the final node of this path as a target
        G.nodes[prev_node]["kind"] = "target"

    # Color by node role
    color_map = {"entry": "#577590", "host": "#f8961e", "target": "#f94144"}
    colors = [color_map.get(G.nodes[n].get("kind", "host"), "#f8961e") for n in G.nodes]

    pos = nx.spring_layout(G, seed=42, k=1.8)
    fig, ax = plt.subplots(figsize=(11, 7))
    nx.draw(
        G, pos, with_labels=False, node_color=colors,
        node_size=2600, arrows=True, arrowsize=18,
        edge_color="#555", width=1.5, ax=ax
    )
    # Draw labels below each node so long hostnames don't get clipped by node circles
    label_pos = {k: (v[0], v[1] - 0.09) for k, v in pos.items()}
    nx.draw_networkx_labels(G, label_pos, font_size=8, ax=ax)

    edge_labels = nx.get_edge_attributes(G, "action")
    nx.draw_networkx_edge_labels(G, pos, edge_labels=edge_labels, font_size=7, ax=ax)

    ax.margins(0.15)
    ax.set_title("VulnCorrelator — Discovered Attack Paths")
    plt.savefig(out_path, dpi=150, bbox_inches="tight")
    print(f"Saved to {out_path} ({len(paths)} path(s), {G.number_of_nodes()} nodes)")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
