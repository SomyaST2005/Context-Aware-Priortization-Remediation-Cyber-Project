"""
Attack paths towards one selected crown jewel, with the data a UI needs to
highlight them (union of nodes/edges, per-edge path counts, best path).

Works on a graph copy produced by ``crown_selection.with_crown_jewels``.
Enumeration is bounded (depth, path count, expansion budget); the cheapest
path is always computed exactly and included even if enumeration truncates.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

import networkx as nx

DEFAULT_MAX_DEPTH = 12
DEFAULT_MAX_PATHS = 200
EXPANSION_BUDGET = 200_000


def _edge_ids(graph: nx.MultiDiGraph, u: str, v: str) -> List[Tuple[str, Dict[str, Any]]]:
    data = graph.get_edge_data(u, v) or {}
    return sorted(((d.get("edge_id", f"{u}->{v}#{k}"), d) for k, d in data.items()), key=lambda x: x[0])


def _entries(graph: nx.MultiDiGraph, target: str) -> List[str]:
    return sorted(n for n, d in graph.nodes(data=True)
                  if d.get("type") == "asset" and d.get("is_entry_point") and n != target)


def _path_record(graph, nodes: List[str], edges: List[Dict[str, Any]], idx: int) -> Dict[str, Any]:
    cost = sum(e["traversal_cost"] for e in edges)
    prob = 1.0
    for e in edges:
        prob *= e["probability"]
    return {
        "id": f"cj_path_{idx}",
        "entry_point": nodes[0],
        "crown_jewel": nodes[-1],
        "nodes": nodes,
        "edges": [e["edge_id"] for e in edges],
        "hop_count": len(edges),
        "total_traversal_cost": round(cost, 4),
        "total_probability": round(prob, 6),
        "findings": [n for n in nodes if graph.nodes[n].get("type") == "finding"],
        "min_exploit_probability": min(
            (e["probability"] for e in edges if e.get("edge_type") == "EXPLOITS"), default=None
        ),
    }


def _cheapest(graph: nx.MultiDiGraph, entries: List[str], target: str, max_depth: int):
    """Exact cheapest entry->target path (min traversal cost) honouring max_depth."""
    simple = nx.DiGraph()
    pair: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for u, v in graph.edges():
        if u == v:
            continue
        best = min(_edge_ids(graph, u, v), key=lambda x: (x[1]["traversal_cost"], x[0]))[1]
        pair[(u, v)] = best
        simple.add_edge(u, v, weight=best["traversal_cost"])
    simple.add_node("__src__")
    for e in entries:
        simple.add_edge("__src__", e, weight=0.0)
    try:
        nodes = nx.dijkstra_path(simple, "__src__", target, weight="weight")[1:]
    except (nx.NetworkXNoPath, nx.NodeNotFound):
        return None
    if len(nodes) - 1 > max_depth:
        return None
    return nodes, [pair[(u, v)] for u, v in zip(nodes, nodes[1:])]


def find_paths_to_crown_jewel(
    graph: nx.MultiDiGraph,
    target: str,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_paths: int = DEFAULT_MAX_PATHS,
) -> Dict[str, Any]:
    entries = _entries(graph, target)
    relevant = nx.ancestors(graph, target) | {target}  # prune everything that cannot reach the target
    paths: List[Dict[str, Any]] = []
    truncated = False
    budget = EXPANSION_BUDGET

    for entry in entries:
        if entry not in relevant:
            continue
        # iterative DFS: stack of (node, iterator over (neighbour, edge-data))
        path_nodes = [entry]
        path_edges: List[Dict[str, Any]] = []
        on_path = {entry}

        def children(node):
            res = []
            for nb in sorted(graph.successors(node)):
                if nb in on_path or nb not in relevant:
                    continue
                for _, d in _edge_ids(graph, node, nb):
                    res.append((nb, d))
            return res

        stack = [iter(children(entry))]
        while stack:
            if len(paths) >= max_paths or budget <= 0:
                truncated = True
                break
            nxt = next(stack[-1], None)
            if nxt is None:
                stack.pop()
                if path_edges:
                    path_edges.pop()
                    on_path.discard(path_nodes.pop())
                continue
            budget -= 1
            nb, d = nxt
            if nb == target:
                paths.append(_path_record(graph, path_nodes + [nb], path_edges + [d], len(paths)))
                continue
            if len(path_edges) + 1 >= max_depth:
                continue
            path_nodes.append(nb)
            path_edges.append(d)
            on_path.add(nb)
            stack.append(iter(children(nb)))
        if truncated:
            break

    best = _cheapest(graph, entries, target, max_depth)
    if best is not None:
        nodes, edges = best
        sig = [p["edges"] for p in paths]
        rec = _path_record(graph, nodes, edges, len(paths))
        if rec["edges"] not in sig:
            paths.append(rec)
            if not truncated:
                truncated = True  # enumeration missed a path; flag it
    paths.sort(key=lambda p: (p["total_traversal_cost"], p["hop_count"], p["edges"]))
    for i, p in enumerate(paths):
        p["id"] = f"cj_path_{i}"
    return _decorate(graph, target, entries, paths, truncated, max_depth)


def _decorate(graph, target, entries, paths, truncated, max_depth) -> Dict[str, Any]:
    node_count: Dict[str, int] = {}
    edge_info: Dict[str, Dict[str, Any]] = {}
    for p in paths:
        for n in set(p["nodes"]):
            node_count[n] = node_count.get(n, 0) + 1
    by_id: Dict[str, Tuple[str, str, Dict[str, Any]]] = {}
    for u, v, d in graph.edges(data=True):
        by_id[d.get("edge_id", f"{u}->{v}")] = (u, v, d)
    for p in paths:
        for eid in p["edges"]:
            u, v, d = by_id[eid]
            info = edge_info.setdefault(eid, {
                "edge_id": eid, "source": u, "target": v, "edge_type": d.get("edge_type"),
                "traversal_cost": d.get("traversal_cost"), "probability": d.get("probability"),
                "path_count": 0, "on_best_path": False,
            })
            info["path_count"] += 1
    if paths:
        for eid in paths[0]["edges"]:
            edge_info[eid]["on_best_path"] = True

    findings: Dict[str, Dict[str, Any]] = {}
    for n, c in node_count.items():
        d = graph.nodes[n]
        if d.get("type") != "finding":
            continue
        vuln = graph.nodes.get(d.get("vulnerability_id"), {})
        findings[n] = {
            "finding_id": n, "asset_id": d.get("asset_id"), "port": d.get("port"),
            "cve_id": vuln.get("cve_id"), "title": vuln.get("title"),
            "cvss_score": vuln.get("cvss_score"), "known_exploited": vuln.get("known_exploited"),
            "path_count": c,
        }
    nodes = [{
        "node_id": n, "type": graph.nodes[n].get("type"), "name": graph.nodes[n].get("name"),
        "path_count": c, "is_entry_point": n in entries, "is_crown_jewel": n == target,
    } for n, c in sorted(node_count.items())]
    return {
        "crown_jewel": target,
        "entry_points_with_paths": sorted({p["entry_point"] for p in paths}),
        "path_count": len(paths),
        "truncated": truncated,
        "max_depth": max_depth,
        "best_path": paths[0] if paths else None,
        "paths": paths,
        "highlight": {
            "nodes": nodes,
            "edges": sorted(edge_info.values(), key=lambda e: (-e["path_count"], e["edge_id"])),
        },
        "findings_on_paths": sorted(findings.values(), key=lambda f: (-f["path_count"], f["finding_id"])),
    }
