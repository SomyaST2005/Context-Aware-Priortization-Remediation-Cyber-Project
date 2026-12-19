"""
Crown-jewel selection: a per-request choice applied to an in-memory copy of
the graph. Nothing here writes to the database, so the persisted
``is_crown_jewel`` flags (and every existing analysis) are unaffected.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List

import networkx as nx


class CrownSelectionError(ValueError):
    pass


def with_crown_jewels(graph: nx.MultiDiGraph, asset_ids: Iterable[str]) -> nx.MultiDiGraph:
    """
    Return a copy of ``graph`` in which exactly ``asset_ids`` are crown jewels.
    The selection replaces the stored flags (the user's pick is the truth for
    this request). The original graph is not modified.
    """
    chosen = list(dict.fromkeys(asset_ids))
    if not chosen:
        raise CrownSelectionError("Select at least one asset as crown jewel.")
    for a in chosen:
        data = graph.nodes.get(a)
        if data is None or data.get("type") != "asset":
            raise CrownSelectionError(f"'{a}' is not an asset in this scenario.")
    g = graph.copy()
    for node, data in g.nodes(data=True):
        if data.get("type") == "asset":
            data["is_crown_jewel"] = node in chosen
    return g


def list_candidates(graph: nx.MultiDiGraph) -> List[Dict[str, Any]]:
    """Assets a user may pick, most valuable first, with a cheap exposure hint."""
    out = []
    for node, d in graph.nodes(data=True):
        if d.get("type") != "asset":
            continue
        incoming_findings = [p for p in graph.predecessors(node) if graph.nodes[p].get("type") == "finding"]
        out.append({
            "asset_id": node, "name": d.get("name"), "asset_type": d.get("asset_type"),
            "network_zone": d.get("network_zone"), "ip_address": d.get("ip_address"),
            "criticality": d.get("criticality"), "is_entry_point": bool(d.get("is_entry_point")),
            "is_crown_jewel": bool(d.get("is_crown_jewel")),
            "exploitable_findings": len(incoming_findings),
        })
    out.sort(key=lambda a: (-(a["criticality"] or 0), a["asset_id"]))
    return out


def selection_summary(graph: nx.MultiDiGraph, asset_id: str) -> Dict[str, Any]:
    """Describe what choosing ``asset_id`` as crown jewel means for this graph."""
    g = with_crown_jewels(graph, [asset_id])
    entries = [n for n, d in g.nodes(data=True) if d.get("type") == "asset" and d.get("is_entry_point")]
    ancestors = nx.ancestors(g, asset_id)
    entries_with_path = [e for e in entries if e != asset_id and e in ancestors]
    can_reach = sorted(n for n in ancestors if g.nodes[n].get("type") == "asset")
    d = g.nodes[asset_id]
    return {
        "asset_id": asset_id, "name": d.get("name"), "asset_type": d.get("asset_type"),
        "criticality": d.get("criticality"), "is_entry_point": bool(d.get("is_entry_point")),
        "exploitable_findings": sum(1 for p in g.predecessors(asset_id) if g.nodes[p].get("type") == "finding"),
        "assets_that_can_reach": can_reach,
        "entry_points": entries,
        "entry_points_with_path": entries_with_path,
        "reachable_from_entry": bool(entries_with_path),
    }
