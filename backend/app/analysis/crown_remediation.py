"""
"What if we remediate X?" for a chosen crown jewel.

Remediating an asset = fixing every ACTIVE finding on it (all of those finding
nodes disappear). Remediating a finding removes just that node. Everything is
computed on in-memory copies; nothing is persisted.

Because removing nodes can only delete paths, the paths that survive are
exactly the baseline paths that avoid the removed findings, so counts are
consistent with the baseline. Whether ANY path survives is answered by exact
graph reachability, even if the baseline enumeration was truncated.

A path is "easy" when it is at least EASY_RELATIVE_LIKELIHOOD times as likely
as the easiest baseline path (total path probability), so the notion always has
something to say about the network at hand.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Set

import networkx as nx

from backend.app.analysis.crown_paths import _cheapest, _decorate, _entries

EASY_RELATIVE_LIKELIHOOD = 0.5


class RemediationSelectionError(ValueError):
    pass


def findings_of_assets(graph: nx.MultiDiGraph, asset_ids: Iterable[str]) -> Set[str]:
    wanted = set(asset_ids)
    return {n for n, d in graph.nodes(data=True) if d.get("type") == "finding" and d.get("asset_id") in wanted}


def resolve_selection(
    graph: nx.MultiDiGraph, asset_ids: Iterable[str] = (), finding_ids: Iterable[str] = ()
) -> Set[str]:
    asset_ids, finding_ids = list(asset_ids), list(finding_ids)
    if not asset_ids and not finding_ids:
        raise RemediationSelectionError("Select at least one asset or finding to remediate.")
    for a in asset_ids:
        if graph.nodes.get(a, {}).get("type") != "asset":
            raise RemediationSelectionError(f"'{a}' is not an asset in this scenario.")
    for f in finding_ids:
        if graph.nodes.get(f, {}).get("type") != "finding":
            raise RemediationSelectionError(f"'{f}' is not a finding in this scenario.")
    return findings_of_assets(graph, asset_ids) | set(finding_ids)


def _easy_threshold(paths: List[Dict[str, Any]]) -> float:
    return EASY_RELATIVE_LIKELIHOOD * max((p["total_probability"] for p in paths), default=0.0)


def _best(paths: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    return min(paths, key=lambda p: (p["total_traversal_cost"], p["hop_count"], p["edges"])) if paths else None


def impact(graph: nx.MultiDiGraph, target: str, baseline: Dict[str, Any], removed: Set[str],
           max_depth: int, with_highlight: bool = True) -> Dict[str, Any]:
    g = graph.copy()
    g.remove_nodes_from(removed)
    entries = _entries(g, target)
    reachable_after = any(e in g and nx.has_path(g, e, target) for e in entries)
    all_paths = baseline["paths"]
    gone = [p for p in all_paths if removed & set(p["nodes"])]
    kept = [p for p in all_paths if not (removed & set(p["nodes"]))]
    cheapest_after = _cheapest(g, entries, target, max_depth) if reachable_after else None
    threshold = _easy_threshold(all_paths)
    easy_before = sum(1 for p in all_paths if p["total_probability"] >= threshold)
    easy_gone = sum(1 for p in gone if p["total_probability"] >= threshold)
    before_best = baseline["best_path"]
    cost_after = round(sum(e["traversal_cost"] for e in cheapest_after[1]), 4) if cheapest_after else None
    prob_after = None
    if cheapest_after:
        prob_after = 1.0
        for e in cheapest_after[1]:
            prob_after *= e["probability"]
        prob_after = round(prob_after, 6)
    out = {
        "crown_jewel": target,
        "removed_findings": sorted(removed),
        "paths_before": len(all_paths),
        "paths_after": len(kept),
        "paths_eliminated": len(gone),
        "easy_paths_before": easy_before,
        "easy_paths_eliminated": easy_gone,
        "all_paths_eliminated": (not reachable_after) and baseline["path_count"] > 0,
        "still_reachable": reachable_after,
        "counts_exact": not baseline["truncated"],
        "cheapest_path_before": (
            {"cost": before_best["total_traversal_cost"], "probability": before_best["total_probability"]}
            if before_best else None),
        "cheapest_path_after": ({"cost": cost_after, "probability": prob_after} if cheapest_after else None),
        "eliminated_path_ids": [p["id"] for p in gone],
    }
    if with_highlight:
        out["remaining"] = _decorate(g, target, entries, kept, baseline["truncated"], max_depth)
    return out


def explain(target_name: str, label: str, n_findings: int, imp: Dict[str, Any]) -> str:
    if n_findings == 0:
        return f"{label} has no active findings, so remediating it changes nothing."
    if imp["paths_before"] == 0:
        return f"No attack path to {target_name} exists to begin with."
    if imp["all_paths_eliminated"]:
        return (f"Fixing {n_findings} finding(s) on {label} removes every attack path to {target_name} "
                f"({imp['paths_before']} of {imp['paths_before']}).")
    if imp["paths_eliminated"] == 0 and imp["still_reachable"]:
        return f"Fixing {label} does not remove any known path to {target_name}."
    easy = f", including {imp['easy_paths_eliminated']} easily exploitable" if imp["easy_paths_eliminated"] else ""
    return (f"Fixing {n_findings} finding(s) on {label} removes {imp['paths_eliminated']} of "
            f"{imp['paths_before']} attack paths to {target_name}{easy}.")


def rank(graph: nx.MultiDiGraph, target: str, baseline: Dict[str, Any], max_depth: int) -> Dict[str, Any]:
    tname = graph.nodes[target].get("name", target)
    asset_rows, finding_rows = [], []
    for a, d in graph.nodes(data=True):
        if d.get("type") != "asset":
            continue
        fs = findings_of_assets(graph, [a])
        imp = impact(graph, target, baseline, fs, max_depth, with_highlight=False)
        asset_rows.append(_row(a, d.get("name", a), "asset", len(fs), imp, explain(tname, d.get("name", a), len(fs), imp)))
    for f, d in graph.nodes(data=True):
        if d.get("type") != "finding":
            continue
        vuln = graph.nodes.get(d.get("vulnerability_id"), {})
        label = f"{vuln.get('cve_id') or f} on {graph.nodes.get(d.get('asset_id'), {}).get('name', d.get('asset_id'))}"
        imp = impact(graph, target, baseline, {f}, max_depth, with_highlight=False)
        row = _row(f, label, "finding", 1, imp, explain(tname, label, 1, imp))
        row["asset_id"] = d.get("asset_id")
        finding_rows.append(row)
    key = lambda r: (not r["all_paths_eliminated"], -r["easy_paths_eliminated"], -r["paths_eliminated"],  # noqa: E731
                     r["findings_to_fix"], r["id"])
    asset_rows.sort(key=key)
    finding_rows.sort(key=key)
    for i, r in enumerate(asset_rows, 1):
        r["rank"] = i
    for i, r in enumerate(finding_rows, 1):
        r["rank"] = i
    return {
        "crown_jewel": target, "paths_before": baseline["path_count"], "counts_exact": not baseline["truncated"],
        "easy_relative_likelihood": EASY_RELATIVE_LIKELIHOOD, "assets": asset_rows, "findings": finding_rows,
    }


def _row(id_: str, label: str, kind: str, n: int, imp: Dict[str, Any], why: str) -> Dict[str, Any]:
    return {
        "id": id_, "label": label, "kind": kind, "findings_to_fix": n,
        "paths_eliminated": imp["paths_eliminated"], "paths_after": imp["paths_after"],
        "easy_paths_eliminated": imp["easy_paths_eliminated"],
        "all_paths_eliminated": imp["all_paths_eliminated"],
        "cheapest_path_after": imp["cheapest_path_after"],
        "no_effect": n == 0 or imp["paths_eliminated"] == 0 and imp["still_reachable"],
        "explanation": why,
    }
