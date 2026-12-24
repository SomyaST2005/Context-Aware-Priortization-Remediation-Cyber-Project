"""
Rule-based attack-graph generation for an imported scenario.

Model (matches the seed scenario and the existing validators/analyses):

    attacker-held asset A --CAN_REACH--> finding F --EXPLOITS--> asset B
                                         (F is a vulnerability ON asset B)

Rules
1. Reachability: asset A can reach asset B's open port when the network zones
   are the same or adjacent (ZONE_ADJACENCY below). Hosts never reach themselves.
2. A finding on B creates edges only if the vulnerability can be exploited
   remotely: attack_vector NETWORK (or unknown) from any reachable zone,
   ADJACENT only within the same zone, LOCAL/PHYSICAL never.
3. Only ACTIVE findings produce edges. Hosts with no findings get no inbound
   edges; hosts without exposed vulnerabilities cannot be entered.
4. Entry points are the assets already flagged ``is_entry_point`` (the attack
   starts there); the generator does not change any asset flag.

Edge numbers
  CAN_REACH   cost 1.0 (same zone) / 1.5 (adjacent), probability 0.9 / 0.7,
              halved if the finding's port was not seen open by host discovery.
  EXPLOITS    p = max(EPSS or 0, 0.5 * CVSS/10); known-exploited => at least 0.9;
              complexity HIGH x0.7; user interaction REQUIRED x0.6; clamp
              [0.05, 0.95].   cost = 1.0 + 3.0 * (1 - p) + {LOW: 0.5, HIGH: 1.0}
              for privileges required.

Generated edge ids start with ``<scenario>-auto-`` so a re-run replaces only
its own edges and never touches hand-made ones.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from sqlalchemy.orm import Session

from backend.app.models.database import (
    Asset, Edge, EdgeType, Finding, FindingStatus, Scenario, Vulnerability,
)
from backend.app.models.discovery import AssetService

# Undirected adjacency between zones (same zone is always allowed).
ZONE_ADJACENCY: Dict[str, Set[str]] = {
    "external": {"dmz"},
    "dmz": {"external", "app_tier", "management"},
    "app_tier": {"dmz", "db_tier", "management"},
    "db_tier": {"app_tier", "management"},
    "management": {"dmz", "app_tier", "db_tier"},
}
MAX_GENERATED_EDGES = 40_000


class GraphGenerationError(Exception):
    pass


@dataclass
class GeneratedEdge:
    id: str
    source_id: str
    target_id: str
    edge_type: EdgeType
    port: Optional[int]
    cost: float
    probability: float
    finding_id: Optional[str]
    description: str


@dataclass
class GenerationResult:
    edges: List[GeneratedEdge] = field(default_factory=list)
    skipped_local_findings: int = 0
    skipped_inactive_findings: int = 0
    unseen_port_findings: int = 0


def auto_prefix(scenario_id: str) -> str:
    return f"{scenario_id}-auto-"


def exploit_probability(v: Vulnerability) -> float:
    p = max(v.epss_score or 0.0, 0.5 * (v.cvss_score or 0.0) / 10.0)
    if v.known_exploited:
        p = max(p, 0.9)
    if v.attack_complexity is not None and v.attack_complexity.value == "HIGH":
        p *= 0.7
    if v.user_interaction is not None and v.user_interaction.value == "REQUIRED":
        p *= 0.6
    return round(min(0.95, max(0.05, p)), 3)


def exploit_cost(v: Vulnerability, p: float) -> float:
    extra = {"LOW": 0.5, "HIGH": 1.0}.get(v.privileges_required.value if v.privileges_required else "", 0.0)
    return round(1.0 + 3.0 * (1.0 - p) + extra, 3)


def _zone(a: Asset) -> str:
    return a.network_zone.value if a.network_zone else "app_tier"


def compute_edges(
    scenario_id: str,
    assets: List[Asset],
    findings: List[Finding],
    vulns: Dict[str, Vulnerability],
    open_ports: Dict[str, Set[int]],
) -> GenerationResult:
    res = GenerationResult()
    by_id = {a.id: a for a in assets}
    prefix = auto_prefix(scenario_id)
    for f in sorted(findings, key=lambda x: x.id):
        victim = by_id.get(f.asset_id)
        vuln = vulns.get(f.vulnerability_id)
        if victim is None or vuln is None:
            continue
        if f.status != FindingStatus.ACTIVE:
            res.skipped_inactive_findings += 1
            continue
        vector = vuln.attack_vector.value if vuln.attack_vector else "NETWORK"
        if vector in ("LOCAL", "PHYSICAL"):
            res.skipped_local_findings += 1
            continue
        port_unseen = f.port is not None and f.port not in open_ports.get(victim.id, set()) and bool(open_ports.get(victim.id))
        if port_unseen:
            res.unseen_port_findings += 1
        vz = _zone(victim)
        added_reach = 0
        for a in sorted(assets, key=lambda x: x.id):
            if a.id == victim.id:
                continue
            az = _zone(a)
            same = az == vz
            if not same and vz not in ZONE_ADJACENCY.get(az, set()):
                continue
            if vector == "ADJACENT" and not same:
                continue
            prob = (0.9 if same else 0.7) * (0.5 if port_unseen else 1.0)
            res.edges.append(GeneratedEdge(
                id=f"{prefix}reach-{a.id}-{f.id}", source_id=a.id, target_id=f.id,
                edge_type=EdgeType.CAN_REACH, port=f.port, cost=1.0 if same else 1.5,
                probability=round(prob, 3), finding_id=None,
                description=f"{a.name} ({az}) can reach {victim.name}"
                            f"{':' + str(f.port) if f.port else ''} ({vz})",
            ))
            added_reach += 1
        if added_reach:
            p = exploit_probability(vuln)
            res.edges.append(GeneratedEdge(
                id=f"{prefix}exploit-{f.id}", source_id=f.id, target_id=victim.id,
                edge_type=EdgeType.EXPLOITS, port=f.port, cost=exploit_cost(vuln, p),
                probability=p, finding_id=f.id,
                description=f"Exploit {vuln.cve_id or vuln.title} on {victim.name}",
            ))
        if len(res.edges) > MAX_GENERATED_EDGES:
            raise GraphGenerationError(
                f"Network too large: more than {MAX_GENERATED_EDGES} edges would be generated."
            )
    return res


def generate_graph(db: Session, scenario_id: str) -> dict:
    scenario = db.query(Scenario).filter(Scenario.id == scenario_id).first()
    if scenario is None:
        raise LookupError("Scenario not found")
    assets = db.query(Asset).filter(Asset.scenario_id == scenario_id).all()
    findings = db.query(Finding).filter(Finding.scenario_id == scenario_id).all()
    vulns = {v.id: v for v in db.query(Vulnerability).filter(Vulnerability.scenario_id == scenario_id).all()}
    open_ports: Dict[str, Set[int]] = {}
    for s in db.query(AssetService).filter(AssetService.scenario_id == scenario_id).all():
        open_ports.setdefault(s.asset_id, set()).add(s.port)

    res = compute_edges(scenario_id, assets, findings, vulns, open_ports)
    try:
        removed = (
            db.query(Edge)
            .filter(Edge.scenario_id == scenario_id, Edge.id.startswith(auto_prefix(scenario_id), autoescape=True))
            .delete(synchronize_session=False)
        )
        db.add_all([
            Edge(
                id=e.id, source_id=e.source_id, target_id=e.target_id, edge_type=e.edge_type,
                port=e.port, protocol="TCP", traversal_cost=e.cost, probability=e.probability,
                finding_id=e.finding_id, description=e.description, scenario_id=scenario_id,
            )
            for e in res.edges
        ])
        db.commit()
    except Exception:
        db.rollback()
        raise
    reach = sum(1 for e in res.edges if e.edge_type == EdgeType.CAN_REACH)
    return {
        "scenario_id": scenario_id,
        "assets": len(assets),
        "findings": len(findings),
        "edges_created": len(res.edges),
        "reach_edges": reach,
        "exploit_edges": len(res.edges) - reach,
        "previous_generated_edges_removed": removed,
        "skipped_local_or_physical_findings": res.skipped_local_findings,
        "skipped_inactive_findings": res.skipped_inactive_findings,
        "findings_on_unseen_ports": res.unseen_port_findings,
        "entry_points": [a.id for a in assets if a.is_entry_point],
        "crown_jewels": [a.id for a in assets if a.is_crown_jewel],
    }
