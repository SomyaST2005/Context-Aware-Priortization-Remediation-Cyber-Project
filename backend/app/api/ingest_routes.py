"""
Routes for importing scan data. Included by main.py; purely additive.
"""
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from backend.app.analysis.crown_paths import find_paths_to_crown_jewel
from backend.app.analysis.crown_remediation import (
    RemediationSelectionError, explain, impact, rank, resolve_selection,
)
from backend.app.analysis.crown_selection import (
    CrownSelectionError, list_candidates, selection_summary, with_crown_jewels,
)
from backend.app.core.database import get_db
from backend.app.graph.builder import build_canonical_graph
from backend.app.ingest.integration import (
    clear_crown_jewels, generate_remediation_actions, set_crown_jewel,
)
from backend.app.ingest.graph_generator import GraphGenerationError, generate_graph
from backend.app.ingest.host_import import ScenarioConflictError, import_hosts
from backend.app.ingest.nmap_parser import NmapParseError, parse_nmap_xml
from backend.app.ingest.vuln_import import import_vulnerabilities
from backend.app.ingest.vuln_parser import VulnReportError, parse_vuln_report
from backend.app.models.database import Scenario
from backend.app.models.discovery import AssetService
from backend.app.schemas.discovery import (
    AssetServiceResponse,
    GraphGenerationResponse,
    HostImportResponse,
    VulnImportResponse,
)

router = APIRouter()


@router.post(
    "/api/import/nmap-hosts",
    response_model=HostImportResponse,
    status_code=201,
    tags=["Import"],
)
async def import_nmap_hosts(
    request: Request,
    name: str = Query(..., min_length=1, max_length=255, description="Scenario name"),
    scenario_id: Optional[str] = Query(None, min_length=1, max_length=100),
    db: Session = Depends(get_db),
):
    """Create a new scenario whose assets come from an Nmap XML report (raw request body)."""
    body = await request.body()
    try:
        scan = parse_nmap_xml(body)
        return import_hosts(db, scan, name=name.strip(), scenario_id=scenario_id)
    except NmapParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except ScenarioConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.get(
    "/api/scenarios/{scenario_id}/asset-services",
    response_model=List[AssetServiceResponse],
    tags=["Import"],
)
async def list_asset_services(scenario_id: str, db: Session = Depends(get_db)):
    """Open ports/services recorded for a scenario's assets."""
    if db.query(Scenario).filter(Scenario.id == scenario_id).first() is None:
        raise HTTPException(status_code=404, detail="Scenario not found")
    return (
        db.query(AssetService)
        .filter(AssetService.scenario_id == scenario_id)
        .order_by(AssetService.asset_id, AssetService.port)
        .all()
    )


@router.post(
    "/api/scenarios/{scenario_id}/import/vulnerabilities",
    response_model=VulnImportResponse,
    status_code=201,
    tags=["Import"],
)
async def import_vulnerability_report(
    scenario_id: str, request: Request, db: Session = Depends(get_db)
):
    """
    Attach a JSON or CSV vulnerability report (raw request body) to a scenario
    created by host discovery import. Hosts are matched by IP address.
    """
    if db.query(Scenario).filter(Scenario.id == scenario_id).first() is None:
        raise HTTPException(status_code=404, detail="Scenario not found")
    if db.query(AssetService.id).filter(AssetService.scenario_id == scenario_id).first() is None:
        raise HTTPException(
            status_code=409,
            detail="Vulnerability import only applies to scenarios created by host discovery import.",
        )
    try:
        records = parse_vuln_report(await request.body())
    except VulnReportError as exc:
        raise HTTPException(status_code=422, detail={"message": str(exc), "errors": exc.errors})
    return import_vulnerabilities(db, scenario_id, records)


@router.post(
    "/api/scenarios/{scenario_id}/generate-graph",
    response_model=GraphGenerationResponse,
    tags=["Import"],
)
async def generate_scenario_graph(scenario_id: str, db: Session = Depends(get_db)):
    """
    (Re)build the attack-graph edges of an imported scenario from its assets,
    open services and findings. Replaces previously generated edges only.
    """
    if db.query(Scenario).filter(Scenario.id == scenario_id).first() is None:
        raise HTTPException(status_code=404, detail="Scenario not found")
    if db.query(AssetService.id).filter(AssetService.scenario_id == scenario_id).first() is None:
        raise HTTPException(
            status_code=409,
            detail="Graph generation only applies to scenarios created by host discovery import.",
        )
    try:
        return generate_graph(db, scenario_id)
    except GraphGenerationError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


def _require_scenario(db: Session, scenario_id: str) -> None:
    if db.query(Scenario).filter(Scenario.id == scenario_id).first() is None:
        raise HTTPException(status_code=404, detail="Scenario not found")


@router.get("/api/scenarios/{scenario_id}/crown-jewel-candidates", tags=["Crown Jewel"])
async def crown_jewel_candidates(scenario_id: str, db: Session = Depends(get_db)):
    """Assets that can be picked as crown jewel (read-only; works for any scenario)."""
    _require_scenario(db, scenario_id)
    return list_candidates(build_canonical_graph(db, scenario_id))


@router.get("/api/scenarios/{scenario_id}/crown-jewel/{asset_id}", tags=["Crown Jewel"])
async def crown_jewel_selection(scenario_id: str, asset_id: str, db: Session = Depends(get_db)):
    """
    What picking this asset as crown jewel means: how exposed it is and which
    entry points can reach it. The choice is NOT saved; stored flags are unchanged.
    """
    _require_scenario(db, scenario_id)
    try:
        return selection_summary(build_canonical_graph(db, scenario_id), asset_id)
    except CrownSelectionError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/api/scenarios/{scenario_id}/crown-jewel/{asset_id}/attack-paths", tags=["Crown Jewel"])
async def crown_jewel_attack_paths(
    scenario_id: str,
    asset_id: str,
    max_depth: int = Query(12, ge=1, le=30),
    max_paths: int = Query(200, ge=1, le=2000),
    db: Session = Depends(get_db),
):
    """
    All attack paths (bounded) from entry points to the chosen crown jewel, plus
    the nodes/edges to highlight. The selection is per request and not saved.
    """
    _require_scenario(db, scenario_id)
    try:
        graph = with_crown_jewels(build_canonical_graph(db, scenario_id), [asset_id])
    except CrownSelectionError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return find_paths_to_crown_jewel(graph, asset_id, max_depth=max_depth, max_paths=max_paths)


def _crown_graph(db: Session, scenario_id: str, asset_id: str):
    _require_scenario(db, scenario_id)
    try:
        return with_crown_jewels(build_canonical_graph(db, scenario_id), [asset_id])
    except CrownSelectionError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/api/scenarios/{scenario_id}/crown-jewel/{asset_id}/remediation-impact", tags=["Crown Jewel"])
async def crown_jewel_remediation_impact(
    scenario_id: str,
    asset_id: str,
    remediate_asset: List[str] = Query(default=[]),
    remediate_finding: List[str] = Query(default=[]),
    max_depth: int = Query(10, ge=1, le=30),
    max_paths: int = Query(10000, ge=1, le=50000),
    db: Session = Depends(get_db),
):
    """
    Remediate toggle: what happens to the attack paths to this crown jewel if the
    selected assets (all their active findings) and/or findings were fixed.
    Nothing is saved.
    """
    graph = _crown_graph(db, scenario_id, asset_id)
    try:
        removed = resolve_selection(graph, remediate_asset, remediate_finding)
    except RemediationSelectionError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    baseline = find_paths_to_crown_jewel(graph, asset_id, max_depth=max_depth, max_paths=max_paths)
    result = impact(graph, asset_id, baseline, removed, max_depth)
    label = ", ".join(graph.nodes[a].get("name", a) for a in remediate_asset + remediate_finding)
    result["explanation"] = explain(graph.nodes[asset_id].get("name", asset_id), label, len(removed), result)
    return result


@router.get("/api/scenarios/{scenario_id}/crown-jewel/{asset_id}/remediation-ranking", tags=["Crown Jewel"])
async def crown_jewel_remediation_ranking(
    scenario_id: str,
    asset_id: str,
    max_depth: int = Query(10, ge=1, le=30),
    max_paths: int = Query(10000, ge=1, le=50000),
    db: Session = Depends(get_db),
):
    """
    New risk prioritization for the chosen crown jewel: every asset (and every
    finding) ranked by how many attack paths its remediation eliminates.
    """
    graph = _crown_graph(db, scenario_id, asset_id)
    baseline = find_paths_to_crown_jewel(graph, asset_id, max_depth=max_depth, max_paths=max_paths)
    return rank(graph, asset_id, baseline, max_depth)


def _require_imported(db: Session, scenario_id: str) -> None:
    _require_scenario(db, scenario_id)
    if db.query(AssetService.id).filter(AssetService.scenario_id == scenario_id).first() is None:
        raise HTTPException(
            status_code=409,
            detail="Only applies to scenarios created by host discovery import.",
        )


@router.post("/api/scenarios/{scenario_id}/crown-jewel/{asset_id}/apply", tags=["Crown Jewel"])
async def apply_crown_jewel(scenario_id: str, asset_id: str, db: Session = Depends(get_db)):
    """
    Save the asset as this imported scenario's (single) crown jewel so every
    existing feature (prioritization, chokepoints, simulation, optimization,
    explanation) uses it.
    """
    _require_imported(db, scenario_id)
    try:
        return set_crown_jewel(db, scenario_id, asset_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.delete("/api/scenarios/{scenario_id}/crown-jewel", tags=["Crown Jewel"])
async def clear_crown_jewel(scenario_id: str, db: Session = Depends(get_db)):
    """Clear the saved crown jewel(s) of an imported scenario."""
    _require_imported(db, scenario_id)
    return clear_crown_jewels(db, scenario_id)


@router.post("/api/scenarios/{scenario_id}/generate-remediation-actions", tags=["Import"])
async def generate_actions(scenario_id: str, db: Session = Depends(get_db)):
    """
    Create candidate remediation actions (patch per finding, isolate per asset)
    for an imported scenario so simulation and optimization can run on it.
    """
    _require_imported(db, scenario_id)
    return generate_remediation_actions(db, scenario_id)
