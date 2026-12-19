"""Tests for rule-based graph generation (Feature 3). Isolated temp DB."""
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.core.database import Base, get_db
from backend.app.main import app
from backend.app.models.database import Asset, Edge
import backend.app.models.discovery  # noqa: F401

DATA = Path(__file__).resolve().parents[1] / "data" / "samples"
NMAP = (DATA / "hosts_nmap_sample.xml").read_bytes()
VJSON = (DATA / "vulns_sample.json").read_bytes()
A = lambda ip: f"net-asset-{ip.replace('.', '-')}"  # noqa: E731
DB, WEB, DC = A("10.0.3.41"), A("203.0.113.10"), A("10.0.9.51")


@pytest.fixture
def env():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False)

    def override():
        d = Session()
        try:
            yield d
        finally:
            d.close()

    app.dependency_overrides[get_db] = override
    c = TestClient(app)
    c.post("/api/import/nmap-hosts?name=Net&scenario_id=net", content=NMAP)
    c.post("/api/scenarios/net/import/vulnerabilities", content=VJSON)
    yield c, Session
    app.dependency_overrides.pop(get_db, None)


def edges(Session):
    s = Session()
    try:
        return s.query(Edge).filter(Edge.scenario_id == "net").all()
    finally:
        s.close()


def set_crown(Session, asset_id, value=True):
    s = Session()
    s.query(Asset).filter(Asset.id == asset_id).update({"is_crown_jewel": value})
    s.commit()
    s.close()


def test_generates_edges(env):
    c, S = env
    r = c.post("/api/scenarios/net/generate-graph")
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["findings"] == 13 and b["exploit_edges"] == 13
    assert b["reach_edges"] > 13 and b["edges_created"] == b["reach_edges"] + 13
    assert b["entry_points"] and b["crown_jewels"] == []
    assert len(edges(S)) == b["edges_created"]


def test_edge_semantics_and_ranges(env):
    c, S = env
    c.post("/api/scenarios/net/generate-graph")
    es = edges(S)
    for e in es:
        assert 0.0 < e.probability <= 1.0 and e.traversal_cost > 0
        assert e.source_id != e.target_id
        assert e.id.startswith("net-auto-")
        if e.edge_type.value == "EXPLOITS":
            assert e.source_id.startswith("net-finding-") and e.finding_id == e.source_id
            assert e.target_id.startswith("net-asset-")
        else:
            assert e.target_id.startswith("net-finding-") and e.finding_id is None
    # every EXPLOITS edge lands on the asset that owns the finding
    s = S()
    from backend.app.models.database import Finding
    owner = {f.id: f.asset_id for f in s.query(Finding).all()}
    s.close()
    assert all(owner[e.source_id] == e.target_id for e in es if e.edge_type.value == "EXPLOITS")


def test_zone_rules(env):
    c, S = env
    c.post("/api/scenarios/net/generate-graph")
    es = edges(S)
    # the internet-facing web server must not be reachable from the database tier directly
    # (db_tier is not adjacent to dmz), and db hosts are reachable from app_tier
    reach = [(e.source_id, e.target_id) for e in es if e.edge_type.value == "CAN_REACH"]
    db_finding = "net-finding-10-0-3-41-5432-cve-2018-1058"
    assert (A("10.0.2.21"), db_finding) in reach
    assert (WEB, db_finding) not in reach  # dmz -> db_tier is not adjacent
    web_finding = "net-finding-203-0-113-10-443-cve-2021-23017"
    assert (DB, web_finding) not in reach


def test_vector_rules():
    from types import SimpleNamespace as N
    from backend.app.graph.edge_semantics import EdgeType  # noqa: F401
    from backend.app.ingest.graph_generator import compute_edges
    from backend.app.models.database import (
        AttackVector, FindingStatus, NetworkZone, AttackComplexity, UserInteraction,
    )

    def asset(i, zone):
        return N(id=i, name=i, network_zone=zone)

    def vuln(vec, **kw):
        base = dict(id="v", cve_id="CVE-1", title="t", cvss_score=8.0, epss_score=None, known_exploited=False,
                    attack_vector=vec, attack_complexity=None, privileges_required=None, user_interaction=None)
        base.update(kw)
        return N(**base)

    def finding(status=FindingStatus.ACTIVE):
        return N(id="f", asset_id="b", vulnerability_id="v", port=80, status=status)

    assets = [asset("a", NetworkZone.APP_TIER), asset("b", NetworkZone.APP_TIER), asset("c", NetworkZone.DB_TIER)]
    ports = {"b": {80}}
    run = lambda v, f=None: compute_edges("s", assets, [f or finding()], {"v": v}, ports)  # noqa: E731
    assert {e.source_id for e in run(vuln(AttackVector.NETWORK)).edges if e.edge_type.value == "CAN_REACH"} == {"a", "c"}
    adj = run(vuln(AttackVector.ADJACENT))
    assert {e.source_id for e in adj.edges if e.edge_type.value == "CAN_REACH"} == {"a"}
    loc = run(vuln(AttackVector.LOCAL))
    assert loc.edges == [] and loc.skipped_local_findings == 1
    assert run(vuln(AttackVector.NETWORK), finding(FindingStatus.REMEDIATED)).edges == []
    hard = [e for e in run(vuln(AttackVector.NETWORK, attack_complexity=AttackComplexity.HIGH,
                                user_interaction=UserInteraction.REQUIRED)).edges if e.edge_type.value == "EXPLOITS"][0]
    easy = [e for e in run(vuln(AttackVector.NETWORK, known_exploited=True)).edges if e.edge_type.value == "EXPLOITS"][0]
    assert easy.probability == 0.9 and hard.probability < 0.25 and easy.cost < hard.cost


def test_regeneration_is_idempotent_and_keeps_manual_edges(env):
    c, S = env
    s = S()
    s.add(Edge(id="manual-1", source_id=WEB, target_id=DB, edge_type="CAN_REACH", traversal_cost=1.0,
               probability=0.5, scenario_id="net"))
    s.commit()
    s.close()
    first = c.post("/api/scenarios/net/generate-graph").json()
    second = c.post("/api/scenarios/net/generate-graph").json()
    assert second["previous_generated_edges_removed"] == first["edges_created"]
    assert second["edges_created"] == first["edges_created"]
    ids = {e.id for e in edges(S)}
    assert "manual-1" in ids and len(ids) == first["edges_created"] + 1


def test_regeneration_after_more_vulns(env):
    c, S = env
    first = c.post("/api/scenarios/net/generate-graph").json()
    extra = b'[{"host":"10.0.2.22","port":22,"cve":"CVE-2099-1111","cvss":9.0}]'
    c.post("/api/scenarios/net/import/vulnerabilities", content=extra)
    second = c.post("/api/scenarios/net/generate-graph").json()
    assert second["exploit_edges"] == first["exploit_edges"] + 1


def test_guards(env):
    c, _ = env
    assert c.post("/api/scenarios/none/generate-graph").status_code == 404
    c.post("/api/scenarios", json={"id": "plain", "name": "Plain"})
    assert c.post("/api/scenarios/plain/generate-graph").status_code == 409


def test_no_findings_means_no_edges(env):
    c, S = env
    c.post("/api/import/nmap-hosts?name=Bare&scenario_id=bare", content=NMAP)
    r = c.post("/api/scenarios/bare/generate-graph")
    assert r.status_code == 200 and r.json()["edges_created"] == 0


def test_graph_endpoint_and_existing_analyses_work(env):
    c, S = env
    c.post("/api/scenarios/net/generate-graph")
    g = c.get("/api/scenarios/net/graph")
    assert g.status_code == 200
    assert len(g.json()["elements"]["edges"]) == len(edges(S))
    set_crown(S, DB)
    t = time.time()
    r = c.get("/api/scenarios/net/attack-paths")
    assert r.status_code == 200, r.text
    elapsed = time.time() - t
    body = r.json()
    paths = body["paths"] if isinstance(body, dict) and "paths" in body else body
    assert len(paths) > 0, body
    assert elapsed < 20
    for mode in ("shortest", "cheapest"):
        assert c.get(f"/api/scenarios/net/attack-paths?path_mode={mode}").status_code == 200
    assert c.get("/api/scenarios/net/chokepoints").status_code == 200
    assert c.get(f"/api/scenarios/net/blast-radius/{WEB}").status_code == 200


def test_generated_graph_passes_validation(env):
    c, _ = env
    c.post("/api/scenarios/net/generate-graph")
    v = c.post("/api/scenarios/net/graph/validate")
    assert v.status_code == 200 and v.json()["valid"] is True
