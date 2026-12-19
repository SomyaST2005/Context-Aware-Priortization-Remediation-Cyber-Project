"""Tests for crown jewel selection (Feature 4). Isolated temp DB."""
from pathlib import Path

import networkx as nx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.analysis.crown_selection import CrownSelectionError, with_crown_jewels
from backend.app.analysis.path_analysis import find_attack_paths
from backend.app.core.database import Base, get_db
from backend.app.graph.builder import build_canonical_graph
from backend.app.main import app
from backend.app.models.database import Asset
import backend.app.models.discovery  # noqa: F401

DATA = Path(__file__).resolve().parents[1] / "data" / "samples"
A = lambda ip: f"net-asset-{ip.replace('.', '-')}"  # noqa: E731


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
    c.post("/api/import/nmap-hosts?name=Net&scenario_id=net", content=(DATA / "hosts_nmap_sample.xml").read_bytes())
    c.post("/api/scenarios/net/import/vulnerabilities", content=(DATA / "vulns_sample.json").read_bytes())
    c.post("/api/scenarios/net/generate-graph")
    yield c, Session
    app.dependency_overrides.pop(get_db, None)


def stored_flags(Session):
    s = Session()
    try:
        return {a.id: a.is_crown_jewel for a in s.query(Asset).all()}
    finally:
        s.close()


def test_override_replaces_flags_on_copy_only(env):
    _, S = env
    s = S()
    g = build_canonical_graph(s, "net")
    s.close()
    g2 = with_crown_jewels(g, [A("10.0.3.41")])
    assert [n for n, d in g2.nodes(data=True) if d.get("is_crown_jewel")] == [A("10.0.3.41")]
    assert not any(d.get("is_crown_jewel") for _, d in g.nodes(data=True))  # original untouched
    assert g2.number_of_edges() == g.number_of_edges()
    assert find_attack_paths(g) == [] and find_attack_paths(g2)


def test_override_replaces_existing_stored_flag(env):
    _, S = env
    s = S()
    s.query(Asset).filter(Asset.id == A("10.0.9.51")).update({"is_crown_jewel": True})
    s.commit()
    g = build_canonical_graph(s, "net")
    s.close()
    g2 = with_crown_jewels(g, [A("10.0.3.41")])
    assert g2.nodes[A("10.0.9.51")]["is_crown_jewel"] is False
    assert g.nodes[A("10.0.9.51")]["is_crown_jewel"] is True


def test_multiple_and_invalid_selection(env):
    _, S = env
    s = S()
    g = build_canonical_graph(s, "net")
    s.close()
    g2 = with_crown_jewels(g, [A("10.0.3.41"), A("10.0.9.51"), A("10.0.3.41")])
    assert sum(1 for _, d in g2.nodes(data=True) if d.get("is_crown_jewel")) == 2
    for bad in ([], ["nope"], ["net-finding-10-0-3-41-5432-cve-2018-1058"]):
        with pytest.raises(CrownSelectionError):
            with_crown_jewels(g, bad)


def test_candidates_endpoint(env):
    c, _ = env
    r = c.get("/api/scenarios/net/crown-jewel-candidates")
    assert r.status_code == 200
    cands = r.json()
    assert len(cands) == 8
    crit = [x["criticality"] for x in cands]
    assert crit == sorted(crit, reverse=True)
    dc = next(x for x in cands if x["asset_id"] == A("10.0.9.51"))
    assert dc["exploitable_findings"] == 2 and not dc["is_crown_jewel"]
    assert c.get("/api/scenarios/none/crown-jewel-candidates").status_code == 404


def test_selection_summary_and_nothing_persisted(env):
    c, S = env
    before = stored_flags(S)
    r = c.get(f"/api/scenarios/net/crown-jewel/{A('10.0.3.41')}")
    assert r.status_code == 200
    b = r.json()
    assert b["reachable_from_entry"] is True and b["exploitable_findings"] == 1
    assert A("10.0.2.21") in b["assets_that_can_reach"]
    assert set(b["entry_points_with_path"]) <= set(b["entry_points"])
    assert stored_flags(S) == before  # DB flags unchanged by selection


def test_unreachable_asset_reports_no_path(env):
    c, _ = env
    # the VPN gateway/web hosts are reachable only from dmz/external neighbours; pick a host
    # with no exposed findings by importing one with none
    c.post("/api/import/nmap-hosts?name=Bare&scenario_id=bare",
           content=(DATA / "hosts_nmap_sample.xml").read_bytes())
    c.post("/api/scenarios/bare/generate-graph")
    b = c.get(f"/api/scenarios/bare/crown-jewel/bare-asset-10-0-3-41").json()
    assert b["reachable_from_entry"] is False and b["exploitable_findings"] == 0


def test_bad_asset_and_existing_scenario_untouched(env):
    c, _ = env
    assert c.get("/api/scenarios/net/crown-jewel/nope").status_code == 404
    assert c.get("/api/scenarios/none/crown-jewel/x").status_code == 404
    # no stored crown jewel, and selection above never set one: existing endpoint finds nothing
    r = c.get("/api/scenarios/net/attack-paths")
    assert r.status_code == 200 and r.json() == []
