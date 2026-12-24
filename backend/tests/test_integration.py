"""Tests for Feature 7: workflow integration with existing endpoints. Isolated temp DB."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.core.database import Base, get_db
from backend.app.main import app
from backend.app.models.database import Asset, RemediationAction
import backend.app.models.discovery  # noqa: F401

DATA = Path(__file__).resolve().parents[1] / "data" / "samples"
A = lambda ip: f"net-asset-{ip.replace('.', '-')}"  # noqa: E731
DB1, APP1, WEB = A("10.0.3.41"), A("10.0.2.21"), A("203.0.113.10")
PATCH_DB1 = "net-action-patch-net-finding-10-0-3-41-5432-cve-2018-1058"
PATCH_GHOST = "net-action-patch-net-finding-10-0-2-21-8080-cve-2020-1938"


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
    assert c.post("/api/import/nmap-hosts?name=Net&scenario_id=net", content=(DATA / "hosts_nmap_sample.xml").read_bytes()).status_code == 201
    assert c.post("/api/scenarios/net/import/vulnerabilities", content=(DATA / "vulns_sample.json").read_bytes()).status_code == 201
    assert c.post("/api/scenarios/net/generate-graph").status_code == 200
    yield c, Session
    app.dependency_overrides.pop(get_db, None)


def flags(S):
    s = S()
    try:
        return sorted(a.id for a in s.query(Asset).filter(Asset.is_crown_jewel.is_(True)).all())
    finally:
        s.close()


def test_apply_and_clear_crown_jewel(env):
    c, S = env
    r = c.post(f"/api/scenarios/net/crown-jewel/{DB1}/apply")
    assert r.status_code == 200 and r.json()["crown_jewel"] == DB1 and r.json()["previous_crown_jewels"] == []
    assert flags(S) == [DB1]
    r2 = c.post(f"/api/scenarios/net/crown-jewel/{A('10.0.9.51')}/apply").json()
    assert r2["previous_crown_jewels"] == [DB1] and flags(S) == [A("10.0.9.51")]  # exclusive
    assert c.delete("/api/scenarios/net/crown-jewel").json()["cleared"] == 1
    assert flags(S) == []


def test_apply_guards(env):
    c, _ = env
    assert c.post("/api/scenarios/net/crown-jewel/nope/apply").status_code == 404
    assert c.post("/api/scenarios/none/crown-jewel/x/apply").status_code == 404
    c.post("/api/scenarios", json={"id": "plain", "name": "Plain"})
    assert c.post("/api/scenarios/plain/crown-jewel/x/apply").status_code == 409
    assert c.delete("/api/scenarios/plain/crown-jewel").status_code == 409
    assert c.post("/api/scenarios/plain/generate-remediation-actions").status_code == 409


def test_existing_attack_paths_and_chokepoints_follow_applied_crown(env):
    c, _ = env
    assert c.get("/api/scenarios/net/attack-paths").json() == []
    c.post(f"/api/scenarios/net/crown-jewel/{DB1}/apply")
    paths = c.get("/api/scenarios/net/attack-paths").json()
    assert paths and all(p["crown_jewel"] == DB1 for p in paths)
    ck = c.get("/api/scenarios/net/chokepoints")
    assert ck.status_code == 200 and ck.json()["chokepoints"]
    assert c.get(f"/api/scenarios/net/blast-radius/{WEB}").status_code == 200


def test_existing_prioritization_follows_applied_crown(env):
    c, _ = env
    c.post(f"/api/scenarios/net/crown-jewel/{DB1}/apply")
    r = c.get("/api/scenarios/net/prioritization")
    assert r.status_code == 200, r.text
    body = r.json()
    items = next((v for v in body.values() if isinstance(v, list)), [])
    assert len(items) == 13, list(body.keys())


def test_generate_actions_idempotent(env):
    c, S = env
    r = c.post("/api/scenarios/net/generate-remediation-actions").json()
    assert r["patch_actions"] == 13 and r["isolate_actions"] == 8 and r["actions_created"] == 21
    again = c.post("/api/scenarios/net/generate-remediation-actions").json()
    assert again["actions_created"] == 0 and again["actions_total"] == 21
    s = S()
    assert s.query(RemediationAction).filter(RemediationAction.scenario_id == "net").count() == 21
    for a in s.query(RemediationAction).all():
        assert a.estimated_cost > 0 and a.implementation_complexity in ("LOW", "MEDIUM", "HIGH")
    s.close()
    listed = c.get("/api/scenarios/net/remediation-actions")
    assert listed.status_code == 200 and len(listed.json()) == 21


def test_existing_simulation_runs_on_generated_actions(env):
    c, _ = env
    c.post(f"/api/scenarios/net/crown-jewel/{DB1}/apply")
    c.post("/api/scenarios/net/generate-remediation-actions")
    r = c.post("/api/scenarios/net/simulate-remediation", json={"remediation_action_ids": [PATCH_DB1]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["action_ids"] == [PATCH_DB1]
    assert body["applied_actions"][0]["target_type"] == "finding"
    assert body["remediated_findings"] == ["net-finding-10-0-3-41-5432-cve-2018-1058"]


def test_simulation_agrees_with_remediation_impact(env):
    """Patching the DB's only finding: new endpoint says all paths vanish; so does the old simulator."""
    c, _ = env
    c.post(f"/api/scenarios/net/crown-jewel/{DB1}/apply")
    c.post("/api/scenarios/net/generate-remediation-actions")
    impact = c.get(f"/api/scenarios/net/crown-jewel/{DB1}/remediation-impact?remediate_asset={DB1}").json()
    assert impact["all_paths_eliminated"] is True
    sim = c.post("/api/scenarios/net/simulate-remediation", json={"remediation_action_ids": [PATCH_DB1]}).json()
    delta = {d["metric_name"]: d for d in sim["overall_deltas"]}["total_attack_paths"]
    assert delta["before"] > 0 and delta["after"] == 0  # existing simulator agrees: every path gone
    # attack-paths from the persisted flag equal the new endpoint's paths (depth 6 is exhaustive: 174 paths)
    old = c.get("/api/scenarios/net/attack-paths?max_paths=2000&max_depth=6").json()
    new = c.get(f"/api/scenarios/net/crown-jewel/{DB1}/attack-paths?max_depth=6&max_paths=2000").json()
    assert len(old) == new["path_count"] == 174
    assert {tuple(p["nodes"]) for p in old} == {tuple(p["nodes"]) for p in new["paths"]}


def test_existing_optimization_runs(env):
    c, _ = env
    c.post(f"/api/scenarios/net/crown-jewel/{DB1}/apply")
    c.post("/api/scenarios/net/generate-remediation-actions")
    r = c.post("/api/scenarios/net/optimize-remediation",
               json={"candidate_action_ids": [PATCH_DB1, PATCH_GHOST], "budget": 10})
    assert r.status_code == 200, r.text
    assert r.json()["selected_action_ids"]


def test_existing_explanation_runs(env):
    c, _ = env
    c.post(f"/api/scenarios/net/crown-jewel/{DB1}/apply")
    c.post("/api/scenarios/net/generate-remediation-actions")
    r = c.post("/api/scenarios/net/explain",
               json={"explanation_type": "simulation", "remediation_action_ids": [PATCH_DB1]})
    assert r.status_code == 200, r.text
    r2 = c.post("/api/scenarios/net/explain",
                json={"explanation_type": "finding", "finding_id": "net-finding-10-0-3-41-5432-cve-2018-1058"})
    assert r2.status_code == 200, r2.text


def test_seed_scenario_untouched_by_new_routes():
    """New routes refuse to modify non-imported scenarios (guard verified in test_apply_guards)."""
    from backend.app.api import ingest_routes
    paths = {r.path for r in ingest_routes.router.routes}
    assert "/api/scenarios/{scenario_id}/crown-jewel/{asset_id}/apply" in paths
