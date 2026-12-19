"""Tests for the Remediate toggle (Feature 6). Isolated temp DB."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.analysis.crown_paths import find_paths_to_crown_jewel
from backend.app.analysis.crown_remediation import findings_of_assets, impact, rank, resolve_selection
from backend.app.analysis.crown_selection import with_crown_jewels
from backend.app.core.database import Base, get_db
from backend.app.graph.builder import build_canonical_graph
from backend.app.main import app
from backend.app.models.database import Asset, Finding
import backend.app.models.discovery  # noqa: F401

DATA = Path(__file__).resolve().parents[1] / "data" / "samples"
A = lambda ip: f"net-asset-{ip.replace('.', '-')}"  # noqa: E731
DB1, DC, APP1, APP2, WEB, WS = (A("10.0.3.41"), A("10.0.9.51"), A("10.0.2.21"), A("10.0.2.22"),
                                A("203.0.113.10"), A("10.0.2.31"))
D = 8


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


def crown_graph(Session, target):
    s = Session()
    g = with_crown_jewels(build_canonical_graph(s, "net"), [target])
    s.close()
    return g


def url(t, kind, q=""):
    return f"/api/scenarios/net/crown-jewel/{t}/{kind}{q}"


@pytest.mark.parametrize("target,fix", [(DB1, [APP1]), (DB1, [APP1, APP2]), (DC, [WS]), (DB1, [WS, APP2])])
def test_surviving_paths_match_reenumeration(env, target, fix):
    _, S = env
    g = crown_graph(S, target)
    base = find_paths_to_crown_jewel(g, target, max_depth=D, max_paths=10**6)
    assert not base["truncated"]
    removed = findings_of_assets(g, fix)
    imp = impact(g, target, base, removed, D)
    g2 = g.copy()
    g2.remove_nodes_from(removed)
    redo = find_paths_to_crown_jewel(g2, target, max_depth=D, max_paths=10**6)
    assert {tuple(p["nodes"]) for p in redo["paths"]} == {tuple(p["nodes"]) for p in base["paths"]
                                                           if not removed & set(p["nodes"])}
    assert imp["paths_after"] == redo["path_count"]
    assert imp["paths_eliminated"] == base["path_count"] - redo["path_count"]
    assert imp["still_reachable"] == (redo["path_count"] > 0)
    assert {e["edge_id"] for e in imp["remaining"]["highlight"]["edges"]} == \
           {e["edge_id"] for e in redo["highlight"]["edges"]}


def test_fixing_crown_jewel_itself_removes_everything(env):
    c, _ = env
    r = c.get(url(DB1, "remediation-impact", f"?remediate_asset={DB1}&max_depth=8"))
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["all_paths_eliminated"] is True and b["paths_after"] == 0 and b["still_reachable"] is False
    assert b["cheapest_path_after"] is None and b["cheapest_path_before"] is not None
    assert "removes every attack path" in b["explanation"]
    assert b["remaining"]["path_count"] == 0 and b["remaining"]["highlight"]["edges"] == []


def test_partial_fix_reduces_paths_and_cheapest_gets_worse(env):
    c, _ = env
    b = c.get(url(DB1, "remediation-impact", f"?remediate_asset={APP1}&max_depth=8")).json()
    assert b["still_reachable"] is True and 0 < b["paths_eliminated"] < b["paths_before"]
    assert b["paths_after"] == b["paths_before"] - b["paths_eliminated"]
    assert b["easy_paths_eliminated"] <= b["easy_paths_before"]
    assert b["cheapest_path_after"]["cost"] >= b["cheapest_path_before"]["cost"]
    assert all(APP1 not in p["nodes"] for p in b["remaining"]["paths"])  # app-01 can no longer be entered
    assert all(not f["asset_id"] == APP1 for f in b["remaining"]["findings_on_paths"])


def test_more_fixes_never_help_less(env):
    c, _ = env
    one = c.get(url(DB1, "remediation-impact", f"?remediate_asset={APP1}&max_depth=8")).json()
    two = c.get(url(DB1, "remediation-impact", f"?remediate_asset={APP1}&remediate_asset={APP2}&max_depth=8")).json()
    assert two["paths_eliminated"] >= one["paths_eliminated"]
    assert set(one["removed_findings"]) <= set(two["removed_findings"])


def test_finding_level_selection(env):
    c, _ = env
    fid = "net-finding-10-0-3-41-5432-cve-2018-1058"
    b = c.get(url(DB1, "remediation-impact", f"?remediate_finding={fid}&max_depth=8")).json()
    assert b["removed_findings"] == [fid] and b["all_paths_eliminated"] is True


def test_ranking_orders_and_is_consistent(env):
    c, _ = env
    r = c.get(url(DB1, "remediation-ranking", "?max_depth=8"))
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["counts_exact"] is True and len(b["assets"]) == 8
    top = b["assets"][0]
    assert top["all_paths_eliminated"] is True and top["rank"] == 1
    assert any(a["id"] == DB1 and a["all_paths_eliminated"] for a in b["assets"])
    seq = [(not a["all_paths_eliminated"], -a["easy_paths_eliminated"], -a["paths_eliminated"]) for a in b["assets"]]
    assert seq == sorted(seq)
    assert [a["rank"] for a in b["assets"]] == list(range(1, 9))
    # ranking row == single impact call
    row = next(a for a in b["assets"] if a["id"] == APP1)
    one = c.get(url(DB1, "remediation-impact", f"?remediate_asset={APP1}&max_depth=8")).json()
    assert row["paths_eliminated"] == one["paths_eliminated"] and row["paths_after"] == one["paths_after"]
    assert len(b["findings"]) == 13 and b["findings"][0]["all_paths_eliminated"]


def test_no_effect_assets_flagged(env):
    c, _ = env
    b = c.get(url(DB1, "remediation-ranking", "?max_depth=8")).json()
    for a in b["assets"]:
        if a["paths_eliminated"] == 0 and not a["all_paths_eliminated"]:
            assert a["no_effect"] is True
    assert b["assets"][-1]["paths_eliminated"] <= b["assets"][0]["paths_eliminated"]


def test_nothing_persisted_and_errors(env):
    c, S = env
    c.get(url(DB1, "remediation-impact", f"?remediate_asset={DB1}"))
    c.get(url(DB1, "remediation-ranking"))
    s = S()
    assert s.query(Finding).count() == 13 and not any(a.is_crown_jewel for a in s.query(Asset).all())
    s.close()
    assert c.get(url(DB1, "remediation-impact")).status_code == 422
    assert c.get(url(DB1, "remediation-impact", "?remediate_asset=nope")).status_code == 422
    assert c.get(url(DB1, "remediation-impact", f"?remediate_finding={DB1}")).status_code == 422
    assert c.get(url("nope", "remediation-ranking")).status_code == 404
    assert c.get("/api/scenarios/none/crown-jewel/x/remediation-ranking").status_code == 404


def test_no_paths_baseline(env):
    c, _ = env
    c.post("/api/import/nmap-hosts?name=Bare&scenario_id=bare", content=(DATA / "hosts_nmap_sample.xml").read_bytes())
    c.post("/api/scenarios/bare/generate-graph")
    t = "bare-asset-10-0-3-41"
    b = c.get(f"/api/scenarios/bare/crown-jewel/{t}/remediation-ranking").json()
    assert b["paths_before"] == 0 and all(a["no_effect"] for a in b["assets"])


def test_default_params_complete_quickly(env):
    import time
    c, _ = env
    t = time.time()
    r = c.get(url(DB1, "remediation-ranking"))
    assert r.status_code == 200 and time.time() - t < 30


def test_defaults_are_exact_on_sample_network(env):
    c, _ = env
    b = c.get(url(DB1, "remediation-ranking")).json()
    assert b["counts_exact"] is True and b["paths_before"] > 2000
    assert b["assets"][0]["all_paths_eliminated"] is True


def test_easy_paths_are_relative_to_the_easiest(env):
    c, _ = env
    b = c.get(url(DB1, "remediation-impact", f"?remediate_asset={APP1}&max_depth=8")).json()
    assert b["easy_paths_before"] >= 1  # the easiest path always counts
    r = c.get(url(DB1, "remediation-ranking", "?max_depth=8")).json()
    assert r["easy_relative_likelihood"] == 0.5
    assert any(a["easy_paths_eliminated"] > 0 for a in r["assets"])
