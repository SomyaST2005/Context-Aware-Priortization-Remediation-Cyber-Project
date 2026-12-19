"""Tests for crown-jewel attack path highlighting (Feature 5). Isolated temp DB."""
from pathlib import Path

import networkx as nx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.analysis.crown_paths import find_paths_to_crown_jewel
from backend.app.analysis.crown_selection import with_crown_jewels
from backend.app.analysis.path_analysis import get_cheapest_path
from backend.app.core.database import Base, get_db
from backend.app.graph.builder import build_canonical_graph
from backend.app.main import app
from backend.app.models.database import Asset
import backend.app.models.discovery  # noqa: F401

DATA = Path(__file__).resolve().parents[1] / "data" / "samples"
A = lambda ip: f"net-asset-{ip.replace('.', '-')}"  # noqa: E731
DB1, DB2, DC, WEB, VPN = A("10.0.3.41"), A("10.0.3.42"), A("10.0.9.51"), A("203.0.113.10"), A("10.0.1.11")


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


def graph_for(Session, target):
    s = Session()
    g = with_crown_jewels(build_canonical_graph(s, "net"), [target])
    s.close()
    return g


def url(a, q=""):
    return f"/api/scenarios/net/crown-jewel/{a}/attack-paths{q}"


@pytest.mark.parametrize("target", [DB1, DB2, DC])
def test_matches_bruteforce_enumeration(env, target):
    _, S = env
    g = graph_for(S, target)
    res = find_paths_to_crown_jewel(g, target, max_depth=8, max_paths=100000)
    assert not res["truncated"]
    entries = [n for n, d in g.nodes(data=True) if d.get("is_entry_point") and n != target]
    expected = set()
    for e in entries:
        for p in nx.all_simple_paths(g, e, target, cutoff=8):
            expected.add(tuple(p))
    got = {tuple(p["nodes"]) for p in res["paths"]}
    assert got == expected and len(got) > 0


def test_paths_are_valid_alternating_and_start_at_entry(env):
    _, S = env
    g = graph_for(S, DB1)
    res = find_paths_to_crown_jewel(g, DB1)
    for p in res["paths"]:
        assert p["entry_point"] in (WEB, VPN) and p["nodes"][-1] == DB1
        assert len(set(p["nodes"])) == len(p["nodes"])  # simple path
        types = [g.nodes[n]["type"] for n in p["nodes"]]
        assert types[0] == "asset" and types[-1] == "asset"
        assert all(t == ("asset" if i % 2 == 0 else "finding") for i, t in enumerate(types))
        assert p["hop_count"] == len(p["edges"]) == len(p["nodes"]) - 1
    keys = [(p["total_traversal_cost"], p["hop_count"]) for p in res["paths"]]
    assert keys == sorted(keys)


def test_best_path_equals_existing_cheapest(env):
    _, S = env
    g = graph_for(S, DB1)
    res = find_paths_to_crown_jewel(g, DB1)
    ref = get_cheapest_path(g)
    assert abs(res["best_path"]["total_traversal_cost"] - ref.total_traversal_cost) < 1e-3


def test_highlight_consistency(env):
    c, _ = env
    r = c.get(url(DB1))
    assert r.status_code == 200, r.text
    b = r.json()
    path_edges = {e for p in b["paths"] for e in p["edges"]}
    path_nodes = {n for p in b["paths"] for n in p["nodes"]}
    assert {e["edge_id"] for e in b["highlight"]["edges"]} == path_edges
    assert {n["node_id"] for n in b["highlight"]["nodes"]} == path_nodes
    best = {e["edge_id"] for e in b["highlight"]["edges"] if e["on_best_path"]}
    assert best == set(b["best_path"]["edges"])
    # the final exploit into the crown jewel is on every path
    final = {p["edges"][-1] for p in b["paths"]}
    assert len(final) == 1
    only = next(e for e in b["highlight"]["edges"] if e["edge_id"] in final)
    assert only["path_count"] == b["path_count"]
    assert b["findings_on_paths"][0]["path_count"] == b["path_count"]
    crown = next(n for n in b["highlight"]["nodes"] if n["node_id"] == DB1)
    assert crown["is_crown_jewel"]


def test_selection_not_persisted_and_other_endpoints_unchanged(env):
    c, S = env
    c.get(url(DB1))
    s = S()
    assert not any(a.is_crown_jewel for a in s.query(Asset).all())
    s.close()
    assert c.get("/api/scenarios/net/attack-paths").json() == []


def test_different_crown_jewels_give_different_paths(env):
    c, _ = env
    a, b = c.get(url(DB1)).json(), c.get(url(DC)).json()
    assert a["crown_jewel"] == DB1 and b["crown_jewel"] == DC
    assert {tuple(p["nodes"]) for p in a["paths"]} != {tuple(p["nodes"]) for p in b["paths"]}


def test_depth_limit_and_truncation(env):
    c, _ = env
    shallow = c.get(url(DB1, "?max_depth=2")).json()
    assert shallow["path_count"] == 0 and shallow["best_path"] is None
    capped = c.get(url(DB1, "?max_paths=3")).json()
    assert capped["path_count"] >= 3 and capped["truncated"] is True
    assert capped["best_path"]["total_traversal_cost"] == c.get(url(DB1)).json()["best_path"]["total_traversal_cost"]


def test_entry_point_as_crown_jewel_excludes_itself(env):
    c, _ = env
    b = c.get(url(WEB)).json()
    assert all(p["entry_point"] != WEB for p in b["paths"])


def test_no_paths_and_errors(env):
    c, _ = env
    c.post("/api/import/nmap-hosts?name=Bare&scenario_id=bare", content=(DATA / "hosts_nmap_sample.xml").read_bytes())
    c.post("/api/scenarios/bare/generate-graph")
    b = c.get("/api/scenarios/bare/crown-jewel/bare-asset-10-0-3-41/attack-paths").json()
    assert b["path_count"] == 0 and b["paths"] == [] and b["highlight"]["edges"] == []
    assert c.get(url("nope")).status_code == 404
    assert c.get("/api/scenarios/none/crown-jewel/x/attack-paths").status_code == 404
    assert c.get(url(DB1, "?max_depth=0")).status_code == 422


def test_default_depth_on_dense_graph_is_bounded_and_fast(env):
    import time
    c, _ = env
    t = time.time()
    b = c.get(url(DB1)).json()
    assert time.time() - t < 10
    assert b["path_count"] <= 201 and b["best_path"] is not None  # max_paths + exact cheapest
