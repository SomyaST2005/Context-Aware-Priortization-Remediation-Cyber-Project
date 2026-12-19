"""Tests for Nmap host discovery import (Feature 1). Uses an isolated temp DB."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.core.database import Base, get_db
from backend.app.ingest.asset_classifier import classify_host
from backend.app.ingest.nmap_parser import NmapParseError, parse_nmap_xml
from backend.app.main import app
import backend.app.models.discovery  # noqa: F401  (register table)

SAMPLE = Path(__file__).resolve().parents[1] / "data" / "samples" / "hosts_nmap_sample.xml"


@pytest.fixture
def client():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False)

    def override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override
    yield TestClient(app)
    app.dependency_overrides.pop(get_db, None)


def test_parser_reads_sample():
    scan = parse_nmap_xml(SAMPLE.read_bytes())
    assert scan.total_hosts == 9 and len(scan.hosts) == 8 and scan.hosts_down == 1
    www = next(h for h in scan.hosts if h.ip == "203.0.113.10")
    assert www.hostname == "www.acme.example"
    assert {s.port for s in www.services} == {80, 443}  # closed port 23 excluded


@pytest.mark.parametrize("bad", [b"", b"   ", b"<html/>", b"not xml", b"<nmaprun></nmaprun>",
                                 b'<!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>'])
def test_parser_rejects_bad_input(bad):
    with pytest.raises(NmapParseError):
        parse_nmap_xml(bad)


def test_classification():
    by_ip = {h.ip: classify_host(h) for h in parse_nmap_xml(SAMPLE.read_bytes()).hosts}
    assert by_ip["203.0.113.10"].asset_type == "web_server" and by_ip["203.0.113.10"].is_entry_point
    # 203.0.113.0/24 is a documentation range (non-global), so it lands in the web tier's DMZ
    assert by_ip["203.0.113.10"].network_zone == "dmz"
    assert by_ip["10.0.3.41"].asset_type == "database"
    assert by_ip["10.0.9.51"].asset_type == "domain_controller"
    assert by_ip["10.0.2.21"].asset_type == "app_server"
    assert by_ip["10.0.2.31"].asset_type == "workstation"
    assert not by_ip["10.0.3.41"].is_entry_point


def test_public_ip_is_external():
    from backend.app.ingest.nmap_parser import ParsedHost, ParsedService
    h = ParsedHost(ip="8.8.4.4", services=[ParsedService(443, "tcp", "https")])
    p = classify_host(h)
    assert p.network_zone == "external" and p.is_entry_point


def test_import_creates_new_scenario(client):
    r = client.post("/api/import/nmap-hosts?name=Acme Network", content=SAMPLE.read_bytes())
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["hosts_imported"] == 8 and body["hosts_down_skipped"] == 1
    sid = body["scenario_id"]
    assets = client.get(f"/api/scenarios/{sid}/assets").json()
    assert len(assets) == 8
    assert all(a["owner"] == "unassigned" for a in assets)
    svcs = client.get(f"/api/scenarios/{sid}/asset-services").json()
    assert body["services_imported"] == len(svcs) == 15
    # graph builds (no edges yet; that is Feature 3)
    assert client.get(f"/api/scenarios/{sid}/graph").status_code == 200


def test_import_conflict_and_bad_input(client):
    data = SAMPLE.read_bytes()
    assert client.post("/api/import/nmap-hosts?name=A&scenario_id=s1", content=data).status_code == 201
    assert client.post("/api/import/nmap-hosts?name=A&scenario_id=s1", content=data).status_code == 409
    assert client.post("/api/import/nmap-hosts?name=B", content=b"junk").status_code == 422
    assert client.get("/api/scenarios/nope/asset-services").status_code == 404
