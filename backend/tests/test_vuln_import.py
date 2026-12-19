"""Tests for vulnerability report import (Feature 2). Isolated temp DB."""
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.core.database import Base, get_db
from backend.app.ingest.vuln_parser import VulnReportError, parse_vuln_report
from backend.app.main import app
import backend.app.models.discovery  # noqa: F401

DATA = Path(__file__).resolve().parents[1] / "data" / "samples"
NMAP = (DATA / "hosts_nmap_sample.xml").read_bytes()
VJSON = (DATA / "vulns_sample.json").read_bytes()
VCSV = (DATA / "vulns_sample.csv").read_bytes()


@pytest.fixture
def client():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False)

    def override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override
    c = TestClient(app)
    assert c.post("/api/import/nmap-hosts?name=Net&scenario_id=net", content=NMAP).status_code == 201
    yield c
    app.dependency_overrides.pop(get_db, None)


def url(sid="net"):
    return f"/api/scenarios/{sid}/import/vulnerabilities"


def test_json_and_csv_samples_parse_identically():
    a, b = parse_vuln_report(VJSON), parse_vuln_report(VCSV)
    assert len(a) == len(b) == 13
    assert [(x.host, x.port, x.cve, x.cvss, x.known_exploited) for x in a] == \
           [(x.host, x.port, x.cve, x.cvss, x.known_exploited) for x in b]
    assert next(x for x in a if x.cve == "CVE-2020-1472").severity == "CRITICAL"


def test_bare_list_and_aliases_and_defaults():
    recs = parse_vuln_report(json.dumps([{"ip": "1.2.3.4", "cve_id": "cve-2020-0001", "cvss_score": "5.5"}]).encode())
    r = recs[0]
    assert (r.host, r.cve, r.cvss, r.severity, r.port, r.known_exploited) == ("1.2.3.4", "CVE-2020-0001", 5.5, "MEDIUM", None, False)


@pytest.mark.parametrize("rec,fragment", [
    ({"cve": "CVE-2020-0001", "cvss": 5}, "missing host"),
    ({"host": "h", "cve": "bogus", "cvss": 5}, "CVE"),
    ({"host": "h", "cve": "CVE-2020-0001"}, "missing cvss"),
    ({"host": "h", "cve": "CVE-2020-0001", "cvss": 11}, "outside 0-10"),
    ({"host": "h", "cve": "CVE-2020-0001", "cvss": 5, "epss": 97}, "outside 0-1"),
    ({"host": "h", "cve": "CVE-2020-0001", "cvss": 5, "port": 70000}, "port"),
    ({"host": "h", "cve": "CVE-2020-0001", "cvss": 5, "severity": "SCARY"}, "severity"),
    ({"host": "h", "cve": "CVE-2020-0001", "cvss": 5, "attack_vector": "TELEPATHY"}, "attack_vector"),
    ({"host": "h", "cve": "CVE-2020-0001", "cvss": 5, "known_exploited": "maybe"}, "boolean"),
])
def test_row_validation(rec, fragment):
    with pytest.raises(VulnReportError) as e:
        parse_vuln_report(json.dumps([rec]).encode())
    assert fragment in " ".join(e.value.errors)


@pytest.mark.parametrize("bad", [b"", b"  ", b"[]", b"{bad json", b'{"x": 1}', b"[1,2]", b"\xff\xfe\x00"])
def test_bad_documents(bad):
    with pytest.raises(VulnReportError):
        parse_vuln_report(bad)


def test_import_json(client):
    r = client.post(url(), content=VJSON)
    assert r.status_code == 201, r.text
    b = r.json()
    assert b["records_in_report"] == 13 and b["findings_created"] == 13
    assert b["vulnerabilities_created"] == 13
    assert b["unmatched_hosts"] == [] and b["port_warnings"] == []
    assert len(b["findings_per_asset"]) == 8 and sum(b["findings_per_asset"].values()) == 13
    findings = client.get("/api/scenarios/net/findings").json()
    assert len(findings) == 13
    assert {f["vulnerability_id"] for f in findings} >= {"net-vuln-cve-2020-1472"}


def test_import_csv_equals_json(client):
    assert client.post(url(), content=VCSV).status_code == 201
    assert len(client.get("/api/scenarios/net/findings").json()) == 13


def test_reimport_is_idempotent(client):
    client.post(url(), content=VJSON)
    b = client.post(url(), content=VJSON).json()
    assert b["findings_created"] == 0 and b["duplicate_findings_skipped"] == 13 and b["vulnerabilities_created"] == 0
    assert len(client.get("/api/scenarios/net/findings").json()) == 13


def test_shared_cve_makes_one_vulnerability_two_findings(client):
    rep = [
        {"host": "10.0.3.41", "port": 5432, "cve": "CVE-2099-0001", "cvss": 8.0},
        {"host": "10.0.3.42", "port": 3306, "cve": "CVE-2099-0001", "cvss": 8.0},
    ]
    b = client.post(url(), content=json.dumps(rep).encode()).json()
    assert b["vulnerabilities_created"] == 1 and b["findings_created"] == 2


def test_unmatched_host_and_port_warning(client):
    rep = [
        {"host": "10.99.99.99", "cve": "CVE-2099-0002", "cvss": 6},
        {"host": "10.0.3.41", "port": 9999, "cve": "CVE-2099-0003", "cvss": 6},
    ]
    b = client.post(url(), content=json.dumps(rep).encode()).json()
    assert b["unmatched_hosts"] == ["10.99.99.99"] and b["findings_created"] == 1
    assert len(b["port_warnings"]) == 1


def test_invalid_report_imports_nothing(client):
    rep = [{"host": "10.0.3.41", "cve": "CVE-2099-0004", "cvss": 6}, {"host": "10.0.3.41", "cve": "nope", "cvss": 6}]
    r = client.post(url(), content=json.dumps(rep).encode())
    assert r.status_code == 422 and "record 2" in json.dumps(r.json())
    assert client.get("/api/scenarios/net/findings").json() == []


def test_guards(client):
    assert client.post(url("missing"), content=VJSON).status_code == 404
    client.post("/api/scenarios", json={"id": "plain", "name": "Plain"})
    assert client.post(url("plain"), content=VJSON).status_code == 409


def test_graph_contains_findings_after_import(client):
    before = client.get("/api/scenarios/net/graph").json()["metadata"]
    client.post(url(), content=VJSON)
    g = client.get("/api/scenarios/net/graph").json()
    nodes = g["elements"]["nodes"]
    ids = {n["data"]["id"] for n in nodes}
    assert len(nodes) > 8
    assert any("finding" in i for i in ids) and any("vuln" in i for i in ids)
    assert g["metadata"] != before
