"""
Attach parsed vulnerability records to the assets of an imported scenario.

Additive only: creates Vulnerability (one per CVE per scenario) and Finding
(one per host/port/CVE) rows. Re-importing the same report is idempotent.
"""
from __future__ import annotations

from typing import List

from sqlalchemy.orm import Session

from backend.app.ingest.host_import import slugify
from backend.app.ingest.vuln_parser import ParsedVuln
from backend.app.models.database import (
    Asset, AttackComplexity, AttackVector, Finding, FindingStatus,
    PrivilegesRequired, UserInteraction, Vulnerability, VulnerabilitySeverity,
)
from backend.app.models.discovery import AssetService


def vuln_id_for(scenario_id: str, cve: str) -> str:
    return f"{scenario_id}-vuln-{slugify(cve)}"


def finding_id_for(scenario_id: str, ip: str, port, cve: str) -> str:
    return f"{scenario_id}-finding-{slugify(ip)}-{port if port else 'any'}-{slugify(cve)}"


def import_vulnerabilities(db: Session, scenario_id: str, records: List[ParsedVuln]) -> dict:
    assets = {a.ip_address: a for a in db.query(Asset).filter(Asset.scenario_id == scenario_id).all()}
    open_ports = {}
    for s in db.query(AssetService).filter(AssetService.scenario_id == scenario_id).all():
        open_ports.setdefault(s.asset_id, set()).add(s.port)
    vulns = {v.id: v for v in db.query(Vulnerability).filter(Vulnerability.scenario_id == scenario_id).all()}
    existing = {f.id for f in db.query(Finding.id).filter(Finding.scenario_id == scenario_id).all()}

    created_v = created_f = dup = 0
    unmatched, port_warnings = set(), []
    per_asset: dict = {}
    try:
        for r in records:
            asset = assets.get(r.host)
            if asset is None:
                unmatched.add(r.host)
                continue
            vid = vuln_id_for(scenario_id, r.cve)
            if vid not in vulns:
                vuln = Vulnerability(
                    id=vid, cve_id=r.cve, title=r.title or r.cve,
                    description=r.description or r.title or r.cve,
                    cvss_score=r.cvss, severity=VulnerabilitySeverity(r.severity),
                    epss_score=r.epss, known_exploited=r.known_exploited,
                    attack_vector=AttackVector(r.attack_vector) if r.attack_vector else None,
                    attack_complexity=AttackComplexity(r.attack_complexity) if r.attack_complexity else None,
                    privileges_required=PrivilegesRequired(r.privileges_required) if r.privileges_required else None,
                    user_interaction=UserInteraction(r.user_interaction) if r.user_interaction else None,
                    scenario_id=scenario_id,
                )
                db.add(vuln)
                vulns[vid] = vuln
                created_v += 1
            fid = finding_id_for(scenario_id, r.host, r.port, r.cve)
            if fid in existing:
                dup += 1
                continue
            if r.port is not None and r.port not in open_ports.get(asset.id, set()):
                port_warnings.append(f"{r.host}:{r.port} ({r.cve}) is not an open port in the host discovery data")
            db.add(Finding(
                id=fid, asset_id=asset.id, vulnerability_id=vid, port=r.port,
                service_name=r.service, status=FindingStatus.ACTIVE, scenario_id=scenario_id,
            ))
            existing.add(fid)
            created_f += 1
            per_asset[asset.id] = per_asset.get(asset.id, 0) + 1
        db.commit()
    except Exception:
        db.rollback()
        raise
    return {
        "scenario_id": scenario_id,
        "records_in_report": len(records),
        "vulnerabilities_created": created_v,
        "findings_created": created_f,
        "duplicate_findings_skipped": dup,
        "unmatched_hosts": sorted(unmatched),
        "port_warnings": port_warnings[:50],
        "findings_per_asset": per_asset,
    }
