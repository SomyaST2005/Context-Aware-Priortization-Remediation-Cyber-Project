"""
Persist a parsed host discovery scan as a brand-new scenario.

Never modifies existing scenarios: an import always creates its own.
"""
from __future__ import annotations

import re
from typing import Optional

from sqlalchemy.orm import Session

from backend.app.ingest.asset_classifier import classify_host
from backend.app.ingest.nmap_parser import ParsedScan
from backend.app.models.database import (
    Asset,
    AssetType,
    Environment,
    NetworkZone,
    Scenario,
)
from backend.app.models.discovery import AssetService


class ScenarioConflictError(Exception):
    """The target scenario (or its asset ids) already exists."""


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "x"


def asset_id_for(scenario_id: str, ip: str) -> str:
    return f"{scenario_id}-asset-{slugify(ip)}"


def import_hosts(db: Session, scan: ParsedScan, name: str, scenario_id: Optional[str] = None) -> dict:
    scenario_id = scenario_id or f"scan-{slugify(name)}"
    if db.query(Scenario).filter(Scenario.id == scenario_id).first() is not None:
        raise ScenarioConflictError(f"Scenario '{scenario_id}' already exists.")
    ids = [asset_id_for(scenario_id, h.ip) for h in scan.hosts]
    if ids and db.query(Asset.id).filter(Asset.id.in_(ids)).first() is not None:
        raise ScenarioConflictError(
            f"Assets for scenario '{scenario_id}' already exist (left over from a deleted scenario)."
        )

    description = (
        f"Imported from Nmap host discovery: {len(scan.hosts)} hosts up, {scan.hosts_down} down."
    )
    try:
        db.add(Scenario(id=scenario_id, name=name, description=description))
        db.flush()  # scenario row must exist before dependants
        summaries = []
        service_count = 0
        for host in scan.hosts:
            profile = classify_host(host)
            asset_id = asset_id_for(scenario_id, host.ip)
            label = (host.hostname or host.ip).split(".")[0] if host.hostname else host.ip
            details = [f"{len(host.services)} open ports"]
            if host.os_name:
                details.append(f"OS: {host.os_name}")
            if host.mac:
                details.append(f"MAC: {host.mac}" + (f" ({host.vendor})" if host.vendor else ""))
            db.add(
                Asset(
                    id=asset_id,
                    name=label,
                    type=AssetType(profile.asset_type),
                    criticality=profile.criticality,
                    environment=Environment(profile.environment),
                    network_zone=NetworkZone(profile.network_zone),
                    is_entry_point=profile.is_entry_point,
                    is_crown_jewel=False,
                    owner="unassigned",
                    ip_address=host.ip,
                    description="; ".join(details),
                    scenario_id=scenario_id,
                )
            )
            db.flush()
            for svc in host.services:
                db.add(
                    AssetService(
                        scenario_id=scenario_id,
                        asset_id=asset_id,
                        port=svc.port,
                        protocol=svc.protocol,
                        service_name=svc.service_name,
                        product=svc.product,
                        version=svc.version,
                    )
                )
                service_count += 1
            summaries.append(
                {
                    "asset_id": asset_id,
                    "name": label,
                    "ip_address": host.ip,
                    "type": profile.asset_type,
                    "network_zone": profile.network_zone,
                    "is_entry_point": profile.is_entry_point,
                    "open_ports": len(host.services),
                }
            )
        db.commit()
    except Exception:
        db.rollback()
        raise
    return {
        "scenario_id": scenario_id,
        "name": name,
        "hosts_total": scan.total_hosts,
        "hosts_imported": len(scan.hosts),
        "hosts_down_skipped": scan.hosts_down,
        "services_imported": service_count,
        "assets": summaries,
    }
