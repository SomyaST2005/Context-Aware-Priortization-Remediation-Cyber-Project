"""
Bridges the scan-import workflow to the existing features.

* apply/clear crown jewel: persists the chosen asset as the scenario's one
  crown jewel, so the existing prioritization, chokepoint, simulation,
  optimization and explanation endpoints (which read the stored flag) use it.
* generate remediation actions: gives an imported scenario the candidate fixes
  the existing simulation/optimization endpoints need (one PATCH per finding,
  one ISOLATE per asset). Ids are deterministic, so re-running is idempotent.

Only used on scenarios created by host-discovery import.
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from backend.app.models.database import (
    Asset, Finding, FindingStatus, RemediationAction, RemediationActionType, Vulnerability,
)

_SEVERITY_COST = {"LOW": 1.0, "MEDIUM": 2.0, "HIGH": 3.0, "CRITICAL": 4.0}
_HEAVY_TYPES = {"database", "domain_controller", "identity_provider", "cloud_storage"}


def set_crown_jewel(db: Session, scenario_id: str, asset_id: str) -> dict:
    assets = db.query(Asset).filter(Asset.scenario_id == scenario_id).all()
    chosen = next((a for a in assets if a.id == asset_id), None)
    if chosen is None:
        raise LookupError(f"'{asset_id}' is not an asset in this scenario.")
    previous = sorted(a.id for a in assets if a.is_crown_jewel)
    for a in assets:
        a.is_crown_jewel = a.id == asset_id
    db.commit()
    return {"scenario_id": scenario_id, "crown_jewel": asset_id, "previous_crown_jewels": previous}


def clear_crown_jewels(db: Session, scenario_id: str) -> dict:
    cleared = 0
    for a in db.query(Asset).filter(Asset.scenario_id == scenario_id, Asset.is_crown_jewel.is_(True)).all():
        a.is_crown_jewel = False
        cleared += 1
    db.commit()
    return {"scenario_id": scenario_id, "cleared": cleared}


def generate_remediation_actions(db: Session, scenario_id: str) -> dict:
    assets = {a.id: a for a in db.query(Asset).filter(Asset.scenario_id == scenario_id).all()}
    vulns = {v.id: v for v in db.query(Vulnerability).filter(Vulnerability.scenario_id == scenario_id).all()}
    existing = {r.id for r in db.query(RemediationAction.id).filter(RemediationAction.scenario_id == scenario_id).all()}
    new_rows = []
    for f in db.query(Finding).filter(Finding.scenario_id == scenario_id).order_by(Finding.id).all():
        if f.status != FindingStatus.ACTIVE or f.asset_id not in assets:
            continue
        aid = f"{scenario_id}-action-patch-{f.id}"
        if aid in existing:
            continue
        v = vulns.get(f.vulnerability_id)
        asset = assets[f.asset_id]
        heavy = asset.type.value in _HEAVY_TYPES
        sev = v.severity.value if v and v.severity else "MEDIUM"
        new_rows.append(RemediationAction(
            id=aid, title=f"Patch {v.cve_id if v and v.cve_id else f.id} on {asset.name}",
            description=f"Apply the vendor fix for {v.title if v else f.id} on {asset.name}"
                        f"{':' + str(f.port) if f.port else ''}.",
            action_type=RemediationActionType.PATCH_VULNERABILITY, target_finding_id=f.id,
            estimated_cost=_SEVERITY_COST.get(sev, 2.0) + (1.0 if heavy else 0.0),
            implementation_complexity="HIGH" if heavy else "MEDIUM" if sev in ("HIGH", "CRITICAL") else "LOW",
            downtime_required=heavy, scenario_id=scenario_id,
        ))
    for asset in sorted(assets.values(), key=lambda a: a.id):
        aid = f"{scenario_id}-action-isolate-{asset.id}"
        if aid in existing:
            continue
        new_rows.append(RemediationAction(
            id=aid, title=f"Isolate {asset.name}",
            description=f"Remove {asset.name} from the network pending rebuild.",
            action_type=RemediationActionType.ISOLATE_ASSET, target_asset_id=asset.id,
            estimated_cost=round(6.0 + (asset.criticality or 0) / 2.0, 2),
            implementation_complexity="HIGH", downtime_required=True, scenario_id=scenario_id,
        ))
    try:
        db.add_all(new_rows)
        db.commit()
    except Exception:
        db.rollback()
        raise
    total = db.query(RemediationAction).filter(RemediationAction.scenario_id == scenario_id).count()
    return {
        "scenario_id": scenario_id,
        "actions_created": len(new_rows),
        "actions_total": total,
        "patch_actions": sum(1 for r in new_rows if r.action_type == RemediationActionType.PATCH_VULNERABILITY),
        "isolate_actions": sum(1 for r in new_rows if r.action_type == RemediationActionType.ISOLATE_ASSET),
    }
