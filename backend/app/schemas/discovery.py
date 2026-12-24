"""Schemas for scan-based import endpoints."""
from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict


class ImportedAssetSummary(BaseModel):
    asset_id: str
    name: str
    ip_address: str
    type: str
    network_zone: str
    is_entry_point: bool
    open_ports: int


class HostImportResponse(BaseModel):
    scenario_id: str
    name: str
    hosts_total: int
    hosts_imported: int
    hosts_down_skipped: int
    services_imported: int
    assets: List[ImportedAssetSummary]


class AssetServiceResponse(BaseModel):
    id: int
    scenario_id: str
    asset_id: str
    port: int
    protocol: str
    service_name: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class VulnImportResponse(BaseModel):
    scenario_id: str
    records_in_report: int
    vulnerabilities_created: int
    findings_created: int
    duplicate_findings_skipped: int
    unmatched_hosts: List[str]
    port_warnings: List[str]
    findings_per_asset: Dict[str, int]


class GraphGenerationResponse(BaseModel):
    scenario_id: str
    assets: int
    findings: int
    edges_created: int
    reach_edges: int
    exploit_edges: int
    previous_generated_edges_removed: int
    skipped_local_or_physical_findings: int
    skipped_inactive_findings: int
    findings_on_unseen_ports: int
    entry_points: List[str]
    crown_jewels: List[str]
