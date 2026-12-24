"""
Heuristic classification of a discovered host into the project's asset model.

A scan tells us IPs, hostnames, open ports and service banners; it does not
tell us business context. These rules produce sensible defaults which the
user can refine later. Rules are deliberately simple and documented here.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Optional

from backend.app.ingest.nmap_parser import ParsedHost

DB_PORTS = {1433, 1521, 3306, 5432, 6379, 9200, 27017}
WEB_PORTS = {80, 443}
APP_PORTS = {8009, 8080, 8081, 8443, 9090}

# Criticality (1-10) by asset type: a starting estimate of business impact.
CRITICALITY = {
    "domain_controller": 9.5,
    "identity_provider": 9.0,
    "database": 9.0,
    "cloud_storage": 8.0,
    "app_server": 7.0,
    "api_gateway": 7.0,
    "web_server": 6.0,
    "workstation": 3.0,
}

ZONE_BY_TYPE = {
    "web_server": "dmz",
    "api_gateway": "dmz",
    "app_server": "app_tier",
    "workstation": "app_tier",
    "database": "db_tier",
    "cloud_storage": "db_tier",
    "identity_provider": "management",
    "domain_controller": "management",
}


@dataclass
class AssetProfile:
    asset_type: str
    network_zone: str
    environment: str
    criticality: float
    is_entry_point: bool


def _hint(host: ParsedHost) -> str:
    parts = [host.hostname or "", host.os_name or ""]
    parts += [f"{s.service_name or ''} {s.product or ''}" for s in host.services]
    return " ".join(parts).lower()


def classify_type(host: ParsedHost) -> str:
    ports = {s.port for s in host.services}
    hint = _hint(host)
    name = (host.hostname or "").lower()

    if {88, 389} <= ports or ({389, 445} <= ports and "windows server" in hint) or name.startswith(("dc-", "dc0")):
        return "domain_controller"
    if any(k in hint for k in ("keycloak", "okta", "sso", "idp")):
        return "identity_provider"
    if ports & DB_PORTS or any(k in name for k in ("db-", "sql")):
        return "database"
    if any(k in hint for k in ("minio", "storage", "s3")):
        return "cloud_storage"
    if any(k in hint for k in ("kong", "gateway", "gw-")):
        return "api_gateway"
    if ports & WEB_PORTS:
        return "web_server"
    if ports & APP_PORTS or any(k in hint for k in ("tomcat", "jboss", "wildfly")):
        return "app_server"
    return "workstation"


def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return True


def classify_host(host: ParsedHost) -> AssetProfile:
    asset_type = classify_type(host)
    zone = "external" if not _is_private(host.ip) else ZONE_BY_TYPE[asset_type]
    environment = "dmz" if zone in ("external", "dmz") else "internal"
    # An attacker starts from something reachable from outside: DMZ / external
    # hosts that actually expose at least one open port.
    is_entry = zone in ("external", "dmz") and bool(host.services)
    return AssetProfile(asset_type, zone, environment, CRITICALITY[asset_type], is_entry)
