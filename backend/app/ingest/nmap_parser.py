"""
Parser for Nmap XML output (``nmap -sV -oX``).

Pure function over bytes: no database access. Only hosts that are up are
returned, and only ports whose state is ``open``.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional

MAX_XML_BYTES = 5 * 1024 * 1024


class NmapParseError(ValueError):
    """The submitted document is not a usable Nmap XML report."""


@dataclass
class ParsedService:
    port: int
    protocol: str
    service_name: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None


@dataclass
class ParsedHost:
    ip: str
    hostname: Optional[str] = None
    mac: Optional[str] = None
    vendor: Optional[str] = None
    os_name: Optional[str] = None
    services: List[ParsedService] = field(default_factory=list)


@dataclass
class ParsedScan:
    hosts: List[ParsedHost]
    hosts_down: int
    total_hosts: int


def parse_nmap_xml(data: bytes) -> ParsedScan:
    if not data or not data.strip():
        raise NmapParseError("Empty upload: expected Nmap XML.")
    if len(data) > MAX_XML_BYTES:
        raise NmapParseError("Report is larger than 5 MB.")
    # Nmap never emits entity declarations; refusing them blocks entity-expansion abuse.
    if re.search(rb"<!ENTITY", data, flags=re.IGNORECASE):
        raise NmapParseError("XML entity declarations are not allowed.")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise NmapParseError(f"Not valid XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise NmapParseError("Not an Nmap report: root element is not <nmaprun>.")

    hosts: List[ParsedHost] = []
    seen_ips = set()
    down = 0
    total = 0
    for host_el in root.findall("host"):
        total += 1
        status = host_el.find("status")
        if status is not None and status.get("state") != "up":
            down += 1
            continue
        ip = mac = vendor = None
        for addr in host_el.findall("address"):
            kind = addr.get("addrtype")
            if kind in ("ipv4", "ipv6") and (ip is None or kind == "ipv4"):
                ip = addr.get("addr")
            elif kind == "mac":
                mac, vendor = addr.get("addr"), addr.get("vendor")
        if not ip or ip in seen_ips:
            continue
        seen_ips.add(ip)

        hostname = None
        names = host_el.findall("hostnames/hostname")
        for preferred in ("user", "PTR"):
            match = next((n for n in names if n.get("type") == preferred and n.get("name")), None)
            if match is not None:
                hostname = match.get("name")
                break
        if hostname is None and names:
            hostname = names[0].get("name")

        os_match = host_el.find("os/osmatch")
        os_name = os_match.get("name") if os_match is not None else None

        services: List[ParsedService] = []
        for port_el in host_el.findall("ports/port"):
            state = port_el.find("state")
            if state is None or state.get("state") != "open":
                continue
            try:
                port = int(port_el.get("portid", ""))
            except ValueError:
                continue
            svc = port_el.find("service")
            services.append(
                ParsedService(
                    port=port,
                    protocol=port_el.get("protocol", "tcp"),
                    service_name=svc.get("name") if svc is not None else None,
                    product=svc.get("product") if svc is not None else None,
                    version=svc.get("version") if svc is not None else None,
                )
            )
        hosts.append(ParsedHost(ip, hostname, mac, vendor, os_name, services))

    if total == 0:
        raise NmapParseError("The report contains no <host> entries.")
    return ParsedScan(hosts=hosts, hosts_down=down, total_hosts=total)
