"""
Parser for a simple vulnerability scan report (JSON or CSV).

One record = one vulnerability observed on one host (and optionally a port).

Accepted fields (JSON keys / CSV columns, case-insensitive):
  required : host (IP address), cve (or cve_id), cvss (or cvss_score)
  optional : port, title, description, severity, epss (or epss_score),
             known_exploited, attack_vector, attack_complexity,
             privileges_required, user_interaction, service

JSON may be a bare list of records or an object with a "vulnerabilities"
(or "findings") list. The report is validated as a whole: any bad row rejects
the report, and every problem is listed with its row number.
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

MAX_REPORT_BYTES = 10 * 1024 * 1024
MAX_RECORDS = 50_000

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_ENUMS = {
    "attack_vector": {"NETWORK", "ADJACENT", "LOCAL", "PHYSICAL"},
    "attack_complexity": {"LOW", "HIGH"},
    "privileges_required": {"NONE", "LOW", "HIGH"},
    "user_interaction": {"NONE", "REQUIRED"},
}
_ALIASES = {
    "cve_id": "cve", "ip": "host", "ip_address": "host",
    "cvss_score": "cvss", "epss_score": "epss", "exploited": "known_exploited",
    "service_name": "service", "name": "title", "summary": "title",
}


class VulnReportError(ValueError):
    """The report is unusable. ``errors`` lists per-row problems."""

    def __init__(self, message: str, errors: Optional[List[str]] = None):
        super().__init__(message)
        self.errors = errors or []


@dataclass
class ParsedVuln:
    host: str
    cve: str
    cvss: float
    port: Optional[int] = None
    title: Optional[str] = None
    description: Optional[str] = None
    severity: str = "LOW"
    epss: Optional[float] = None
    known_exploited: bool = False
    attack_vector: Optional[str] = None
    attack_complexity: Optional[str] = None
    privileges_required: Optional[str] = None
    user_interaction: Optional[str] = None
    service: Optional[str] = None


def severity_from_cvss(cvss: float) -> str:
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    return "LOW"


def _blank(v: Any) -> bool:
    return v is None or (isinstance(v, str) and not v.strip())


def _norm_keys(rec: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in rec.items():
        key = str(k).strip().lower().replace(" ", "_").replace("-", "_")
        out[_ALIASES.get(key, key)] = v
    return out


def _to_bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if _blank(v):
        return False
    s = str(v).strip().lower()
    if s in ("true", "yes", "y", "1"):
        return True
    if s in ("false", "no", "n", "0"):
        return False
    raise ValueError(f"known_exploited '{v}' is not a boolean")


def _row(rec: Dict[str, Any]) -> ParsedVuln:
    rec = _norm_keys(rec)
    host = rec.get("host")
    if _blank(host):
        raise ValueError("missing host")
    cve = rec.get("cve")
    if _blank(cve) or not _CVE_RE.match(str(cve).strip()):
        raise ValueError(f"missing or invalid CVE id '{cve}'")
    if _blank(rec.get("cvss")):
        raise ValueError("missing cvss")
    try:
        cvss = float(rec["cvss"])
    except (TypeError, ValueError):
        raise ValueError(f"cvss '{rec['cvss']}' is not a number")
    if not 0.0 <= cvss <= 10.0:
        raise ValueError(f"cvss {cvss} outside 0-10")

    epss = None
    if not _blank(rec.get("epss")):
        try:
            epss = float(rec["epss"])
        except (TypeError, ValueError):
            raise ValueError(f"epss '{rec['epss']}' is not a number")
        if not 0.0 <= epss <= 1.0:
            raise ValueError(f"epss {epss} outside 0-1 (use a fraction, not a percent)")

    port = None
    if not _blank(rec.get("port")):
        try:
            port = int(float(rec["port"]))
        except (TypeError, ValueError):
            raise ValueError(f"port '{rec['port']}' is not a number")
        if not 0 < port < 65536:
            raise ValueError(f"port {port} outside 1-65535")

    severity = str(rec["severity"]).strip().upper() if not _blank(rec.get("severity")) else severity_from_cvss(cvss)
    if severity not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        raise ValueError(f"severity '{severity}' not one of LOW/MEDIUM/HIGH/CRITICAL")

    enums: Dict[str, Optional[str]] = {}
    for key, allowed in _ENUMS.items():
        val = rec.get(key)
        if _blank(val):
            enums[key] = None
            continue
        val = str(val).strip().upper()
        if val not in allowed:
            raise ValueError(f"{key} '{val}' not one of {sorted(allowed)}")
        enums[key] = val

    def text(k: str) -> Optional[str]:
        return str(rec[k]).strip() if not _blank(rec.get(k)) else None

    return ParsedVuln(
        host=str(host).strip(), cve=str(cve).strip().upper(), cvss=cvss, port=port,
        title=text("title"), description=text("description"), severity=severity,
        epss=epss, known_exploited=_to_bool(rec.get("known_exploited")),
        service=text("service"), **enums,
    )


def _records(data: bytes) -> List[Dict[str, Any]]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise VulnReportError("Report is not valid UTF-8 text.")
    stripped = text.lstrip()
    if stripped[:1] in ("[", "{"):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise VulnReportError(f"Invalid JSON: {exc}")
        if isinstance(doc, dict):
            doc = doc.get("vulnerabilities", doc.get("findings"))
        if not isinstance(doc, list):
            raise VulnReportError('JSON must be a list, or an object with a "vulnerabilities" list.')
        bad = [i for i, r in enumerate(doc, 1) if not isinstance(r, dict)]
        if bad:
            raise VulnReportError("Every JSON record must be an object.", [f"record {i}: not an object" for i in bad])
        return doc
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise VulnReportError("CSV has no header row.")
    return [dict(r) for r in reader]


def parse_vuln_report(data: bytes) -> List[ParsedVuln]:
    if not data or not data.strip():
        raise VulnReportError("Empty upload: expected a JSON or CSV vulnerability report.")
    if len(data) > MAX_REPORT_BYTES:
        raise VulnReportError("Report is larger than 10 MB.")
    records = _records(data)
    if not records:
        raise VulnReportError("The report contains no records.")
    if len(records) > MAX_RECORDS:
        raise VulnReportError(f"Report has more than {MAX_RECORDS} records.")
    parsed: List[ParsedVuln] = []
    errors: List[str] = []
    for i, rec in enumerate(records, 1):
        try:
            parsed.append(_row(rec))
        except ValueError as exc:
            errors.append(f"record {i}: {exc}")
    if errors:
        raise VulnReportError(f"{len(errors)} invalid record(s); nothing was imported.", errors[:50])
    return parsed
