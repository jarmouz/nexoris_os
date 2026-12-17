"""Import scanner output into a project: assets, services and findings.

Parsers take files, never shell output. XML is parsed with defusedxml (no
entity expansion, no external entities). Anything describing a host outside the
project's scope is skipped and counted, never stored: an imported file may
contain more than the scope allows (e.g. a scan run outside NEXORIS).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from defusedxml import ElementTree as SafeET

from nexoris_cc.db import SEVERITIES, Database

MAX_IMPORT_BYTES = 200 * 1024 * 1024


class ImportError_(ValueError):
    pass


@dataclass
class ImportResult:
    assets: int = 0
    services: int = 0
    findings: int = 0
    duplicates: int = 0
    out_of_scope: list[str] = field(default_factory=list)

    def summary(self) -> str:
        parts = [f"{self.assets} host(s)", f"{self.services} open service(s)", f"{self.findings} new finding(s)"]
        if self.duplicates:
            parts.append(f"{self.duplicates} already recorded")
        if self.out_of_scope:
            parts.append(f"{len(self.out_of_scope)} out-of-scope host(s) skipped")
        return ", ".join(parts)


def _check_size(path: Path) -> None:
    size = path.stat().st_size
    if size > MAX_IMPORT_BYTES:
        raise ImportError_(f"{path.name} is {size // 2**20} MiB; the import limit is {MAX_IMPORT_BYTES // 2**20} MiB")


# --- Nmap XML ---------------------------------------------------------------
@dataclass
class NmapPort:
    port: int
    protocol: str
    state: str
    name: str = ""
    product: str = ""
    version: str = ""
    scripts: dict[str, str] = field(default_factory=dict)


@dataclass
class NmapHost:
    address: str
    status: str
    hostnames: list[str] = field(default_factory=list)
    os: str = ""
    ports: list[NmapPort] = field(default_factory=list)


def parse_nmap_xml(path: Path) -> list[NmapHost]:
    _check_size(path)
    try:
        root = SafeET.parse(str(path)).getroot()
    except Exception as exc:  # noqa: BLE001 - defusedxml raises several types
        raise ImportError_(f"not valid Nmap XML: {exc}") from None
    if root.tag != "nmaprun":
        raise ImportError_("not an Nmap XML report (root element is not <nmaprun>)")
    hosts = []
    for h in root.iter("host"):
        addr = None
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr")
                break
        if not addr:
            continue
        status = (h.find("status").get("state") if h.find("status") is not None else "unknown")
        names = [n.get("name") for n in h.findall("hostnames/hostname") if n.get("name")]
        os_match = h.find("os/osmatch")
        host = NmapHost(addr, status, names, os_match.get("name", "") if os_match is not None else "")
        for p in h.findall("ports/port"):
            state = p.find("state")
            svc = p.find("service")
            port = NmapPort(
                int(p.get("portid")), p.get("protocol", "tcp"), state.get("state", "") if state is not None else "",
                svc.get("name", "") if svc is not None else "",
                svc.get("product", "") if svc is not None else "",
                " ".join(x for x in ((svc.get("version", "") if svc is not None else ""),
                                     (svc.get("extrainfo", "") if svc is not None else "")) if x),
                {s.get("id", ""): s.get("output", "") for s in p.findall("script")},
            )
            host.ports.append(port)
        hosts.append(host)
    return hosts


def import_nmap(db: Database, project_id: int, path: Path, scan_run_id: int | None = None) -> ImportResult:
    scope = db.scope(project_id)
    result = ImportResult()
    for host in parse_nmap_xml(path):
        if host.status != "up":
            continue
        if not scope.is_allowed(host.address):
            result.out_of_scope.append(host.address)
            continue
        asset = db.upsert_asset(project_id, "host", host.address, hostname=", ".join(host.hostnames), os_name=host.os)
        result.assets += 1
        for p in host.ports:
            if p.state not in ("open", "open|filtered"):
                continue
            db.upsert_service(asset, p.port, p.protocol, p.state, p.name, p.product, p.version)
            result.services += 1
    db.log("import.nmap", path.name, project_id=project_id, summary=result.summary(), scan_run_id=scan_run_id)
    return result


# --- Nuclei JSONL -----------------------------------------------------------
_NUCLEI_SEVERITY = {"unknown": "info", "info": "info", "low": "low", "medium": "medium", "high": "high",
                    "critical": "critical"}


def parse_nuclei_jsonl(path: Path) -> list[dict]:
    _check_size(path)
    items = []
    for n, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            raise ImportError_(f"line {n} is not JSON (expected nuclei -jsonl output)") from None
        if not isinstance(obj, dict) or "template-id" not in obj:
            raise ImportError_(f"line {n} is not a nuclei result")
        items.append(obj)
    return items


def _nuclei_target_host(item: dict) -> str:
    for key in ("matched-at", "host", "url"):
        value = item.get(key) or ""
        if value:
            if "://" in value:
                return urlsplit(value).hostname or ""
            return value.rsplit(":", 1)[0] if value.count(":") == 1 else value
    return item.get("ip", "")


def import_nuclei(db: Database, project_id: int, path: Path, scan_run_id: int | None = None) -> ImportResult:
    scope = db.scope(project_id)
    result = ImportResult()
    seen_assets: set[str] = set()
    for item in parse_nuclei_jsonl(path):
        info = item.get("info", {}) or {}
        matched = item.get("matched-at") or item.get("host") or ""
        host = _nuclei_target_host(item)
        if not (scope.is_allowed(matched) if "://" in matched else scope.is_allowed(host)):
            result.out_of_scope.append(matched or host)
            continue
        ref = f"nuclei:{item['template-id']}:{matched}"
        if db.finding_by_source(project_id, ref):
            result.duplicates += 1
            continue
        kind = "url" if "://" in matched else "host"
        asset_value = matched if kind == "url" else (item.get("ip") or host)
        asset_id = db.upsert_asset(project_id, kind, asset_value, hostname=host if kind == "host" else "")
        if asset_value not in seen_assets:
            seen_assets.add(asset_value)
            result.assets += 1
        classification = info.get("classification", {}) or {}
        references = info.get("reference") or []
        if isinstance(references, str):
            references = [references]
        cves = classification.get("cve-id") or []
        if isinstance(cves, str):
            cves = [cves]
        description = (info.get("description") or "").strip()
        extracted = item.get("extracted-results") or []
        detail = [description] if description else []
        detail.append(f"Matched at: {matched}")
        if extracted:
            detail.append("Extracted: " + ", ".join(map(str, extracted[:10])))
        if cves:
            detail.append("CVE: " + ", ".join(cves))
        score = classification.get("cvss-score")
        try:
            score = float(score) if score not in (None, "") else None
        except (TypeError, ValueError):
            score = None
        severity = _NUCLEI_SEVERITY.get(str(info.get("severity", "info")).lower(), "info")
        assert severity in SEVERITIES
        db.add_finding(
            project_id, info.get("name") or item["template-id"], severity,
            asset_id=asset_id, scan_run_id=scan_run_id, source_ref=ref,
            cvss_vector=classification.get("cvss-metrics") or "", cvss_score=score,
            description="\n\n".join(detail), remediation=(info.get("remediation") or "").strip(),
            references=[*references, *[f"https://nvd.nist.gov/vuln/detail/{c.upper()}" for c in cves]],
        )
        result.findings += 1
    db.log("import.nuclei", path.name, project_id=project_id, summary=result.summary(), scan_run_id=scan_run_id)
    return result


# --- WhatWeb JSON -----------------------------------------------------------
def parse_whatweb_json(path: Path) -> list[dict]:
    _check_size(path)
    text = path.read_text(errors="replace").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # whatweb leaves a trailing comma or an unterminated array when interrupted
        try:
            data = json.loads(text.rstrip(",]\n ") + "]")
        except json.JSONDecodeError:
            raise ImportError_("not WhatWeb --log-json output") from None
    if not isinstance(data, list):
        raise ImportError_("not WhatWeb --log-json output")
    return [d for d in data if isinstance(d, dict) and "target" in d]


def import_whatweb(db: Database, project_id: int, path: Path, scan_run_id: int | None = None) -> ImportResult:
    scope = db.scope(project_id)
    result = ImportResult()
    for item in parse_whatweb_json(path):
        url = item["target"]
        if not scope.is_allowed(url):
            result.out_of_scope.append(url)
            continue
        plugins = item.get("plugins", {}) or {}
        techs = []
        for name, data in sorted(plugins.items()):
            versions = (data or {}).get("version") or []
            techs.append(f"{name} {versions[0]}" if versions else name)
        status = item.get("http_status", "")
        db.upsert_asset(project_id, "url", url, notes=f"HTTP {status}; " + ", ".join(techs))
        result.assets += 1
    db.log("import.whatweb", path.name, project_id=project_id, summary=result.summary(), scan_run_id=scan_run_id)
    return result


PARSERS = {"nmap-xml": import_nmap, "nuclei-jsonl": import_nuclei, "whatweb-json": import_whatweb}


def detect_format(path: Path) -> str:
    head = path.read_bytes()[:4096].lstrip()
    if head.startswith(b"<?xml") or head.startswith(b"<nmaprun"):
        return "nmap-xml"
    if head.startswith(b"{") and b'"template-id"' in head:
        return "nuclei-jsonl"
    if head.startswith(b"[") and b'"target"' in head:
        return "whatweb-json"
    raise ImportError_("unrecognised file: expected Nmap XML, nuclei JSONL or WhatWeb JSON")


def import_file(db: Database, project_id: int, parser: str | None, path: Path,
                scan_run_id: int | None = None) -> ImportResult:
    parser = parser or detect_format(path)
    if parser not in PARSERS:
        raise ImportError_(f"no importer for {parser!r}")
    return PARSERS[parser](db, project_id, Path(path), scan_run_id)
