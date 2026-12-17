"""OSINT collectors: DNS records, certificate transparency, passive subdomain discovery.

Lawful, passive collection only: public DNS answers, public CT logs (crt.sh) and
subfinder's passive sources. A collection starts only for a domain inside the
project's authorised scope; hostnames found along the way are stored with an
in-scope flag and are never queried further unless they are in scope too.
"""

from __future__ import annotations

import csv
import json
import subprocess
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from nexoris_cc.db import Database
from nexoris_cc.scans import find_binary
from nexoris_cc.scope import ScopeError, parse_entry

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")
CRTSH_URL = "https://crt.sh/"
MAX_CT_BYTES = 30 * 2**20


class OsintError(ValueError):
    pass


def _domain_in_scope(db: Database, project_id: int, domain: str) -> str:
    try:
        entry = parse_entry(domain)
    except ScopeError as exc:
        raise OsintError(str(exc)) from None
    if entry.kind != "domain":
        raise OsintError(f"{domain!r} is not a domain name")
    allowed, reason = db.scope(project_id).check(entry.value)
    if not allowed:
        raise OsintError(f"{entry.value}: {reason}")
    project = db.project(project_id)
    if project["status"] in ("closed", "archived"):
        raise OsintError(f"the investigation is {project['status']}")
    return entry.value


def _host_in_scope(db: Database, project_id: int, host: str) -> bool:
    return db.scope(project_id).is_allowed(host.rstrip(".").lower())


# --- DNS ------------------------------------------------------------------------
def collect_dns(db: Database, project_id: int, domain: str, nameserver: str | None = None,
                port: int = 53, timeout: float = 5.0) -> int:
    import dns.exception
    import dns.resolver

    domain = _domain_in_scope(db, project_id, domain)
    resolver = dns.resolver.Resolver(configure=nameserver is None)
    if nameserver:
        resolver.nameservers = [nameserver]
        resolver.port = port
    resolver.lifetime = timeout
    results = []
    for rtype in RECORD_TYPES:
        try:
            answer = resolver.resolve(domain, rtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            raise OsintError(f"{domain} does not exist (NXDOMAIN)") from None
        except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
            raise OsintError(f"DNS query failed: {exc}") from None
        for rr in answer.rrset or []:
            value = rr.to_text()
            in_scope = True
            raw = {"ttl": answer.rrset.ttl}
            if rtype in ("CNAME", "NS"):
                host = rr.target.to_text().rstrip(".")
                value, in_scope = host, _host_in_scope(db, project_id, host)
            elif rtype == "MX":
                host = rr.exchange.to_text().rstrip(".")
                value, in_scope, raw["preference"] = host, _host_in_scope(db, project_id, host), rr.preference
            elif rtype == "TXT":
                value = b"".join(rr.strings).decode(errors="replace")
            results.append({"source": "dns", "query": f"{domain} {rtype}", "result_type": f"dns-{rtype}",
                            "value": value, "raw": raw, "in_scope": in_scope})
    added = db.add_osint_results(project_id, results)
    db.log("osint.dns", domain, project_id=project_id, records=len(results), new=added)
    return added


# --- certificate transparency ----------------------------------------------------------
def fetch_crtsh(domain: str, base_url: str = CRTSH_URL, timeout: float = 60, context=None) -> list[dict]:
    query = urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
    req = urllib.request.Request(f"{base_url}?{query}", headers={"Accept": "application/json",
                                                                  "User-Agent": "NEXORIS-OSINT/1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
            body = resp.read(MAX_CT_BYTES + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise OsintError(f"crt.sh is not reachable: {getattr(exc, 'reason', exc)}") from None
    if len(body) > MAX_CT_BYTES:
        raise OsintError("crt.sh answer too large; narrow the query")
    try:
        data = json.loads(body or b"[]")
    except json.JSONDecodeError:
        raise OsintError("crt.sh returned something other than JSON (it may be overloaded; retry later)") from None
    if not isinstance(data, list):
        raise OsintError("unexpected crt.sh answer")
    return data


def collect_ct(db: Database, project_id: int, domain: str, base_url: str = CRTSH_URL, context=None) -> int:
    domain = _domain_in_scope(db, project_id, domain)
    entries = fetch_crtsh(domain, base_url, context=context)
    results, names = [], set()
    for e in entries:
        for name in str(e.get("name_value", "")).splitlines():
            name = name.strip().lower().rstrip(".")
            if not name or not (name == domain or name.endswith("." + domain)):
                continue
            names.add(name)
        results.append({"source": "crt.sh", "query": domain, "result_type": "certificate",
                        "value": f"crt.sh #{e.get('id')}: {e.get('common_name', '')} — {e.get('issuer_name', '')}"
                                 f" — {e.get('not_before', '')} to {e.get('not_after', '')}",
                        "raw": {k: e.get(k) for k in ("id", "serial_number", "not_before", "not_after", "issuer_name",
                                                      "common_name", "name_value")},
                        "in_scope": True})
    for name in sorted(names):
        probe = name[2:] if name.startswith("*.") else name
        results.append({"source": "crt.sh", "query": domain, "result_type": "hostname", "value": name,
                        "in_scope": _host_in_scope(db, project_id, probe)})
    added = db.add_osint_results(project_id, results)
    db.log("osint.ct", domain, project_id=project_id, certificates=len(entries), hostnames=len(names), new=added)
    return added


# --- subfinder (passive sources) --------------------------------------------------------
def subfinder_command(db: Database, project_id: int, domain: str, which=find_binary) -> tuple[list[str], Path]:
    domain = _domain_in_scope(db, project_id, domain)
    exe = which("subfinder")
    if exe is None:
        raise OsintError("subfinder is not installed; install 'subfinder' from the Tool Manager")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = db.project_folder(project_id, "exports") / f"{stamp}-subfinder-{domain}.jsonl"
    return [exe, "-d", domain, "-silent", "-oJ", "-o", str(out), "-timeout", "30", "-max-time", "10"], out


def import_subfinder(db: Database, project_id: int, domain: str, path: Path) -> int:
    results = []
    for line in Path(path).read_text(errors="replace").splitlines():
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = str(obj.get("host", "")).strip().lower().rstrip(".")
        if host and (host == domain or host.endswith("." + domain)):
            results.append({"source": f"subfinder/{obj.get('source', '?')}", "query": domain, "result_type": "hostname",
                            "value": host, "in_scope": _host_in_scope(db, project_id, host)})
    added = db.add_osint_results(project_id, results)
    if Path(path).stat().st_size:
        db.add_evidence(project_id, path, f"subfinder output for {domain}", kind="export")
    db.log("osint.subfinder", domain, project_id=project_id, hostnames=len(results), new=added)
    return added


def run_subfinder(db: Database, project_id: int, domain: str, timeout: float = 900) -> int:
    argv, out = subfinder_command(db, project_id, domain)
    subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    if not out.is_file():
        return 0
    return import_subfinder(db, project_id, parse_entry(domain).value, out)


# --- results → assets, export ---------------------------------------------------------------
def promote_hostnames(db: Database, project_id: int) -> int:
    """Add in-scope hostnames as project assets (kind domain)."""
    n = 0
    for r in db.osint_results(project_id):
        if r["result_type"] == "hostname" and r["in_scope"] and not r["value"].startswith("*."):
            db.upsert_asset(project_id, "domain", r["value"], notes=f"found by {r['source']}")
            n += 1
    db.log("osint.promote", str(n), project_id=project_id)
    return n


def export_results(db: Database, project_id: int) -> tuple[Path, Path]:
    """Write JSON and CSV exports; both are hashed and recorded as evidence."""
    rows = [dict(r) for r in db.osint_results(project_id)]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder = db.project_folder(project_id, "exports")
    js, cs = folder / f"osint-results-{stamp}.json", folder / f"osint-results-{stamp}.csv"
    project = db.project(project_id)
    js.write_text(json.dumps({"project": project["name"], "project_uuid": project["uuid"], "exported_at": stamp,
                              "results": rows}, indent=2, default=str))
    with open(cs, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["result_type", "value", "source", "query", "in_scope", "collected_at"])
        for r in rows:
            w.writerow([r["result_type"], r["value"], r["source"], r["query"], r["in_scope"], r["collected_at"]])
    for f in (js, cs):
        db.add_evidence(project_id, f, f"OSINT export {f.suffix[1:].upper()}", kind="export")
    return js, cs
