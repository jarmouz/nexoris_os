"""Red Team support: MITRE ATT&CK knowledge base, campaign planning, Atomic Red Team and Caldera.

Nothing here executes attack techniques. The Control Center plans them, reads
Atomic Red Team test definitions, exports an execution plan for the operator to
run on the authorised lab host, and imports what MITRE Caldera reports it ran.
Exports and Caldera imports need Rules of Engagement valid today.
"""

from __future__ import annotations

import ipaddress
import json
import os
import ssl
import urllib.request
from dataclasses import dataclass
from datetime import date, datetime, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from nexoris_cc import paths
from nexoris_cc.db import Database

KB_FILE = "attack/enterprise-attack.json"


class RedTeamError(ValueError):
    pass


# --- ATT&CK knowledge base -----------------------------------------------------
@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    full_name: str
    tactics: tuple[str, ...]
    platforms: tuple[str, ...]
    description: str
    url: str
    mitigations: tuple[str, ...]


class AttackKB:
    def __init__(self, data: dict):
        self.version = data["version"]
        self.notice = data["notice"]
        self.tactics = data["tactics"]                     # matrix order
        self.tactic_names = {t["shortname"]: t["name"] for t in self.tactics}
        self.techniques: dict[str, Technique] = {}
        for t in data["techniques"]:
            self.techniques[t["id"]] = Technique(
                t["id"], t["name"], t.get("full_name", t["name"]), tuple(t["tactics"]), tuple(t["platforms"]),
                t["description"], t["url"], tuple(t.get("mitigations", [])))

    def get(self, attack_id: str) -> Technique | None:
        return self.techniques.get(attack_id.strip().upper())

    def search(self, text: str, tactic: str | None = None, limit: int = 200) -> list[Technique]:
        needle = text.strip().lower()
        out = []
        for t in self.techniques.values():
            if tactic and tactic not in t.tactics:
                continue
            if not needle or needle in t.id.lower() or needle in t.full_name.lower():
                out.append(t)
                if len(out) >= limit:
                    break
        return out


@lru_cache(maxsize=1)
def knowledge_base() -> AttackKB:
    return AttackKB(json.loads(paths.app_data(KB_FILE).read_text()))


def add_planned_technique(db: Database, campaign_id: int, attack_id: str, target: str = "",
                          tactic: str | None = None) -> int | None:
    """Plan a technique; the target (if any) must be in the engagement scope."""
    kb = knowledge_base()
    tech = kb.get(attack_id)
    if tech is None:
        raise RedTeamError(f"{attack_id} is not an ATT&CK Enterprise {kb.version} technique")
    campaign = db.campaign(campaign_id)
    if target:
        allowed, reason = db.scope(campaign["project_id"]).check(target)
        if not allowed:
            raise RedTeamError(f"{target}: {reason}")
    tactic = tactic or tech.tactics[0]
    if tactic not in tech.tactics:
        raise RedTeamError(f"{tech.id} is not part of the {tactic} tactic")
    return db.add_technique(campaign_id, tech.id, tactic, tech.full_name, target=target)


def navigator_layer(db: Database, campaign_id: int) -> dict:
    """ATT&CK Navigator layer (format 4.5) colouring the campaign's techniques by outcome."""
    kb = knowledge_base()
    campaign = db.campaign(campaign_id)
    colors = {"planned": "#8ec5ff", "executed": "#ff6b6b", "detected": "#ffd166", "prevented": "#06d6a0",
              "skipped": "#c0c0c0"}
    techniques = []
    for t in db.techniques(campaign_id):
        techniques.append({"techniqueID": t["attack_id"], "tactic": t["tactic"], "color": colors[t["status"]],
                           "comment": f"{t['status']}" + (f" on {t['target']}" if t["target"] else "")
                           + (f": {t['notes']}" if t["notes"] else ""), "enabled": True})
    return {
        "name": f"NEXORIS — {campaign['name']}", "versions": {"attack": kb.version.split(".")[0], "navigator": "5.1.0",
                                                            "layer": "4.5"},
        "domain": "enterprise-attack", "description": campaign["objective"],
        "techniques": techniques,
        "legendItems": [{"label": k, "color": v} for k, v in colors.items()],
        "showTacticRowBackground": True, "selectSubtechniquesWithParent": False,
    }


# --- Rules of Engagement gate --------------------------------------------------
def require_roe(db: Database, project_id: int, today: date | None = None):
    today = today or datetime.now(timezone.utc).date()
    roe = db.active_roe(project_id, today.isoformat())
    if roe is None:
        raise RedTeamError("no Rules of Engagement valid today are recorded for this engagement")
    return roe


# --- Atomic Red Team -----------------------------------------------------------
@dataclass(frozen=True)
class AtomicTest:
    technique: str
    number: int                 # 1-based, as Invoke-AtomicTest -TestNumbers counts
    name: str
    guid: str
    description: str
    platforms: tuple[str, ...]
    executor: str
    elevation_required: bool
    command: str
    cleanup: str


def atomics_dir() -> Path | None:
    """The Atomic Red Team checkout installed from the Tool Manager (git method), if present."""
    override = os.environ.get("NEXORIS_ATOMICS_DIR")
    candidate = Path(override) if override else paths.user_tools_dir() / "atomic-red-team" / "atomics"
    return candidate if candidate.is_dir() else None


def atomic_tests(attack_id: str, base: Path | None = None) -> list[AtomicTest]:
    base = base or atomics_dir()
    if base is None:
        return []
    tid = attack_id.strip().upper()
    if not tid.startswith("T") or not tid[1:].replace(".", "").isdigit():
        raise RedTeamError(f"not a technique ID: {attack_id!r}")
    f = base / tid / f"{tid}.yaml"
    if not f.is_file():
        return []
    data = yaml.safe_load(f.read_text())
    tests = []
    for n, t in enumerate(data.get("atomic_tests") or [], 1):
        ex = t.get("executor") or {}
        tests.append(AtomicTest(tid, n, t.get("name", ""), t.get("auto_generated_guid", ""),
                                (t.get("description") or "").strip(), tuple(t.get("supported_platforms") or []),
                                ex.get("name", ""), bool(ex.get("elevation_required", False)),
                                (ex.get("command") or ex.get("steps") or "").strip(),
                                (ex.get("cleanup_command") or "").strip()))
    return tests


def export_atomic_plan(db: Database, campaign_id: int, today: date | None = None, base: Path | None = None) -> Path:
    """Write an Invoke-AtomicRedTeam script for the operator: prerequisites, tests, cleanup.

    Only tests selected on each technique (stored GUIDs) are included. The script is
    recorded as project evidence; NEXORIS never runs it.
    """
    campaign = db.campaign(campaign_id)
    pid = campaign["project_id"]
    roe = require_roe(db, pid, today)
    project = db.project(pid)
    selected = []
    for t in db.techniques(campaign_id):
        guids = json.loads(t["atomic_tests_json"] or "[]")
        if not guids:
            continue
        known = {a.guid: a for a in atomic_tests(t["attack_id"], base)}
        for g in guids:
            if g not in known:
                raise RedTeamError(f"{t['attack_id']}: atomic test {g} is not in the installed Atomic Red Team")
            selected.append((t, known[g]))
    if not selected:
        raise RedTeamError("no atomic tests are selected in this campaign")
    lines = [
        "# NEXORIS OS — Atomic Red Team execution plan",
        f"# Project: {project['name']}  ({project['uuid']})",
        f"# Campaign: {campaign['name']}",
        f"# Authorisation: {project['authorization_ref']} by {project['authorized_by']}",
        f"# Rules of Engagement valid {roe['valid_from']} to {roe['valid_to']}; document sha256 {roe['document_sha256']}",
        f"# Emergency contact: {roe['emergency_contact']}",
        "#",
        "# Run only on the authorised target host named for each test, with Invoke-AtomicRedTeam",
        "# (https://github.com/redcanaryco/invoke-atomicredteam) installed. Record each outcome",
        "# (executed / detected / prevented) in the NEXORIS campaign afterwards.",
        "",
        "$ErrorActionPreference = 'Stop'",
        "Import-Module invoke-atomicredteam",
        "",
    ]
    for t, a in selected:
        target = t["target"] or "(target not set)"
        lines += [f"# {a.technique} test {a.number}: {a.name}  [{', '.join(a.platforms)}; executor {a.executor}"
                  f"{'; needs elevation' if a.elevation_required else ''}]",
                  f"# Target: {target}",
                  f"Invoke-AtomicTest {a.technique} -TestGuids {a.guid} -GetPrereqs",
                  f"Invoke-AtomicTest {a.technique} -TestGuids {a.guid}",
                  f"Invoke-AtomicTest {a.technique} -TestGuids {a.guid} -Cleanup", ""]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = db.project_folder(pid, "exports") / f"atomic-plan-campaign{campaign_id}-{stamp}.ps1"
    out.write_text("\n".join(lines))
    db.add_evidence(pid, out, f"Atomic Red Team plan — {campaign['name']}", kind="export")
    db.log("redteam.atomic_plan", out.name, project_id=pid, campaign=campaign["name"], tests=len(selected))
    return out


# --- MITRE Caldera ----------------------------------------------------------------
@dataclass
class CalderaSettings:
    url: str
    api_key: str


def caldera_settings_path() -> Path:
    return paths.config_dir() / "caldera.json"


def load_caldera_settings() -> CalderaSettings | None:
    f = caldera_settings_path()
    if not f.is_file():
        return None
    data = json.loads(f.read_text())
    return CalderaSettings(data.get("url", ""), data.get("api_key", ""))


def save_caldera_settings(settings: CalderaSettings) -> None:
    f = caldera_settings_path()
    tmp = f.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"url": settings.url, "api_key": settings.api_key}, fh)
    os.replace(tmp, f)


def check_caldera_url(url: str, scope=None) -> str:
    """Caldera must be on this machine (http allowed) or an in-scope lab host over https."""
    parts = urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise RedTeamError("the Caldera URL must be http(s)://host[:port]")
    host = parts.hostname
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if not loopback:
        if parts.scheme != "https":
            raise RedTeamError("a Caldera server on another host must use https")
        if scope is None or not scope.is_allowed(host):
            raise RedTeamError(f"{host} is not in this engagement's scope")
    return f"{parts.scheme}://{parts.netloc}"


class CalderaClient:
    """Minimal client for the Caldera REST API v2 (read-only use)."""

    def __init__(self, base_url: str, api_key: str, timeout: float = 20, context: ssl.SSLContext | None = None):
        self.base = base_url.rstrip("/")
        self.key = api_key
        self.timeout = timeout
        self.context = context

    def _get(self, path: str):
        req = urllib.request.Request(self.base + path, headers={"KEY": self.key, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.context) as resp:
                body = resp.read(50 * 2**20)
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise RedTeamError("Caldera refused the API key") from None
            raise RedTeamError(f"Caldera answered HTTP {exc.code} for {path}") from None
        except (urllib.error.URLError, OSError) as exc:
            raise RedTeamError(f"cannot reach Caldera: {getattr(exc, 'reason', exc)}") from None
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            raise RedTeamError(f"Caldera returned something other than JSON for {path}") from None

    def health(self) -> dict:
        return self._get("/api/v2/health")

    def operations(self) -> list[dict]:
        return self._get("/api/v2/operations")

    def links(self, operation_id: str) -> list[dict]:
        if not all(c.isalnum() or c == "-" for c in operation_id):
            raise RedTeamError("invalid operation id")
        return self._get(f"/api/v2/operations/{operation_id}/links")


def import_caldera_operation(db: Database, campaign_id: int, client: CalderaClient, operation_id: str,
                             today: date | None = None) -> tuple[int, int]:
    """Record the ATT&CK techniques a Caldera operation ran. Returns (added, skipped_out_of_scope)."""
    campaign = db.campaign(campaign_id)
    pid = campaign["project_id"]
    require_roe(db, pid, today)
    scope = db.scope(pid)
    kb = knowledge_base()
    added = skipped = 0
    for link in client.links(operation_id):
        ability = link.get("ability") or {}
        tid = (ability.get("technique_id") or "").upper()
        host = link.get("host") or ""
        if not tid or kb.get(tid) is None:
            continue
        if host and not scope.is_allowed(host):
            skipped += 1
            continue
        tech = kb.get(tid)
        tactic = ability.get("tactic") or tech.tactics[0]
        if tactic not in tech.tactics:
            tactic = tech.tactics[0]
        code = link.get("status")
        status = "executed" if code == 0 else "skipped"
        note = f"Caldera operation {operation_id}, ability {ability.get('name', '')!s}".strip()
        if code != 0:
            note += f" (link status {code})"
        if db.add_technique(campaign_id, tid, tactic, tech.full_name, target=host, source="caldera", status=status,
                            notes=note, executed_at=link.get("finish") or None):
            added += 1
    db.log("redteam.caldera_import", operation_id, project_id=pid, campaign=campaign["name"], added=added,
           out_of_scope=skipped)
    return added, skipped
