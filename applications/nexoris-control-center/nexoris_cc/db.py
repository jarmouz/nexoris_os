"""SQLite metadata store for projects, assessments, evidence and activity.

Schema changes are applied as numbered migrations; ``PRAGMA user_version`` records
the applied level. The database is per-user (XDG data dir, mode 0600).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from nexoris_cc import paths
from nexoris_cc.scope import Scope, ScopeEntry, parse_entry

PROJECT_KINDS = ("pentest", "redteam", "dfir", "osint")
SEVERITIES = ("info", "low", "medium", "high", "critical")
CUSTODY_ACTIONS = ("acquired", "transferred", "analyzed", "stored", "returned", "destroyed")

MIGRATIONS: list[str] = [
    # 1 — initial schema
    """
    CREATE TABLE projects (
        id               INTEGER PRIMARY KEY,
        uuid             TEXT NOT NULL UNIQUE,
        name             TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
        kind             TEXT NOT NULL CHECK (kind IN ('pentest','redteam','dfir','osint')),
        client           TEXT NOT NULL DEFAULT '',
        description      TEXT NOT NULL DEFAULT '',
        status           TEXT NOT NULL DEFAULT 'planning'
                         CHECK (status IN ('planning','active','reporting','closed','archived')),
        authorization_ref TEXT NOT NULL DEFAULT '',
        authorized_by    TEXT NOT NULL DEFAULT '',
        start_date       TEXT,
        end_date         TEXT,
        created_at       TEXT NOT NULL,
        updated_at       TEXT NOT NULL
    );

    CREATE TABLE scope_entries (
        id          INTEGER PRIMARY KEY,
        project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        kind        TEXT NOT NULL CHECK (kind IN ('ip','cidr','domain','wildcard','url')),
        value       TEXT NOT NULL,
        in_scope    INTEGER NOT NULL DEFAULT 1 CHECK (in_scope IN (0,1)),
        note        TEXT NOT NULL DEFAULT '',
        created_at  TEXT NOT NULL,
        UNIQUE (project_id, kind, value, in_scope)
    );

    CREATE TABLE rules_of_engagement (
        id                INTEGER PRIMARY KEY,
        project_id        INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        document_path     TEXT NOT NULL,
        document_sha256   TEXT NOT NULL,
        valid_from        TEXT NOT NULL,
        valid_to          TEXT NOT NULL,
        emergency_contact TEXT NOT NULL DEFAULT '',
        restrictions      TEXT NOT NULL DEFAULT '',
        created_at        TEXT NOT NULL
    );

    CREATE TABLE assets (
        id          INTEGER PRIMARY KEY,
        project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        kind        TEXT NOT NULL CHECK (kind IN ('host','domain','url','account','cloud','other')),
        value       TEXT NOT NULL,
        hostname    TEXT NOT NULL DEFAULT '',
        os          TEXT NOT NULL DEFAULT '',
        notes       TEXT NOT NULL DEFAULT '',
        first_seen  TEXT NOT NULL,
        last_seen   TEXT NOT NULL,
        UNIQUE (project_id, kind, value)
    );

    CREATE TABLE services (
        id        INTEGER PRIMARY KEY,
        asset_id  INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
        port      INTEGER NOT NULL CHECK (port BETWEEN 0 AND 65535),
        protocol  TEXT NOT NULL CHECK (protocol IN ('tcp','udp','sctp')),
        state     TEXT NOT NULL DEFAULT 'open',
        name      TEXT NOT NULL DEFAULT '',
        product   TEXT NOT NULL DEFAULT '',
        version   TEXT NOT NULL DEFAULT '',
        UNIQUE (asset_id, port, protocol)
    );

    CREATE TABLE scan_runs (
        id           INTEGER PRIMARY KEY,
        project_id   INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        tool_id      TEXT NOT NULL,
        profile      TEXT NOT NULL,
        argv_json    TEXT NOT NULL,
        targets_json TEXT NOT NULL,
        started_at   TEXT NOT NULL,
        finished_at  TEXT,
        exit_code    INTEGER,
        output_path  TEXT,
        output_sha256 TEXT
    );

    CREATE TABLE findings (
        id            INTEGER PRIMARY KEY,
        project_id    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        asset_id      INTEGER REFERENCES assets(id) ON DELETE SET NULL,
        scan_run_id   INTEGER REFERENCES scan_runs(id) ON DELETE SET NULL,
        title         TEXT NOT NULL,
        severity      TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
        cvss_vector   TEXT NOT NULL DEFAULT '',
        cvss_score    REAL CHECK (cvss_score IS NULL OR cvss_score BETWEEN 0 AND 10),
        status        TEXT NOT NULL DEFAULT 'open'
                      CHECK (status IN ('open','confirmed','remediated','accepted','false_positive')),
        description   TEXT NOT NULL DEFAULT '',
        impact        TEXT NOT NULL DEFAULT '',
        remediation   TEXT NOT NULL DEFAULT '',
        references_json TEXT NOT NULL DEFAULT '[]',
        attack_ids_json TEXT NOT NULL DEFAULT '[]',
        created_at    TEXT NOT NULL,
        updated_at    TEXT NOT NULL
    );

    CREATE TABLE evidence (
        id            INTEGER PRIMARY KEY,
        project_id    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        finding_id    INTEGER REFERENCES findings(id) ON DELETE SET NULL,
        label         TEXT NOT NULL,
        path          TEXT NOT NULL,
        sha256        TEXT NOT NULL CHECK (length(sha256) = 64),
        size_bytes    INTEGER NOT NULL,
        description   TEXT NOT NULL DEFAULT '',
        collected_by  TEXT NOT NULL,
        collected_at  TEXT NOT NULL
    );

    -- Chain of custody: every row hashes the previous row of the same evidence item,
    -- so any edit or deletion in the middle of the chain is detectable.
    CREATE TABLE custody_events (
        id           INTEGER PRIMARY KEY,
        evidence_id  INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
        action       TEXT NOT NULL CHECK (action IN ('acquired','transferred','analyzed','stored','returned','destroyed')),
        actor        TEXT NOT NULL,
        location     TEXT NOT NULL DEFAULT '',
        note         TEXT NOT NULL DEFAULT '',
        at           TEXT NOT NULL,
        prev_hash    TEXT NOT NULL,
        entry_hash   TEXT NOT NULL UNIQUE
    );

    CREATE TABLE timeline_events (
        id           INTEGER PRIMARY KEY,
        project_id   INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        ts           TEXT NOT NULL,
        source       TEXT NOT NULL,
        description  TEXT NOT NULL,
        evidence_id  INTEGER REFERENCES evidence(id) ON DELETE SET NULL
    );

    CREATE TABLE campaigns (
        id          INTEGER PRIMARY KEY,
        project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        name        TEXT NOT NULL,
        objective   TEXT NOT NULL DEFAULT '',
        status      TEXT NOT NULL DEFAULT 'planned' CHECK (status IN ('planned','running','completed','aborted')),
        created_at  TEXT NOT NULL
    );

    CREATE TABLE campaign_techniques (
        id           INTEGER PRIMARY KEY,
        campaign_id  INTEGER NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
        attack_id    TEXT NOT NULL CHECK (attack_id GLOB 'T[0-9][0-9][0-9][0-9]*'),
        tactic       TEXT NOT NULL,
        status       TEXT NOT NULL DEFAULT 'planned'
                     CHECK (status IN ('planned','executed','detected','prevented','skipped')),
        notes        TEXT NOT NULL DEFAULT '',
        executed_at  TEXT
    );

    CREATE TABLE osint_results (
        id            INTEGER PRIMARY KEY,
        project_id    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        source        TEXT NOT NULL,
        query         TEXT NOT NULL,
        result_type   TEXT NOT NULL,
        value         TEXT NOT NULL,
        raw_json      TEXT NOT NULL DEFAULT '{}',
        collected_at  TEXT NOT NULL
    );

    CREATE TABLE favorites (
        tool_id   TEXT PRIMARY KEY,
        added_at  TEXT NOT NULL
    );

    CREATE TABLE activity_log (
        id          INTEGER PRIMARY KEY,
        ts          TEXT NOT NULL,
        actor       TEXT NOT NULL,
        action      TEXT NOT NULL,
        target      TEXT NOT NULL DEFAULT '',
        outcome     TEXT NOT NULL DEFAULT 'ok',
        detail_json TEXT NOT NULL DEFAULT '{}',
        project_id  INTEGER REFERENCES projects(id) ON DELETE SET NULL
    );

    CREATE INDEX idx_scope_project ON scope_entries(project_id);
    CREATE INDEX idx_findings_project ON findings(project_id, severity);
    CREATE INDEX idx_evidence_project ON evidence(project_id);
    CREATE INDEX idx_custody_evidence ON custody_events(evidence_id, id);
    CREATE INDEX idx_activity_ts ON activity_log(ts DESC);
    """,
    # 2 — Milestone 4 workspaces
    """
    ALTER TABLE scan_runs ADD COLUMN status TEXT NOT NULL DEFAULT 'finished'
        CHECK (status IN ('running','finished','failed','cancelled'));
    ALTER TABLE scan_runs ADD COLUMN summary TEXT NOT NULL DEFAULT '';
    ALTER TABLE evidence ADD COLUMN kind TEXT NOT NULL DEFAULT 'file'
        CHECK (kind IN ('file','scan-output','screenshot','export','report','analysis','roe'));
    ALTER TABLE evidence ADD COLUMN original_path TEXT NOT NULL DEFAULT '';
    ALTER TABLE evidence ADD COLUMN stored INTEGER NOT NULL DEFAULT 0 CHECK (stored IN (0,1));
    ALTER TABLE findings ADD COLUMN source_ref TEXT NOT NULL DEFAULT '';
    CREATE UNIQUE INDEX idx_findings_source ON findings(project_id, source_ref) WHERE source_ref != '';
    ALTER TABLE campaign_techniques ADD COLUMN technique_name TEXT NOT NULL DEFAULT '';
    ALTER TABLE campaign_techniques ADD COLUMN target TEXT NOT NULL DEFAULT '';
    ALTER TABLE campaign_techniques ADD COLUMN atomic_tests_json TEXT NOT NULL DEFAULT '[]';
    ALTER TABLE campaign_techniques ADD COLUMN source TEXT NOT NULL DEFAULT 'manual';
    CREATE UNIQUE INDEX idx_campaign_technique ON campaign_techniques(campaign_id, attack_id, target);
    ALTER TABLE timeline_events ADD COLUMN kind TEXT NOT NULL DEFAULT '';
    ALTER TABLE timeline_events ADD COLUMN artifact TEXT NOT NULL DEFAULT '';
    CREATE INDEX idx_timeline_project ON timeline_events(project_id, ts);
    ALTER TABLE osint_results ADD COLUMN in_scope INTEGER NOT NULL DEFAULT 1 CHECK (in_scope IN (0,1));
    CREATE UNIQUE INDEX idx_osint_unique ON osint_results(project_id, source, result_type, value);
    CREATE TABLE reports (
        id          INTEGER PRIMARY KEY,
        project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        path        TEXT NOT NULL,
        sha256      TEXT NOT NULL CHECK (length(sha256) = 64),
        created_at  TEXT NOT NULL
    );
    """,
]

GENESIS_HASH = "0" * 64


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path, chunk: int = 1 << 20) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        while block := fh.read(chunk):
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


def _custody_hash(prev_hash: str, evidence_id: int, action: str, actor: str, location: str, note: str, at: str) -> str:
    payload = json.dumps([prev_hash, evidence_id, action, actor, location, note, at], separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class Database:
    def __init__(self, path: Path | str | None = None):
        self.path = Path(path) if path else paths.database_path()
        new = not self.path.exists()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, isolation_level=None)  # explicit transactions
        self._closed = False
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA journal_mode = WAL")
        if new and str(self.path) != ":memory:":
            os.chmod(self.path, 0o600)
        self.migrate()

    # -- infrastructure ---------------------------------------------------
    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self.conn
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        else:
            self.conn.execute("COMMIT")

    @property
    def schema_version(self) -> int:
        return self.conn.execute("PRAGMA user_version").fetchone()[0]

    def migrate(self) -> None:
        current = self.schema_version
        for level, script in enumerate(MIGRATIONS, start=1):
            if level <= current:
                continue
            # executescript() commits implicitly, so the script carries its own transaction.
            self.conn.executescript(f"BEGIN;\n{script}\nPRAGMA user_version = {level};\nCOMMIT;")

    def close(self) -> None:
        self._closed = True
        self.conn.close()

    # -- activity log -----------------------------------------------------
    def log(self, action: str, target: str = "", outcome: str = "ok", project_id: int | None = None, **detail: Any) -> None:
        # The activity log is best-effort telemetry: a deferred UI callback can fire
        # during shutdown, after the database is closed, and that must never crash
        # the application. Writing to a closed connection is silently skipped.
        if getattr(self, "_closed", False):
            return
        actor = os.environ.get("USER") or str(os.getuid())
        try:
            self.conn.execute(
                "INSERT INTO activity_log (ts, actor, action, target, outcome, detail_json, project_id) "
                "VALUES (?,?,?,?,?,?,?)",
                (utcnow(), actor, action, target, outcome, json.dumps(detail, default=str), project_id),
            )
        except sqlite3.ProgrammingError:
            pass   # connection closed between the check and the write

    def recent_activity(self, limit: int = 20) -> list[sqlite3.Row]:
        # A deferred dashboard refresh can fire during shutdown, after close(); the
        # dashboard then simply shows nothing rather than crashing.
        if getattr(self, "_closed", False):
            return []
        try:
            return self.conn.execute("SELECT * FROM activity_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        except sqlite3.ProgrammingError:
            return []

    # -- favorites --------------------------------------------------------
    def favorites(self) -> set[str]:
        return {r[0] for r in self.conn.execute("SELECT tool_id FROM favorites")}

    def set_favorite(self, tool_id: str, favorite: bool) -> None:
        if favorite:
            self.conn.execute("INSERT OR IGNORE INTO favorites (tool_id, added_at) VALUES (?, ?)", (tool_id, utcnow()))
        else:
            self.conn.execute("DELETE FROM favorites WHERE tool_id = ?", (tool_id,))

    # -- projects ---------------------------------------------------------
    def create_project(self, name: str, kind: str, client: str = "", description: str = "",
                       authorization_ref: str = "", authorized_by: str = "",
                       start_date: str | None = None, end_date: str | None = None) -> int:
        if kind not in PROJECT_KINDS:
            raise ValueError(f"unknown project kind {kind!r}")
        name = name.strip()
        if not name:
            raise ValueError("project name is required")
        now = utcnow()
        with self.tx() as c:
            cur = c.execute(
                "INSERT INTO projects (uuid, name, kind, client, description, authorization_ref, authorized_by,"
                " start_date, end_date, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), name, kind, client.strip(), description, authorization_ref.strip(),
                 authorized_by.strip(), start_date, end_date, now, now),
            )
            pid = cur.lastrowid
        self.log("project.create", name, project_id=pid, kind=kind)
        return pid

    def projects(self, kind: str | None = None) -> list[sqlite3.Row]:
        if kind:
            return self.conn.execute("SELECT * FROM projects WHERE kind = ? ORDER BY updated_at DESC", (kind,)).fetchall()
        return self.conn.execute("SELECT * FROM projects ORDER BY updated_at DESC").fetchall()

    def project(self, project_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()

    def set_project_status(self, project_id: int, status: str) -> None:
        self.conn.execute("UPDATE projects SET status = ?, updated_at = ? WHERE id = ?", (status, utcnow(), project_id))
        self.log("project.status", str(project_id), project_id=project_id, status=status)

    def delete_project(self, project_id: int) -> None:
        row = self.project(project_id)
        self.conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
        self.log("project.delete", row["name"] if row else str(project_id))

    # -- scope ------------------------------------------------------------
    def add_scope(self, project_id: int, text: str, in_scope: bool = True, note: str = "", allow_wide: bool = False) -> ScopeEntry:
        entry = parse_entry(text, in_scope=in_scope, note=note, allow_wide=allow_wide)
        self.conn.execute(
            "INSERT OR IGNORE INTO scope_entries (project_id, kind, value, in_scope, note, created_at) VALUES (?,?,?,?,?,?)",
            (project_id, entry.kind, entry.value, int(entry.in_scope), entry.note, utcnow()),
        )
        self.conn.execute("UPDATE projects SET updated_at = ? WHERE id = ?", (utcnow(), project_id))
        self.log("scope.add", entry.value, project_id=project_id, kind=entry.kind, in_scope=entry.in_scope)
        return entry

    def remove_scope(self, scope_id: int) -> None:
        row = self.conn.execute("SELECT project_id, value FROM scope_entries WHERE id = ?", (scope_id,)).fetchone()
        if row:
            self.conn.execute("DELETE FROM scope_entries WHERE id = ?", (scope_id,))
            self.log("scope.remove", row["value"], project_id=row["project_id"])

    def scope_rows(self, project_id: int) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM scope_entries WHERE project_id = ? ORDER BY in_scope DESC, kind, value", (project_id,)
        ).fetchall()

    def scope(self, project_id: int) -> Scope:
        return Scope(ScopeEntry(r["kind"], r["value"], bool(r["in_scope"]), r["note"]) for r in self.scope_rows(project_id))

    # -- findings ---------------------------------------------------------
    def add_finding(self, project_id: int, title: str, severity: str, **fields: Any) -> int:
        if severity not in SEVERITIES:
            raise ValueError(f"unknown severity {severity!r}")
        allowed = {"asset_id", "scan_run_id", "cvss_vector", "cvss_score", "status", "description", "impact",
                   "remediation", "source_ref"}
        extra = {k: v for k, v in fields.items() if k in allowed}
        refs = json.dumps(fields.get("references", []))
        attack = json.dumps(fields.get("attack_ids", []))
        now = utcnow()
        cols = ["project_id", "title", "severity", "references_json", "attack_ids_json", "created_at", "updated_at", *extra]
        vals = [project_id, title, severity, refs, attack, now, now, *extra.values()]
        cur = self.conn.execute(
            f"INSERT INTO findings ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})", vals
        )
        self.log("finding.add", title, project_id=project_id, severity=severity)
        return cur.lastrowid

    def findings(self, project_id: int) -> list[sqlite3.Row]:
        order = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"
        return self.conn.execute(
            f"SELECT * FROM findings WHERE project_id = ? ORDER BY {order}, id", (project_id,)
        ).fetchall()

    # -- evidence & chain of custody -------------------------------------
    def add_evidence(self, project_id: int, file_path: Path, label: str, description: str = "",
                     collected_by: str | None = None, location: str = "", kind: str = "file",
                     store: bool = True, finding_id: int | None = None) -> int:
        """Register an evidence file: hash it and, with ``store``, keep a read-only copy in the project.

        The stored copy is named after its SHA-256 and verified after copying, so the
        record always describes the bytes NEXORIS holds. ``store=False`` hashes the
        file in place (large disk or memory images).
        """
        source = Path(file_path).resolve()
        if not source.is_file():
            raise ValueError(f"not a regular file: {source}")
        digest, size = sha256_file(source)
        path = source
        if store:
            project = self.project(project_id)
            folder = paths.project_dir(project["uuid"], "evidence")
            safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in source.name)[-80:] or "file"
            path = folder / f"{digest[:16]}-{safe}"
            if not path.exists():
                tmp = path.with_name(path.name + ".part")
                shutil.copyfile(source, tmp)
                copied, _ = sha256_file(tmp)
                if copied != digest:
                    tmp.unlink()
                    raise OSError(f"{source} changed while it was copied")
                os.chmod(tmp, 0o400)
                tmp.rename(path)
        actor = collected_by or os.environ.get("USER") or str(os.getuid())
        with self.tx() as c:
            cur = c.execute(
                "INSERT INTO evidence (project_id, finding_id, label, path, sha256, size_bytes, description,"
                " collected_by, collected_at, kind, original_path, stored) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (project_id, finding_id, label, str(path), digest, size, description, actor, utcnow(), kind,
                 str(source), int(store)),
            )
            eid = cur.lastrowid
            note = f"sha256={digest}; source={source}" + ("; stored copy" if store else "; hashed in place")
            self._append_custody(c, eid, "acquired", actor, location, note)
        self.log("evidence.add", label, project_id=project_id, sha256=digest, size=size, kind=kind)
        return eid

    def evidence_items(self, project_id: int) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM evidence WHERE project_id = ? ORDER BY id", (project_id,)).fetchall()

    def evidence_item(self, evidence_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()

    def link_evidence(self, evidence_id: int, finding_id: int | None) -> None:
        self.conn.execute("UPDATE evidence SET finding_id = ? WHERE id = ?", (finding_id, evidence_id))

    def _append_custody(self, c: sqlite3.Connection, evidence_id: int, action: str, actor: str, location: str, note: str) -> None:
        if action not in CUSTODY_ACTIONS:
            raise ValueError(f"unknown custody action {action!r}")
        last = c.execute(
            "SELECT entry_hash FROM custody_events WHERE evidence_id = ? ORDER BY id DESC LIMIT 1", (evidence_id,)
        ).fetchone()
        prev = last[0] if last else GENESIS_HASH
        at = utcnow()
        entry = _custody_hash(prev, evidence_id, action, actor, location, note, at)
        c.execute(
            "INSERT INTO custody_events (evidence_id, action, actor, location, note, at, prev_hash, entry_hash)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (evidence_id, action, actor, location, note, at, prev, entry),
        )

    def add_custody_event(self, evidence_id: int, action: str, actor: str, location: str = "", note: str = "") -> None:
        with self.tx() as c:
            self._append_custody(c, evidence_id, action, actor, location, note)

    def custody_chain(self, evidence_id: int) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM custody_events WHERE evidence_id = ? ORDER BY id", (evidence_id,)
        ).fetchall()

    def verify_custody_chain(self, evidence_id: int) -> tuple[bool, str]:
        prev = GENESIS_HASH
        for row in self.custody_chain(evidence_id):
            if row["prev_hash"] != prev:
                return False, f"event {row['id']}: broken link to previous entry"
            expected = _custody_hash(prev, evidence_id, row["action"], row["actor"], row["location"], row["note"], row["at"])
            if expected != row["entry_hash"]:
                return False, f"event {row['id']}: content does not match its hash"
            prev = row["entry_hash"]
        return True, "chain intact"

    def verify_evidence_file(self, evidence_id: int) -> tuple[bool, str]:
        row = self.conn.execute("SELECT path, sha256 FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
        if row is None:
            return False, "no such evidence"
        try:
            digest, _ = sha256_file(Path(row["path"]))
        except OSError as exc:
            return False, f"cannot read file: {exc.strerror}"
        if digest != row["sha256"]:
            return False, f"hash mismatch: recorded {row['sha256'][:16]}…, now {digest[:16]}…"
        return True, "hash matches"

    # -- projects (Milestone 4) ---------------------------------------------
    PROJECT_FIELDS = ("name", "client", "description", "authorization_ref", "authorized_by", "start_date", "end_date")

    def update_project(self, project_id: int, **fields: Any) -> None:
        values = {k: v for k, v in fields.items() if k in self.PROJECT_FIELDS}
        if not values:
            return
        if "name" in values and not str(values["name"]).strip():
            raise ValueError("project name is required")
        sets = ", ".join(f"{k} = ?" for k in values)
        self.conn.execute(f"UPDATE projects SET {sets}, updated_at = ? WHERE id = ?",
                          (*values.values(), utcnow(), project_id))
        self.log("project.update", str(project_id), project_id=project_id, fields=sorted(values))

    def project_folder(self, project_id: int, area: str | None = None) -> Path:
        return paths.project_dir(self.project(project_id)["uuid"], area)

    # -- assets and services -------------------------------------------------
    def upsert_asset(self, project_id: int, kind: str, value: str, hostname: str = "", os_name: str = "",
                     notes: str = "") -> int:
        now = utcnow()
        row = self.conn.execute("SELECT id, hostname, os, notes FROM assets WHERE project_id = ? AND kind = ? AND value = ?",
                                (project_id, kind, value)).fetchone()
        if row:
            self.conn.execute(
                "UPDATE assets SET hostname = ?, os = ?, notes = ?, last_seen = ? WHERE id = ?",
                (hostname or row["hostname"], os_name or row["os"], notes or row["notes"], now, row["id"]))
            return row["id"]
        cur = self.conn.execute(
            "INSERT INTO assets (project_id, kind, value, hostname, os, notes, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?)",
            (project_id, kind, value, hostname, os_name, notes, now, now))
        return cur.lastrowid

    def upsert_service(self, asset_id: int, port: int, protocol: str, state: str = "open", name: str = "",
                       product: str = "", version: str = "") -> None:
        self.conn.execute(
            "INSERT INTO services (asset_id, port, protocol, state, name, product, version) VALUES (?,?,?,?,?,?,?)"
            " ON CONFLICT (asset_id, port, protocol) DO UPDATE SET state = excluded.state,"
            " name = CASE WHEN excluded.name != '' THEN excluded.name ELSE services.name END,"
            " product = CASE WHEN excluded.product != '' THEN excluded.product ELSE services.product END,"
            " version = CASE WHEN excluded.version != '' THEN excluded.version ELSE services.version END",
            (asset_id, port, protocol, state, name, product, version))

    def assets(self, project_id: int) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT a.*, (SELECT COUNT(*) FROM services s WHERE s.asset_id = a.id AND s.state = 'open') AS open_ports"
            " FROM assets a WHERE project_id = ? ORDER BY kind, value", (project_id,)).fetchall()

    def services(self, asset_id: int) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM services WHERE asset_id = ? ORDER BY protocol, port", (asset_id,)).fetchall()

    def asset_by_value(self, project_id: int, value: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM assets WHERE project_id = ? AND (value = ? OR hostname = ?) ORDER BY id LIMIT 1",
                                 (project_id, value, value)).fetchone()

    # -- scan runs ---------------------------------------------------------
    def start_scan_run(self, project_id: int, tool_id: str, profile: str, argv: list[str], targets: list[str],
                       output_path: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO scan_runs (project_id, tool_id, profile, argv_json, targets_json, started_at, output_path, status)"
            " VALUES (?,?,?,?,?,?,?, 'running')",
            (project_id, tool_id, profile, json.dumps(argv), json.dumps(targets), utcnow(), output_path))
        self.log("scan.start", profile, project_id=project_id, targets=targets, argv=argv)
        return cur.lastrowid

    def finish_scan_run(self, run_id: int, exit_code: int | None, status: str, summary: str = "") -> None:
        row = self.conn.execute("SELECT * FROM scan_runs WHERE id = ?", (run_id,)).fetchone()
        digest = None
        if row["output_path"] and Path(row["output_path"]).is_file():
            digest, _ = sha256_file(Path(row["output_path"]))
        self.conn.execute(
            "UPDATE scan_runs SET finished_at = ?, exit_code = ?, status = ?, summary = ?, output_sha256 = ? WHERE id = ?",
            (utcnow(), exit_code, status, summary, digest, run_id))
        self.log("scan.finish", row["profile"], outcome="ok" if status == "finished" else status,
                 project_id=row["project_id"], exit_code=exit_code, summary=summary, sha256=digest)

    def scan_runs(self, project_id: int) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM scan_runs WHERE project_id = ? ORDER BY id DESC", (project_id,)).fetchall()

    def scan_run(self, run_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM scan_runs WHERE id = ?", (run_id,)).fetchone()

    # -- findings (Milestone 4) ----------------------------------------------
    FINDING_FIELDS = ("title", "severity", "asset_id", "cvss_vector", "cvss_score", "status", "description", "impact",
                      "remediation")
    FINDING_STATUSES = ("open", "confirmed", "remediated", "accepted", "false_positive")

    def finding(self, finding_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()

    def finding_by_source(self, project_id: int, source_ref: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM findings WHERE project_id = ? AND source_ref = ?",
                                 (project_id, source_ref)).fetchone()

    def update_finding(self, finding_id: int, references: list[str] | None = None,
                       attack_ids: list[str] | None = None, **fields: Any) -> None:
        values = {k: v for k, v in fields.items() if k in self.FINDING_FIELDS}
        if "severity" in values and values["severity"] not in SEVERITIES:
            raise ValueError(f"unknown severity {values['severity']!r}")
        if "status" in values and values["status"] not in self.FINDING_STATUSES:
            raise ValueError(f"unknown status {values['status']!r}")
        if references is not None:
            values["references_json"] = json.dumps(references)
        if attack_ids is not None:
            values["attack_ids_json"] = json.dumps(attack_ids)
        if not values:
            return
        sets = ", ".join(f"{k} = ?" for k in values)
        self.conn.execute(f"UPDATE findings SET {sets}, updated_at = ? WHERE id = ?", (*values.values(), utcnow(), finding_id))
        row = self.finding(finding_id)
        self.log("finding.update", row["title"], project_id=row["project_id"], fields=sorted(values))

    def delete_finding(self, finding_id: int) -> None:
        row = self.finding(finding_id)
        if row:
            self.conn.execute("DELETE FROM findings WHERE id = ?", (finding_id,))
            self.log("finding.delete", row["title"], project_id=row["project_id"])

    # -- rules of engagement -------------------------------------------------
    def add_roe(self, project_id: int, document: Path, valid_from: str, valid_to: str,
                emergency_contact: str = "", restrictions: str = "") -> int:
        if valid_to < valid_from:
            raise ValueError("the RoE ends before it starts")
        eid = self.add_evidence(project_id, document, "Rules of Engagement", kind="roe")
        ev = self.evidence_item(eid)
        cur = self.conn.execute(
            "INSERT INTO rules_of_engagement (project_id, document_path, document_sha256, valid_from, valid_to,"
            " emergency_contact, restrictions, created_at) VALUES (?,?,?,?,?,?,?,?)",
            (project_id, ev["path"], ev["sha256"], valid_from, valid_to, emergency_contact, restrictions, utcnow()))
        self.log("roe.add", Path(document).name, project_id=project_id, valid_from=valid_from, valid_to=valid_to,
                 sha256=ev["sha256"])
        return cur.lastrowid

    def roe_documents(self, project_id: int) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM rules_of_engagement WHERE project_id = ? ORDER BY id DESC",
                                 (project_id,)).fetchall()

    def active_roe(self, project_id: int, day: str | None = None) -> sqlite3.Row | None:
        day = day or datetime.now(timezone.utc).date().isoformat()
        return self.conn.execute(
            "SELECT * FROM rules_of_engagement WHERE project_id = ? AND valid_from <= ? AND valid_to >= ?"
            " ORDER BY id DESC LIMIT 1", (project_id, day, day)).fetchone()

    # -- campaigns -----------------------------------------------------------
    CAMPAIGN_STATUSES = ("planned", "running", "completed", "aborted")
    TECHNIQUE_STATUSES = ("planned", "executed", "detected", "prevented", "skipped")

    def create_campaign(self, project_id: int, name: str, objective: str = "") -> int:
        if not name.strip():
            raise ValueError("campaign name is required")
        cur = self.conn.execute("INSERT INTO campaigns (project_id, name, objective, created_at) VALUES (?,?,?,?)",
                                (project_id, name.strip(), objective, utcnow()))
        self.log("campaign.create", name, project_id=project_id)
        return cur.lastrowid

    def campaigns(self, project_id: int) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM campaigns WHERE project_id = ? ORDER BY id", (project_id,)).fetchall()

    def campaign(self, campaign_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM campaigns WHERE id = ?", (campaign_id,)).fetchone()

    def set_campaign_status(self, campaign_id: int, status: str) -> None:
        if status not in self.CAMPAIGN_STATUSES:
            raise ValueError(f"unknown campaign status {status!r}")
        self.conn.execute("UPDATE campaigns SET status = ? WHERE id = ?", (status, campaign_id))
        c = self.campaign(campaign_id)
        self.log("campaign.status", c["name"], project_id=c["project_id"], status=status)

    def add_technique(self, campaign_id: int, attack_id: str, tactic: str, technique_name: str = "",
                      target: str = "", source: str = "manual", status: str = "planned",
                      notes: str = "", executed_at: str | None = None) -> int | None:
        if status not in self.TECHNIQUE_STATUSES:
            raise ValueError(f"unknown technique status {status!r}")
        cur = self.conn.execute(
            "INSERT OR IGNORE INTO campaign_techniques (campaign_id, attack_id, tactic, technique_name, target, source,"
            " status, notes, executed_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (campaign_id, attack_id, tactic, technique_name, target, source, status, notes, executed_at))
        if cur.rowcount:
            c = self.campaign(campaign_id)
            self.log("campaign.technique.add", attack_id, project_id=c["project_id"], campaign=c["name"], source=source)
            return cur.lastrowid
        return None

    def update_technique(self, technique_row_id: int, status: str | None = None, notes: str | None = None,
                         atomic_tests: list[str] | None = None) -> None:
        row = self.conn.execute("SELECT * FROM campaign_techniques WHERE id = ?", (technique_row_id,)).fetchone()
        if status is not None:
            if status not in self.TECHNIQUE_STATUSES:
                raise ValueError(f"unknown technique status {status!r}")
            executed = row["executed_at"] or (utcnow() if status in ("executed", "detected", "prevented") else None)
            self.conn.execute("UPDATE campaign_techniques SET status = ?, executed_at = ? WHERE id = ?",
                              (status, executed, technique_row_id))
        if notes is not None:
            self.conn.execute("UPDATE campaign_techniques SET notes = ? WHERE id = ?", (notes, technique_row_id))
        if atomic_tests is not None:
            self.conn.execute("UPDATE campaign_techniques SET atomic_tests_json = ? WHERE id = ?",
                              (json.dumps(atomic_tests), technique_row_id))
        c = self.campaign(row["campaign_id"])
        self.log("campaign.technique.update", row["attack_id"], project_id=c["project_id"], status=status)

    def remove_technique(self, technique_row_id: int) -> None:
        self.conn.execute("DELETE FROM campaign_techniques WHERE id = ?", (technique_row_id,))

    def techniques(self, campaign_id: int) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM campaign_techniques WHERE campaign_id = ? ORDER BY tactic, attack_id",
                                 (campaign_id,)).fetchall()

    # -- timeline ------------------------------------------------------------
    def add_timeline_events(self, project_id: int, events: list[dict], evidence_id: int | None = None) -> int:
        with self.tx() as c:
            c.executemany(
                "INSERT INTO timeline_events (project_id, ts, source, description, evidence_id, kind, artifact)"
                " VALUES (?,?,?,?,?,?,?)",
                [(project_id, e["ts"], e.get("source", ""), e.get("description", ""), evidence_id,
                  e.get("kind", ""), e.get("artifact", "")) for e in events])
        self.log("timeline.add", str(len(events)), project_id=project_id, evidence_id=evidence_id)
        return len(events)

    def timeline(self, project_id: int, search: str = "", limit: int = 5000) -> list[sqlite3.Row]:
        if search:
            like = f"%{search}%"
            return self.conn.execute(
                "SELECT * FROM timeline_events WHERE project_id = ? AND (description LIKE ? OR artifact LIKE ? OR source LIKE ?)"
                " ORDER BY ts, id LIMIT ?", (project_id, like, like, like, limit)).fetchall()
        return self.conn.execute("SELECT * FROM timeline_events WHERE project_id = ? ORDER BY ts, id LIMIT ?",
                                 (project_id, limit)).fetchall()

    def timeline_count(self, project_id: int) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM timeline_events WHERE project_id = ?", (project_id,)).fetchone()[0]

    # -- OSINT -----------------------------------------------------------------
    def add_osint_results(self, project_id: int, results: list[dict]) -> int:
        """Store collector results; duplicates (same source, type, value) are kept once. Returns rows added."""
        now = utcnow()
        added = 0
        with self.tx() as c:
            for r in results:
                cur = c.execute(
                    "INSERT OR IGNORE INTO osint_results (project_id, source, query, result_type, value, raw_json,"
                    " collected_at, in_scope) VALUES (?,?,?,?,?,?,?,?)",
                    (project_id, r["source"], r["query"], r["result_type"], r["value"],
                     json.dumps(r.get("raw", {}), default=str), now, int(r.get("in_scope", True))))
                added += cur.rowcount
        return added

    def osint_results(self, project_id: int) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM osint_results WHERE project_id = ? ORDER BY result_type, value",
                                 (project_id,)).fetchall()

    # -- reports ---------------------------------------------------------------
    def add_report(self, project_id: int, path: Path) -> int:
        digest, _ = sha256_file(path)
        cur = self.conn.execute("INSERT INTO reports (project_id, path, sha256, created_at) VALUES (?,?,?,?)",
                                (project_id, str(path), digest, utcnow()))
        self.log("report.generate", Path(path).name, project_id=project_id, sha256=digest)
        return cur.lastrowid

    def reports(self, project_id: int) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM reports WHERE project_id = ? ORDER BY id DESC", (project_id,)).fetchall()

    def activity(self, project_id: int, limit: int = 500) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM activity_log WHERE project_id = ? ORDER BY id LIMIT ?",
                                 (project_id, limit)).fetchall()
