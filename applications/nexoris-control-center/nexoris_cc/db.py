"""SQLite metadata store for projects, assessments, evidence and activity.

Schema changes are applied as numbered migrations; ``PRAGMA user_version`` records
the applied level. The database is per-user (XDG data dir, mode 0600).
"""

from __future__ import annotations

import hashlib
import json
import os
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
        self.conn.close()

    # -- activity log -----------------------------------------------------
    def log(self, action: str, target: str = "", outcome: str = "ok", project_id: int | None = None, **detail: Any) -> None:
        actor = os.environ.get("USER") or str(os.getuid())
        self.conn.execute(
            "INSERT INTO activity_log (ts, actor, action, target, outcome, detail_json, project_id) VALUES (?,?,?,?,?,?,?)",
            (utcnow(), actor, action, target, outcome, json.dumps(detail, default=str), project_id),
        )

    def recent_activity(self, limit: int = 20) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM activity_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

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
        allowed = {"asset_id", "scan_run_id", "cvss_vector", "cvss_score", "status", "description", "impact", "remediation"}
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
                     collected_by: str | None = None, location: str = "") -> int:
        file_path = Path(file_path).resolve()
        digest, size = sha256_file(file_path)
        actor = collected_by or os.environ.get("USER") or str(os.getuid())
        with self.tx() as c:
            cur = c.execute(
                "INSERT INTO evidence (project_id, label, path, sha256, size_bytes, description, collected_by, collected_at)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (project_id, label, str(file_path), digest, size, description, actor, utcnow()),
            )
            eid = cur.lastrowid
            self._append_custody(c, eid, "acquired", actor, location, f"sha256={digest}")
        self.log("evidence.add", label, project_id=project_id, sha256=digest, size=size)
        return eid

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
