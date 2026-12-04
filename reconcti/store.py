"""Local SQLite history of runs and findings, used for watch-mode diffs and the web UI.

Everything stays on the user's machine (~/.reconcti by default, override with
RECONCTI_HOME). Snippets are stored with highly sensitive values masked.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from typing import Any, Dict, Iterable, List, Optional


def home_dir() -> str:
    d = os.path.expanduser(os.environ.get("RECONCTI_HOME", "~/.reconcti"))
    os.makedirs(d, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile TEXT NOT NULL,
    owner TEXT,
    started REAL,
    finished REAL,
    status TEXT,
    stats TEXT,
    mosaic TEXT,
    attack TEXT,
    log TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    attr_id TEXT, kind TEXT, url TEXT, host TEXT,
    categories TEXT, genre TEXT,
    verdict TEXT, severity INTEGER, confidence REAL,
    rule TEXT, variant TEXT, snippet TEXT,
    techniques TEXT, reasons TEXT, actions TEXT, associated TEXT, ai TEXT,
    is_new INTEGER DEFAULT 0,
    reviewed TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_fp ON findings(fingerprint);
CREATE TABLE IF NOT EXISTS task_state (
    profile TEXT NOT NULL,
    task_key TEXT NOT NULL,
    state TEXT NOT NULL,          -- done | snoozed | allowed | forbidden | not_you
    until REAL,                   -- for snoozed
    updated REAL,
    PRIMARY KEY (profile, task_key)
);
CREATE TABLE IF NOT EXISTS cases (           -- Recon investigations (targets other than you)
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT,
    targets TEXT,
    started REAL,
    finished REAL,
    status TEXT,
    stats TEXT,
    log TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    url TEXT, host TEXT, title TEXT, category TEXT,
    fetched REAL, sha256 TEXT, last_modified TEXT, status INTEGER, content_type TEXT,
    matched TEXT,                 -- JSON: [{target, kind, value, text, count, excerpts}]
    n_targets INTEGER, relevance REAL, source TEXT,
    snapshot TEXT                 -- the text read from the page, kept as evidence
);
CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id);
"""

JSON_COLS = ("categories", "techniques", "reasons", "actions", "associated", "ai")


def fingerprint(attr_id: str, url: str) -> str:
    u = url.split("#", 1)[0].rstrip("/").lower()
    return hashlib.sha256(f"{attr_id}|{u}".encode()).hexdigest()[:24]


class Store:
    def __init__(self, path: Optional[str] = None):
        self.path = path or os.path.join(home_dir(), "reconcti.db")
        self._lock = threading.Lock()
        with self._conn() as c:
            c.executescript(SCHEMA)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=30)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys = ON")
        return c

    # ------------------------------------------------------------ runs
    def start_run(self, profile: str, owner: str) -> int:
        with self._lock, self._conn() as c:
            cur = c.execute("INSERT INTO runs(profile, owner, started, status) VALUES (?,?,?,?)",
                            (profile, owner, time.time(), "running"))
            return int(cur.lastrowid)

    def append_log(self, run_id: int, line: str) -> None:
        with self._lock, self._conn() as c:
            c.execute("UPDATE runs SET log = COALESCE(log,'') || ? WHERE id=?", (line + "\n", run_id))

    def finish_run(self, run_id: int, status: str, stats: Dict[str, Any],
                   mosaic: Dict[str, Any], attack: str) -> None:
        with self._lock, self._conn() as c:
            c.execute("UPDATE runs SET finished=?, status=?, stats=?, mosaic=?, attack=? WHERE id=?",
                      (time.time(), status, json.dumps(stats), json.dumps(mosaic), attack, run_id))

    def run(self, run_id: int) -> Optional[Dict[str, Any]]:
        with self._conn() as c:
            r = c.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        return _run_dict(r) if r else None

    def runs(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [_run_dict(r) for r in rows]

    def previous_run(self, run_id: int, profile: str) -> Optional[int]:
        with self._conn() as c:
            r = c.execute("SELECT id FROM runs WHERE profile=? AND id<? AND status='done' ORDER BY id DESC LIMIT 1",
                          (profile, run_id)).fetchone()
        return int(r["id"]) if r else None

    def delete_run(self, run_id: int) -> None:
        with self._lock, self._conn() as c:
            c.execute("DELETE FROM findings WHERE run_id=?", (run_id,))
            c.execute("DELETE FROM runs WHERE id=?", (run_id,))

    # ------------------------------------------------------------ findings
    def known_fingerprints(self, profile: str, before_run: int) -> set:
        with self._conn() as c:
            rows = c.execute(
                "SELECT DISTINCT f.fingerprint FROM findings f JOIN runs r ON r.id=f.run_id "
                "WHERE r.profile=? AND r.id<? AND r.status='done'", (profile, before_run)).fetchall()
        return {r["fingerprint"] for r in rows}

    def add_findings(self, run_id: int, findings: Iterable[Dict[str, Any]]) -> None:
        cols = ["run_id", "fingerprint", "attr_id", "kind", "url", "host", "categories", "genre", "verdict",
                "severity", "confidence", "rule", "variant", "snippet", "techniques", "reasons", "actions",
                "associated", "ai", "is_new"]
        rows = []
        for f in findings:
            row = []
            for k in cols:
                v = run_id if k == "run_id" else f.get(k)
                if k in JSON_COLS:
                    v = json.dumps(v if v is not None else [])
                if k == "is_new":
                    v = 1 if v else 0
                row.append(v)
            rows.append(row)
        with self._lock, self._conn() as c:
            c.executemany(f"INSERT INTO findings({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", rows)

    def findings(self, run_id: int) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM findings WHERE run_id=? ORDER BY severity DESC, id", (run_id,)).fetchall()
        return [_finding_dict(r) for r in rows]

    def gone_since(self, run_id: int, prev_id: int) -> List[Dict[str, Any]]:
        """Findings present in the previous run but not this one (e.g. after a takedown)."""
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM findings WHERE run_id=? AND fingerprint NOT IN "
                "(SELECT fingerprint FROM findings WHERE run_id=?)", (prev_id, run_id)).fetchall()
        return [_finding_dict(r) for r in rows]

    def set_review(self, finding_id: int, note: str) -> None:
        with self._lock, self._conn() as c:
            c.execute("UPDATE findings SET reviewed=? WHERE id=?", (note, finding_id))

    def finding(self, finding_id: int) -> Optional[Dict[str, Any]]:
        with self._conn() as c:
            r = c.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        return _finding_dict(r) if r else None


    # ------------------------------------------------------------ tasks (Today view)
    def set_task(self, profile: str, key: str, state: str, until: Optional[float] = None) -> None:
        with self._lock, self._conn() as c:
            c.execute("INSERT INTO task_state(profile, task_key, state, until, updated) VALUES (?,?,?,?,?) "
                      "ON CONFLICT(profile, task_key) DO UPDATE SET state=excluded.state, until=excluded.until, "
                      "updated=excluded.updated", (profile, key, state, until, time.time()))

    def clear_task(self, profile: str, key: str) -> None:
        with self._lock, self._conn() as c:
            c.execute("DELETE FROM task_state WHERE profile=? AND task_key=?", (profile, key))

    def task_states(self, profile: str) -> Dict[str, Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM task_state WHERE profile=?", (profile,)).fetchall()
        return {r["task_key"]: dict(r) for r in rows}

    def override_verdict(self, run_id: int, attr_id: str, host: str, verdict: str, note: str) -> int:
        """Apply a decision taken in the UI to the stored run (the next scan re-judges with the new rule)."""
        with self._lock, self._conn() as c:
            cur = c.execute("UPDATE findings SET verdict=?, reviewed=?, severity=CASE WHEN ?='expected' OR ?='not_you' "
                            "THEN MIN(severity, 5) ELSE severity END WHERE run_id=? AND attr_id=? AND host=?",
                            (verdict, note, verdict, verdict, run_id, attr_id, host))
            return cur.rowcount

    # ------------------------------------------------------------ recon cases
    def start_case(self, title: str, targets: Dict[str, Any]) -> int:
        with self._lock, self._conn() as c:
            cur = c.execute("INSERT INTO cases(title, targets, started, status) VALUES (?,?,?,?)",
                            (title, json.dumps(targets), time.time(), "running"))
            return int(cur.lastrowid)

    def append_case_log(self, case_id: int, line: str) -> None:
        with self._lock, self._conn() as c:
            c.execute("UPDATE cases SET log = COALESCE(log,'') || ? WHERE id=?", (line + "\n", case_id))

    def finish_case(self, case_id: int, status: str, stats: Dict[str, Any]) -> None:
        with self._lock, self._conn() as c:
            c.execute("UPDATE cases SET finished=?, status=?, stats=? WHERE id=?",
                      (time.time(), status, json.dumps(stats), case_id))

    def case(self, case_id: int) -> Optional[Dict[str, Any]]:
        with self._conn() as c:
            r = c.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
        return _case_dict(r) if r else None

    def cases(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM cases ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [_case_dict(r) for r in rows]

    def add_evidence(self, case_id: int, ev: Dict[str, Any]) -> None:
        cols = ["case_id", "url", "host", "title", "category", "fetched", "sha256", "last_modified", "status",
                "content_type", "matched", "n_targets", "relevance", "source", "snapshot"]
        row = [case_id if k == "case_id" else (json.dumps(ev.get(k) or []) if k == "matched" else ev.get(k))
               for k in cols]
        with self._lock, self._conn() as c:
            c.execute(f"INSERT INTO evidence({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", row)

    def evidence(self, case_id: int, with_snapshots: bool = False) -> List[Dict[str, Any]]:
        sel = "*" if with_snapshots else ("id, case_id, url, host, title, category, fetched, sha256, last_modified, "
                                          "status, content_type, matched, n_targets, relevance, source")
        with self._conn() as c:
            rows = c.execute(f"SELECT {sel} FROM evidence WHERE case_id=? "
                             "ORDER BY n_targets DESC, COALESCE(relevance, 0) DESC, id", (case_id,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["matched"] = json.loads(d["matched"]) if d.get("matched") else []
            out.append(d)
        return out

    def delete_case(self, case_id: int) -> None:
        with self._lock, self._conn() as c:
            c.execute("DELETE FROM evidence WHERE case_id=?", (case_id,))
            c.execute("DELETE FROM cases WHERE id=?", (case_id,))


def _case_dict(r: sqlite3.Row) -> Dict[str, Any]:
    d = dict(r)
    d["targets"] = json.loads(d["targets"]) if d.get("targets") else {}
    d["stats"] = json.loads(d["stats"]) if d.get("stats") else {}
    return d


def _run_dict(r: sqlite3.Row) -> Dict[str, Any]:
    d = dict(r)
    for k in ("stats", "mosaic"):
        d[k] = json.loads(d[k]) if d.get(k) else {}
    return d


def _finding_dict(r: sqlite3.Row) -> Dict[str, Any]:
    d = dict(r)
    for k in JSON_COLS:
        d[k] = json.loads(d[k]) if d.get(k) else []
    return d
