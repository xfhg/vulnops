"""Persistent triage.db: CWE catalog, finding fingerprints and accepted-risk marks."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys
import time
import tempfile
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cwe_catalog import Catalog, load_catalog

SCHEMA_VERSION = 2
FINGERPRINT_VERSION = "v1"
EXPORT_SCHEMA = "vulnops.triage-export.v1"

SCHEMA = """
CREATE TABLE cwe (cwe_id INTEGER PRIMARY KEY, catalog_version TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
  abstraction TEXT, status TEXT, mapping_usage TEXT, in_view_1003 INTEGER NOT NULL, parents TEXT NOT NULL,
  children TEXT NOT NULL, description TEXT, extended_description TEXT, embedding_text TEXT NOT NULL);
CREATE TABLE finding (run_id TEXT NOT NULL, finding_id TEXT NOT NULL, application TEXT NOT NULL,
  fingerprint TEXT NOT NULL, finding_kind TEXT NOT NULL, primary_cwe INTEGER, title TEXT NOT NULL,
  embedding_text TEXT NOT NULL, cwe_relations TEXT NOT NULL, indexed_at TEXT NOT NULL, severity TEXT,
  PRIMARY KEY (run_id, finding_id));
CREATE INDEX finding_by_fingerprint ON finding (application, fingerprint);
CREATE TABLE mark (mark_id TEXT PRIMARY KEY, application TEXT NOT NULL, fingerprint TEXT NOT NULL,
  origin_run_id TEXT NOT NULL, origin_finding_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status = 'accepted_risk'),
  reason TEXT NOT NULL CHECK (length(trim(reason)) > 0),
  marked_at TEXT NOT NULL, imported_from_export INTEGER NOT NULL CHECK (imported_from_export IN (0, 1)),
  withdrawn_at TEXT);
CREATE UNIQUE INDEX one_active_mark ON mark (application, fingerprint) WHERE withdrawn_at IS NULL;
CREATE TRIGGER mark_no_delete BEFORE DELETE ON mark
  BEGIN SELECT RAISE(ABORT, 'marks are withdrawn, never deleted'); END;
CREATE TRIGGER mark_withdraw_only BEFORE UPDATE ON mark
  WHEN OLD.withdrawn_at IS NOT NULL OR NEW.withdrawn_at IS NULL
    OR NEW.mark_id IS NOT OLD.mark_id OR NEW.application IS NOT OLD.application OR NEW.fingerprint IS NOT OLD.fingerprint
    OR NEW.origin_run_id IS NOT OLD.origin_run_id OR NEW.origin_finding_id IS NOT OLD.origin_finding_id
    OR NEW.status IS NOT OLD.status OR NEW.reason IS NOT OLD.reason OR NEW.marked_at IS NOT OLD.marked_at
    OR NEW.imported_from_export IS NOT OLD.imported_from_export
  BEGIN SELECT RAISE(ABORT, 'a mark can only be withdrawn, once'); END;
"""


class TriageError(ValueError):
    """User-facing triage store error."""


def resolve_db_path(root: Path, explicit: str | None = None) -> Path:
    root = Path(root).resolve()
    rel = explicit
    if rel is None:
        cfg = Path(os.environ.get("VULNOPS_CONFIG_PATH") or root / "config.toml")
        try:
            rel = tomllib.loads(cfg.read_text(encoding="utf-8")).get("harness", {}).get("triage", {}).get("db_path")
        except FileNotFoundError:
            rel = None
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise TriageError(f"cannot read triage config {cfg}: {exc}") from exc
    if rel is not None and not isinstance(rel, str):
        raise TriageError("[harness.triage].db_path must be a string")
    if rel is not None and not rel.strip():
        raise TriageError("triage db path is empty")
    path = (root / (rel or "triage/triage.db")).resolve()
    for banned in ("scans", "target"):
        if path.is_relative_to(root / banned) or path.is_relative_to((root / banned).resolve()):
            raise TriageError(f"triage db may not live inside {banned}/: {path}")
    return path


def connect(db_path: Path, catalog: Catalog | None = None) -> sqlite3.Connection:
    catalog = catalog or load_catalog()
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db_path, timeout=5.0)
    try:
        for attempt in range(50):   # the first WAL switch can fail "locked" without waiting (lock-upgrade deadlock)
            try:
                con.execute("PRAGMA journal_mode=WAL")
                break
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc) or attempt == 49:
                    raise
                time.sleep(0.1)
        con.execute("PRAGMA foreign_keys=ON")
        if not _current(con, db_path, catalog):
            with con:   # first open / catalog refresh: one write transaction, re-checked under the lock
                con.execute("BEGIN IMMEDIATE")
                if not _current(con, db_path, catalog):
                    _setup(con, catalog)
    except BaseException:
        con.close()
        raise
    return con


def connect_readonly(db_path: Path) -> sqlite3.Connection:
    """In-memory copy of the db: never writes beside it (even WAL -shm), migrates or refreshes the CWE table."""
    db_path = Path(db_path)

    def check(con):
        if con.execute("PRAGMA user_version").fetchone()[0] < SCHEMA_VERSION:
            raise TriageError(f"{db_path} has schema older than supported {SCHEMA_VERSION}; run triage_store once to migrate")
        return con
    with tempfile.TemporaryDirectory() as tmp:
        for suffix in ("", "-wal"):
            if Path(f"{db_path}{suffix}").exists():
                shutil.copy2(f"{db_path}{suffix}", Path(tmp) / f"c.db{suffix}")
        src = sqlite3.connect(Path(tmp) / "c.db")
        mem = sqlite3.connect(":memory:")
        try:
            src.backup(mem)
        finally:
            src.close()
        return check(mem)


def _current(con, db_path: Path, catalog: Catalog) -> bool:
    version = con.execute("PRAGMA user_version").fetchone()[0]
    if version > SCHEMA_VERSION:
        raise TriageError(f"{db_path} has schema {version}, newer than supported {SCHEMA_VERSION}")
    return version == SCHEMA_VERSION and con.execute(
        "SELECT catalog_version FROM cwe LIMIT 1").fetchone() == (catalog.version,)


def _setup(con, catalog: Catalog) -> None:
    version = con.execute("PRAGMA user_version").fetchone()[0]
    if version == 0:
        for stmt in filter(str.strip, SCHEMA.split(";\n")):   # not executescript: it commits implicitly
            con.execute(stmt)
    elif version == 1:
        con.execute("ALTER TABLE finding ADD COLUMN severity TEXT")
    if version < SCHEMA_VERSION:
        con.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    con.execute("DELETE FROM cwe")
    con.executemany(
        "INSERT INTO cwe VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [(int(k), catalog.version, e["kind"], e["name"], e.get("abstraction"), e.get("status"),
          e.get("mapping_usage"), int(bool(e.get("in_view_1003"))), json.dumps(e.get("parents", [])),
          json.dumps(e.get("children", [])), e.get("description"), e.get("extended_description"),
          e["embedding_text"]) for k, e in catalog.data["entries"].items()])


def _func(scope: str) -> str:
    return re.sub(r"\([^()]*\)$", "", " ".join(scope.split())).strip()


def fingerprint(finding: dict) -> str:
    root = finding["root_causes"][0]
    sink = next((t for t in finding.get("trace") or [] if t.get("kind") == "sink"), None)
    file = root["file"].replace("\\", "/")
    if file.startswith("./"):
        file = file[2:]
    payload = json.dumps([file, _func(root["scope"]), _func(sink["scope"]) if sink else "", finding["finding_kind"]])
    return f"{FINGERPRINT_VERSION}:" + hashlib.sha256(payload.encode()).hexdigest()


def primary_cwe(finding: dict) -> int | None:
    for r in finding.get("cwe_relations") or []:
        if r.get("role") == "primary" and r.get("cwe_id") is not None:
            return r["cwe_id"]
    return None


def embedding_text(finding: dict, catalog: Catalog) -> str:
    lines = [finding["title"]]
    if finding.get("attack_summary"):
        lines.append(finding["attack_summary"])
    scopes = list(dict.fromkeys(rc["scope"] for rc in finding.get("root_causes") or []))
    lines.append("Functions: " + ", ".join(scopes))
    cwes = []
    for r in finding.get("cwe_relations") or []:
        e = catalog.get(r["cwe_id"]) if r.get("cwe_id") is not None else None
        if e:
            cwes.append(f"CWE-{r['cwe_id']} {e['name']}")
    if cwes:
        lines.append("CWE: " + "; ".join(cwes))
    return "\n".join(lines)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _ts(value: str) -> datetime:
    """Parse an ISO-8601 timestamp with an explicit offset; local and browser precisions differ."""
    t = datetime.fromisoformat(value)
    if t.tzinfo is None:
        raise ValueError("timestamp needs a UTC offset")
    return t


def _stored_ts(value: str, mark_id: str) -> datetime:
    try:
        return _ts(value)
    except (TypeError, ValueError):
        raise TriageError(f"mark {mark_id} has a stored timestamp without a UTC offset: {value!r}") from None


def index_run(con: sqlite3.Connection, scan_base: Path, catalog: Catalog | None = None) -> dict:
    catalog = catalog or load_catalog()
    path = Path(scan_base) / "report/security-report.json"
    try:
        with open(path, "rb") as fh:
            report = json.load(fh)
    except (OSError, ValueError) as exc:
        raise TriageError(f"cannot read report {path}: {exc}") from exc
    publication = report.get("publication") if isinstance(report, dict) else None
    app = isinstance(report, dict) and (report.get("repository")
                                        or (publication.get("repository") if isinstance(publication, dict) else None))
    if not (isinstance(report, dict) and isinstance(report.get("run_id"), str) and isinstance(app, str)
            and isinstance(report.get("findings"), list)):
        raise TriageError(f"malformed report {path}: need string run_id, string repository and findings list")
    run_id, now, rows = report["run_id"], _now(), []
    for f in report["findings"]:
        fid = f.get("id") if isinstance(f, dict) else None
        if not isinstance(fid, str) or any(k not in f for k in ("title", "finding_kind", "root_causes")):
            raise TriageError(f"malformed finding {fid!r} in run {run_id} ({path})")
        try:
            rows.append((run_id, fid, app, fingerprint(f), f["finding_kind"], primary_cwe(f), f["title"],
                         embedding_text(f, catalog), json.dumps(f.get("cwe_relations") or []), now,
                         f.get("severity") if isinstance(f.get("severity"), str) else None))
        except (KeyError, IndexError, TypeError, AttributeError) as exc:
            raise TriageError(f"run {run_id} finding {fid} cannot be indexed: {exc!r}") from exc
    with con:
        con.executemany(
            "INSERT OR REPLACE INTO finding (run_id, finding_id, application, fingerprint, finding_kind, primary_cwe,"
            " title, embedding_text, cwe_relations, indexed_at, severity) VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
    return {"run_id": run_id, "application": app, "indexed": len(rows)}


_MARK_COLS = ("mark_id", "application", "fingerprint", "origin_run_id", "origin_finding_id", "status",
              "reason", "marked_at", "imported_from_export", "withdrawn_at")


def _mark(row) -> dict:
    m = dict(zip(_MARK_COLS, row))
    m["imported_from_export"] = bool(m["imported_from_export"])
    return m


def snapshot(con, application: str) -> dict:
    rows = con.execute(
        "SELECT m.mark_id, m.fingerprint, m.reason, m.marked_at, m.imported_from_export, m.origin_run_id,"
        " m.origin_finding_id, f.title, f.severity, f.primary_cwe, f.cwe_relations, f.embedding_text FROM mark m"
        " LEFT JOIN finding f ON f.run_id = m.origin_run_id AND f.finding_id = m.origin_finding_id"
        " WHERE m.application = ? AND m.withdrawn_at IS NULL ORDER BY m.marked_at, m.mark_id", (application,)).fetchall()
    marks = [{"mark_id": r[0], "fingerprint": r[1], "reason": r[2], "marked_at": r[3],
              "imported_from_export": bool(r[4]), "origin_run_id": r[5], "origin_finding_id": r[6],
              "origin_title": r[7], "origin_severity": r[8], "origin_primary_cwe": r[9],
              "origin_cwe_relations": json.loads(r[10]) if r[10] else [], "origin_summary": r[11]} for r in rows]
    return {"schema_version": "2.0", "application": application, "generated_at": _now(),
            "limitation": None, "marks": marks}


def write_snapshot(root: Path, application: str, out: Path, db: str | None = None, *,
                   readonly: bool = False, fallback: Path | None = None) -> dict:
    doc = {"schema_version": "2.0", "application": application, "generated_at": _now(),
           "limitation": None, "marks": []}
    try:
        path = resolve_db_path(root, db)
        if path.exists():   # never create the db just to snapshot it
            con = connect_readonly(path) if readonly else connect(path)
            try:
                doc = snapshot(con, application)
            finally:
                con.close()
        elif readonly:
            raise FileNotFoundError("missing")
    except (ValueError, OSError, sqlite3.Error) as exc:  # TriageError is a ValueError; never block init
        missing = isinstance(exc, FileNotFoundError)
        doc["limitation"] = f"triage.db {'missing' if missing else f'unreadable: {exc}'}"[:1000]
        if readonly and fallback and Path(fallback).is_file():
            try:
                marks = json.loads(Path(fallback).read_text(encoding="utf-8"))["marks"]
                doc["marks"] = marks if isinstance(marks, list) else []
                doc["limitation"] = (doc["limitation"] + "; marks from the selected audit's snapshot")[:1000]
            except (OSError, ValueError, KeyError, TypeError):
                pass
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(f".{out.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, out)
    return doc


def _add_mark(con, run_id: str, finding_id: str, reason: str, marked_at: str | None, imported: bool) -> dict:
    reason = (reason or "").strip()
    if not reason:
        raise TriageError("a mark needs a non-empty reason")
    f = con.execute("SELECT application, fingerprint FROM finding WHERE run_id=? AND finding_id=?",
                    (run_id, finding_id)).fetchone()
    if f is None:
        raise TriageError(f"finding {finding_id} of run {run_id} is not indexed")
    cols = ",".join(_MARK_COLS)
    row = con.execute(f"SELECT {cols} FROM mark WHERE application=? AND fingerprint=? AND withdrawn_at IS NULL", f).fetchone()
    if row:
        return {"mark": _mark(row), "created": False}
    mid = uuid.uuid4().hex
    con.execute("INSERT INTO mark VALUES (?,?,?,?,?,'accepted_risk',?,?,?,NULL)",
                (mid, *f, run_id, finding_id, reason, marked_at or _now(), int(imported)))
    return {"mark": _mark(con.execute(f"SELECT {cols} FROM mark WHERE mark_id=?", (mid,)).fetchone()), "created": True}


def add_mark(con, run_id: str, finding_id: str, reason: str, *, marked_at: str | None = None,
             imported: bool = False) -> dict:
    with con:
        con.execute("BEGIN IMMEDIATE")   # the active-mark check and the insert share one write lock
        return _add_mark(con, run_id, finding_id, reason, marked_at, imported)


def import_marks(con, document: dict) -> dict:
    if not (isinstance(document, dict) and document.get("schema") == EXPORT_SCHEMA
            and isinstance(document.get("marks"), list)):
        raise TriageError(f"not a {EXPORT_SCHEMA} document with a marks list")
    problems, todo = [], []
    for i, m in enumerate(document["marks"]):
        fields = ("origin_run_id", "origin_finding_id", "fingerprint", "reason", "marked_at")
        if not isinstance(m, dict) or any(not isinstance(m.get(k), str) for k in fields):
            problems.append(f"marks[{i}]: needs string {', '.join(fields)}")
            continue
        if not isinstance(m.get("withdrawn_at"), (str, type(None))):
            problems.append(f"marks[{i}]: withdrawn_at must be a string or null")
        for k in ("marked_at", "withdrawn_at"):
            try:
                if isinstance(m.get(k), str):
                    _ts(m[k])
            except ValueError:
                problems.append(f"marks[{i}]: {k} is not an ISO-8601 timestamp with a UTC offset")
        row = con.execute("SELECT application, fingerprint FROM finding WHERE run_id=? AND finding_id=?",
                          (m["origin_run_id"], m["origin_finding_id"])).fetchone()
        if not m["reason"].strip():
            problems.append(f"marks[{i}]: empty reason")
        if row is None:
            problems.append(f"marks[{i}]: {m['origin_finding_id']} of run {m['origin_run_id']} is not indexed")
        elif row[1] != m["fingerprint"]:
            problems.append(f"marks[{i}]: fingerprint differs from the indexed finding")
        else:
            todo.append((i, row, m))
    if problems:
        raise TriageError("; ".join(problems))
    out = {"imported": [], "merged": [], "withdrawn": [], "skipped": []}
    with con:
        con.execute("BEGIN IMMEDIATE")
        for i, key, m in todo:
            active = con.execute("SELECT mark_id, marked_at FROM mark WHERE application=? AND fingerprint=?"
                                 " AND withdrawn_at IS NULL", key).fetchone()
            if m.get("withdrawn_at") is not None:   # browser withdrawal: withdraw an older active mark, if any
                if active and _stored_ts(active[1], active[0]) <= _ts(m["withdrawn_at"]):
                    con.execute("UPDATE mark SET withdrawn_at=? WHERE mark_id=?", (m["withdrawn_at"], active[0]))
                    out["withdrawn"].append(active[0])
                continue
            if active is None:
                last = max((_stored_ts(w, mid) for mid, w in con.execute(
                    "SELECT mark_id, withdrawn_at FROM mark WHERE application=? AND fingerprint=?"
                    " AND withdrawn_at IS NOT NULL", key)), default=None)
                if last is not None and last > _ts(m["marked_at"]):   # withdrawn here after the browser marked it
                    out["skipped"].append(f"marks[{i}]")
                    continue
            r = _add_mark(con, m["origin_run_id"], m["origin_finding_id"], m["reason"], m["marked_at"], True)
            out["imported" if r["created"] else "merged"].append(r["mark"]["mark_id"])
    return out


def withdraw_mark(con, mark_id: str) -> dict:
    with con:
        n = con.execute("UPDATE mark SET withdrawn_at=? WHERE mark_id=? AND withdrawn_at IS NULL",
                        (_now(), mark_id)).rowcount
    row = con.execute(f"SELECT {','.join(_MARK_COLS)} FROM mark WHERE mark_id=?", (mark_id,)).fetchone()
    if row is None:
        raise TriageError(f"unknown mark {mark_id}")
    if not n:
        raise TriageError(f"mark {mark_id} is already withdrawn")
    return _mark(row)


def list_marks(con, application: str | None = None, *, include_withdrawn: bool = False) -> list[dict]:
    where = [c for c, on in (("application=?", application is not None),
                             ("withdrawn_at IS NULL", not include_withdrawn)) if on]
    rows = con.execute(f"SELECT {','.join(_MARK_COLS)} FROM mark"
                       + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY marked_at, mark_id",
                       (application,) if application is not None else ()).fetchall()
    return [_mark(r) for r in rows]


def status(con, scan_bases: list[Path]) -> dict:
    run_ids = [index_run(con, Path(b))["run_id"] for b in scan_bases]
    rows = con.execute(
        f"SELECT run_id, finding_id, application, fingerprint FROM finding WHERE run_id IN ({','.join('?' * len(run_ids))}) "
        "ORDER BY run_id, finding_id", run_ids).fetchall() if run_ids else []
    cols = ",".join(_MARK_COLS)
    out = []
    for run_id, finding_id, application, fp in rows:
        m = con.execute(f"SELECT {cols} FROM mark WHERE application=? AND fingerprint=? AND withdrawn_at IS NULL",
                        (application, fp)).fetchone()
        out.append({"run_id": run_id, "finding_id": finding_id, "application": application,
                    "fingerprint": fp, "mark": _mark(m) if m else None})
    return {"findings": out}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("index").add_argument("scan_bases", nargs="+", metavar="scan_base")
    p = sub.add_parser("mark")
    p.add_argument("--run", required=True); p.add_argument("--finding", required=True); p.add_argument("--reason", required=True)
    p = sub.add_parser("import")
    p.add_argument("file"); p.add_argument("--run", action="append", default=[])
    sub.add_parser("status").add_argument("--run", action="append", required=True)
    sub.add_parser("withdraw").add_argument("mark_id")
    p = sub.add_parser("list")
    p.add_argument("--application"); p.add_argument("--all", action="store_true")
    a = ap.parse_args(argv)
    try:
        con = connect(resolve_db_path(Path(__file__).resolve().parents[1], a.db))
        if a.cmd == "index":
            out = {"runs": [index_run(con, Path(b)) for b in a.scan_bases]}
        elif a.cmd == "mark":
            run = index_run(con, Path(a.run))
            out = add_mark(con, run["run_id"], a.finding, a.reason)
        elif a.cmd == "import":
            try:
                text = sys.stdin.read() if a.file == "-" else Path(a.file).read_text(encoding="utf-8")
                document = json.loads(text)
            except (OSError, ValueError) as exc:
                raise TriageError(f"cannot read marks file {a.file}: {exc}") from exc
            for b in a.run:
                index_run(con, Path(b))
            out = import_marks(con, document)
        elif a.cmd == "status":
            out = status(con, [Path(b) for b in a.run])
        elif a.cmd == "withdraw":
            out = withdraw_mark(con, a.mark_id)
        else:
            out = {"marks": list_marks(con, a.application, include_withdrawn=a.all)}
    except (TriageError, sqlite3.Error) as exc:
        print(json.dumps({"error": str(exc)}))
        return 1
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
