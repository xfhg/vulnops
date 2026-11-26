"""Persistent triage.db: CWE catalog, finding fingerprints and accepted-risk marks."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import tomllib
from pathlib import Path

from cwe_catalog import Catalog, load_catalog

SCHEMA_VERSION = 1
FINGERPRINT_VERSION = "v1"

SCHEMA = """
CREATE TABLE cwe (cwe_id INTEGER PRIMARY KEY, catalog_version TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
  abstraction TEXT, status TEXT, mapping_usage TEXT, in_view_1003 INTEGER NOT NULL, parents TEXT NOT NULL,
  children TEXT NOT NULL, description TEXT, extended_description TEXT, embedding_text TEXT NOT NULL);
CREATE TABLE finding (run_id TEXT NOT NULL, finding_id TEXT NOT NULL, application TEXT NOT NULL,
  fingerprint TEXT NOT NULL, finding_kind TEXT NOT NULL, primary_cwe INTEGER, title TEXT NOT NULL,
  embedding_text TEXT NOT NULL, cwe_relations TEXT NOT NULL, indexed_at TEXT NOT NULL,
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
    path = (root / (rel or "triage/triage.db")).resolve()
    for banned in ("scans", "target"):
        if path.is_relative_to(root / banned):
            raise TriageError(f"triage db may not live inside {banned}/: {path}")
    return path


def connect(db_path: Path, catalog: Catalog | None = None) -> sqlite3.Connection:
    catalog = catalog or load_catalog()
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db_path)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=5000")
    con.execute("PRAGMA foreign_keys=ON")
    version = con.execute("PRAGMA user_version").fetchone()[0]
    if version > SCHEMA_VERSION:
        con.close()
        raise TriageError(f"{db_path} has schema {version}, newer than supported {SCHEMA_VERSION}")
    if version == 0:
        con.executescript(SCHEMA + f"PRAGMA user_version = {SCHEMA_VERSION};")
    stored = con.execute("SELECT catalog_version FROM cwe LIMIT 1").fetchone()
    if stored is None or stored[0] != catalog.version:
        with con:
            con.execute("DELETE FROM cwe")
            con.executemany(
                "INSERT INTO cwe VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(int(k), catalog.version, e["kind"], e["name"], e.get("abstraction"), e.get("status"),
                  e.get("mapping_usage"), int(bool(e.get("in_view_1003"))), json.dumps(e.get("parents", [])),
                  json.dumps(e.get("children", [])), e.get("description"), e.get("extended_description"),
                  e["embedding_text"]) for k, e in catalog.data["entries"].items()])
    return con


def fingerprint(finding: dict) -> str:
    root = finding["root_causes"][0]
    sink = next((t for t in finding.get("trace") or [] if t.get("kind") == "sink"), None)
    func = (sink or root)["scope"]
    func = re.sub(r"\(.*\)$", "", " ".join(func.split())).strip()
    file = root["file"].replace("\\", "/")
    if file.startswith("./"):
        file = file[2:]
    payload = json.dumps([file, func, finding["finding_kind"]])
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
