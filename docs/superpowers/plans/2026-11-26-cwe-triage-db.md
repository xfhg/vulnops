# Triage Database Implementation Plan (plan 2 of 5)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A persistent SQLite `triage.db`, written only by `scripts/triage_store.py`, that holds the CWE catalog, fingerprints of findings from completed runs, and accepted-risk marks that can be added, withdrawn, listed and imported.

**Architecture:** One stdlib module, `scripts/triage_store.py`, owns the SQL schema, the fingerprint, the embedding text, the required-reason rule and withdraw-not-delete. The database enforces the last two itself through `CHECK` constraints and triggers, so no second writer can bypass them. A small CLI (`index`, `mark`, `withdraw`, `list`, `import`) prints JSON and is what @stake (plan 3) and run initialization (plan 4) will call. Completed runs are only read, never written.

**Tech Stack:** Python 3.11 stdlib (`sqlite3`, `hashlib`, `tomllib`, `json`, `uuid`), pytest.

**Spec:** `docs/superpowers/specs/2026-11-26-cwe-mapping-accepted-risk-design.md` (delivery step 4; data shapes §1; triage database §5; the import rules in §6 "Browser mode"). Branch `feat/cwe-triage-db`, a child of `feat/cwe-mapping-accepted-risk`. Later plans: 3 @stake, 4 later-run matching, 5 Advantage.

## Global Constraints

- `scripts/triage_store.py` is the **only writer** of `triage.db`. Stdlib `sqlite3`, WAL mode, a schema version.
- The default DB location is `triage/triage.db` at the harness root, configurable in `config.toml`. It must never resolve inside `scans/` or `target/`.
- Completed runs are read from the published bundle and **never written back**: no write inside `scans/<run>/`.
- Marks: `status` is always `accepted_risk`; `reason` is required and non-empty; marks are **withdrawn, never deleted**; no author field.
- Mark fields: `mark_id · application · fingerprint · origin run_id + finding_id · status · reason · marked_at · imported_from_export (bool) · withdrawn_at (nullable)`.
- Fingerprint inputs: repository / root-cause file · root-cause function (`root_causes[0].scope`) · sink function (trace sink `scope`, `""` when none) · `finding_kind`. Two root causes in one file that reach the same sink stay distinct. A **line-number shift must not change it**. The primary CWE is stored beside it, not hashed (spec §7: "CWE match strengthens it").
- `embedding_text = title + attack_summary + root-cause functions + CWE names`. Produce text only, no vectors (non-goal).
- `application` = the report's `repository` field (the `run-audit.sh --application-name` / inventory `application_name` value, which `render-report.py:816` writes there).
- Import: each origin run/finding must exist in a known (indexed) run, a reason is required, and duplicates merge by fingerprint.
- No network and no new dependencies. Never create `config.toml`. Run tests with `VULNOPS_CONFIG_PATH=config.toml.example`.

## Decisions made in planning (flag at review)

- **Schema version:** `PRAGMA user_version` rather than a separate version table. It does the same job with no extra table.
- **Fingerprint excludes `application`.** Marks and finding rows are keyed by `(application, fingerprint)`. In multi-repository runs the repository prefix is already part of the root-cause file path, so it is still covered.
- **Atomic import:** if any item in an export file is invalid, nothing is imported and every problem is reported. This is simpler to reason about than a partial merge, and the user fixes the file and retries.
- **No Python `export` command.** Browser mode (plan 3) writes the export file, and tests build it by hand. Add an export command when moving marks between machines is needed.
- **One active mark per `(application, fingerprint)`**, enforced by a partial unique index. Marking an already-accepted finding returns the existing mark (`created: false`) rather than failing.

## Review Focus

1. **Line shift and harmless formatting changes between runs** (line 42 → 57, `./src/a.py` vs `src/a.py`, `approve(req)` vs `approve`). Expected: same fingerprint. Test: Task 1 `test_fingerprint_ignores_line_and_normalizes_path_and_signature`.
2. **Import of an export whose fingerprint no longer matches the indexed finding** (a stale or hand-edited file). Expected: rejected with a diagnostic, so a mark never attaches to the wrong finding. Test: Task 3 `test_import_rejects_fingerprint_mismatch_and_unknown_origin`.
3. **Any attempt to delete a mark, or to change it beyond withdrawing it once**, including through raw SQL from a future second writer. Expected: SQLite aborts. Test: Task 2 `test_marks_cannot_be_deleted_or_rewritten`.
4. **A legacy run whose findings have no `cwe_relations`, no sink in `trace`, or no `attack_summary`.** Expected: it indexes, with `primary_cwe` null and an empty sink function in the fingerprint. Test: Task 1 `test_fingerprint_and_text_tolerate_legacy_finding`.
5. **A DB path configured inside `scans/` or `target/`.** Expected: refused before any file is created. Test: Task 1 `test_db_path_refuses_scans_and_target`.

---

### Task 1: Store core — path, schema, CWE table, fingerprint, embedding text

**Files:**
- Create: `scripts/triage_store.py`
- Create: `tests/test_triage_store.py`
- Modify: `config.toml.example` (new commented `[harness.triage]` section, after `[harness.reproduction]`)
- Modify: `.gitignore` (add `/triage/` under the "Application inputs, audit evidence…" group)

**Interfaces:**
- Consumes: `cwe_catalog.load_catalog(path=None) -> Catalog` (`.version`, `.data["entries"]` keyed by string CWE ID, entry fields `kind, name, abstraction, status, mapping_usage, in_view_1003, parents, children, description, extended_description, embedding_text`).
- Produces:
  - `SCHEMA_VERSION = 1`, `FINGERPRINT_VERSION = "v1"`
  - `class TriageError(ValueError)` (user-facing errors)
  - `resolve_db_path(root: Path, explicit: str | None = None) -> Path`
  - `connect(db_path: Path, catalog: Catalog | None = None) -> sqlite3.Connection`
  - `fingerprint(finding: dict) -> str`
  - `primary_cwe(finding: dict) -> int | None`
  - `embedding_text(finding: dict, catalog: Catalog) -> str`

- [ ] **Step 1: Write the failing tests** in `tests/test_triage_store.py` (import pattern as in `tests/test_cwe_relations.py`: `sys.path.insert(0, ROOT/"scripts")`). Use a minimal finding helper:

```python
def finding(**over):
    f = {"id": "F-001", "title": "Order approval skips ownership", "finding_kind": "code",
         "attack_summary": "A customer approves another account's order.",
         "root_causes": [{"file": "storefront/src/orders.py", "line": 42, "scope": "approve_order", "mechanism": "m"}],
         "trace": [{"kind": "entrypoint", "file": "storefront/src/api.py", "line": 3, "scope": "post_approve", "description": "d"},
                   {"kind": "sink", "file": "storefront/src/orders.py", "line": 44, "scope": "OrderService.commit(order, user)", "description": "d"}],
         "cwe_relations": [{"cwe_id": 639, "role": "primary", "review": "confirmed"}]}
    f.update(over); return f

def test_fingerprint_ignores_line_and_normalizes_path_and_signature():
    a = finding()
    b = finding(root_causes=[{**a["root_causes"][0], "file": "./storefront\\src/orders.py", "line": 57}],
                trace=[a["trace"][0], {**a["trace"][1], "line": 90, "scope": "  OrderService.commit  "}])
    assert fingerprint(a) == fingerprint(b)
    assert fingerprint(a).startswith("v1:") and len(fingerprint(a)) == 3 + 64
    assert fingerprint(a) != fingerprint(finding(finding_kind="chain"))
    assert fingerprint(a) != fingerprint(finding(root_causes=[{**a["root_causes"][0], "file": "storefront/src/Orders.py"}]))  # case kept

def test_primary_cwe_is_not_part_of_fingerprint():
    a, b = finding(), finding(cwe_relations=[{"cwe_id": 284, "role": "primary", "review": "corrected"}])
    assert fingerprint(a) == fingerprint(b)
    assert (primary_cwe(a), primary_cwe(b)) == (639, 284)
    assert primary_cwe(finding(cwe_relations=[{"cwe_id": None, "role": "primary", "review": "no_precise_cwe"}])) is None
    assert primary_cwe(finding(cwe_relations=[{"cwe_id": 287, "role": "step", "primitive_id": "P-1"}])) is None

def test_embedding_text_lists_title_summary_functions_and_cwe_names():
    text = embedding_text(finding(), load_catalog())
    assert text == ("Order approval skips ownership\nA customer approves another account's order.\n"
                    "Functions: approve_order\nCWE: CWE-639 Authorization Bypass Through User-Controlled Key")

def test_fingerprint_and_text_tolerate_legacy_finding():
    legacy = finding(trace=[{"kind": "entrypoint", "file": "a.py", "line": 1, "scope": "x", "description": "d"}])
    del legacy["cwe_relations"]; del legacy["attack_summary"]
    assert fingerprint(legacy).startswith("v1:")        # function falls back to root_causes[0].scope
    assert primary_cwe(legacy) is None
    assert embedding_text(legacy, load_catalog()) == "Order approval skips ownership\nFunctions: approve_order"

def test_connect_creates_schema_wal_and_cwe_table(tmp_path):
    con = connect(tmp_path / "triage" / "triage.db")
    assert con.execute("PRAGMA user_version").fetchone()[0] == 1
    assert con.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")} >= {"cwe", "finding", "mark"}
    name, version = con.execute("SELECT name, catalog_version FROM cwe WHERE cwe_id=89").fetchone()
    assert name.startswith("Improper Neutralization") and version == load_catalog().version
    con.close(); connect(tmp_path / "triage" / "triage.db").close()   # reopening is idempotent

def test_db_path_refuses_scans_and_target(tmp_path):
    assert resolve_db_path(tmp_path) == tmp_path / "triage" / "triage.db"
    assert resolve_db_path(tmp_path, "elsewhere/t.db") == tmp_path / "elsewhere" / "t.db"
    for bad in ("scans/run/t.db", "target/t.db", "triage/../scans/t.db"):
        with pytest.raises(TriageError): resolve_db_path(tmp_path, bad)
    assert not (tmp_path / "scans").exists()
```

- [ ] **Step 2: Run them to verify they fail**

Run: `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest tests/test_triage_store.py -q`
Expected: FAIL with `ModuleNotFoundError: No module named 'triage_store'`

- [ ] **Step 3: Implement the core in `scripts/triage_store.py`**

  - `resolve_db_path`: precedence `explicit` → `[harness.triage].db_path` from the TOML at `VULNOPS_CONFIG_PATH` (default `root/"config.toml"`; a missing file or key means default) → `root/"triage/triage.db"`. Relative paths resolve against `root`. Resolve both `root` and the result fully (`Path.resolve()`, so symlinked temp dirs compare correctly), then raise `TriageError` if the result is inside `root/"scans"` or `root/"target"`.
  - `fingerprint`: root_func = `root_causes[0]["scope"]`; sink_func = `scope` of the first `trace` entry with `kind == "sink"`, else `""`. Normalize the file with `\` → `/`, strip a leading `./`, keep case. Normalize each function with `strip()`, collapse whitespace, and drop one trailing parameter list without nested parentheses (regex `\([^()]*\)$`, so `a(x).b(y)` → `a(x).b`). Return `"v1:" + sha256(json.dumps([file, root_func, sink_func, finding_kind]))`.
  - `primary_cwe`: the `cwe_id` of the first relation with `role == "primary"` and a non-null `cwe_id`, else `None`.
  - `embedding_text`: lines `title`, `attack_summary` (if present), `"Functions: "` + unique `root_causes[].scope` in order, and `"CWE: "` + `"; "`-joined `CWE-<id> <catalog name>` for every non-null `cwe_id` in `cwe_relations` (skip IDs missing from the catalog; omit the line if there are none).
  - `connect`: `mkdir(parents=True, exist_ok=True)`, `sqlite3.connect`, `PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=5000`, `PRAGMA foreign_keys=ON`. When `user_version == 0`, create the schema below and set `user_version = 1`; when it is greater than `SCHEMA_VERSION`, raise `TriageError`. Then, if the `cwe` table's `catalog_version` differs from `catalog.version` (default `load_catalog()`), replace all `cwe` rows in one transaction (`parents`/`children` stored as JSON text).

```sql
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
```

  - `config.toml.example`: add, commented out like the neighbouring optional settings:

```toml
# [harness.triage]
# Accepted-risk marks and finding fingerprints, kept outside scans/ and target/.
# db_path = "triage/triage.db"
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest tests/test_triage_store.py -q`
Expected: 7 passed

- [ ] **Step 5: Commit**

```bash
git add scripts/triage_store.py tests/test_triage_store.py config.toml.example .gitignore
git commit -m "feat(triage): triage.db schema, CWE table and finding fingerprint"
```

---

### Task 2: Indexing completed runs, marks, and the CLI

**Files:**
- Modify: `scripts/triage_store.py`
- Modify: `tests/test_triage_store.py`
- Modify: `AGENTS.md` §15 table (one row) and `README.md` only if it has a tools list (check; otherwise skip)

**Interfaces:**
- Consumes: Task 1's `connect`, `fingerprint`, `primary_cwe`, `embedding_text`, `TriageError`, `resolve_db_path`.
- Produces:
  - `index_run(con, scan_base: Path, catalog: Catalog | None = None) -> dict` → `{"run_id": str, "application": str, "indexed": int}`
  - `add_mark(con, run_id: str, finding_id: str, reason: str, *, marked_at: str | None = None, imported: bool = False) -> dict` → `{"mark": <mark dict>, "created": bool}`
  - `withdraw_mark(con, mark_id: str) -> dict` → the withdrawn mark dict
  - `list_marks(con, application: str | None = None, *, include_withdrawn: bool = False) -> list[dict]`
  - Mark dict keys exactly: `mark_id, application, fingerprint, origin_run_id, origin_finding_id, status, reason, marked_at, imported_from_export (bool), withdrawn_at`
  - CLI `python3 scripts/triage_store.py [--db PATH] <command>`:
    - `index <scan_base>...`
    - `mark --run <scan_base> --finding <F-NNN> --reason <text>` (indexes the run first)
    - `withdraw <mark_id>`
    - `list [--application NAME] [--all]`

    Output contract: success → one JSON object on stdout, exit 0. A `TriageError` → `{"error": "<message>"}` on stdout, exit 1.

- [ ] **Step 1: Write the failing tests.** Add a `scan(tmp_path, findings, run_id="run-1", application="shop")` helper that writes only `report/security-report.json` with `{"schema_version": "2.0", "run_id": ..., "repository": application, "findings": [...]}`.

```python
def test_index_run_reads_report_and_never_writes_into_scan(tmp_path):
    base = scan(tmp_path, [finding(), finding(id="F-002", finding_kind="dependency")])
    paths = lambda: sorted(base.rglob("*"))
    before_paths, before = paths(), {p: p.read_bytes() for p in base.rglob("*") if p.is_file()}
    con = connect(tmp_path / "t.db")
    assert index_run(con, base) == {"run_id": "run-1", "application": "shop", "indexed": 2}
    assert index_run(con, base)["indexed"] == 2                        # idempotent
    assert {p: p.read_bytes() for p in base.rglob("*") if p.is_file()} == before
    assert paths() == before_paths                                    # no new files or dirs either
    row = con.execute("SELECT application, primary_cwe, fingerprint FROM finding WHERE finding_id='F-001'").fetchone()
    assert row == ("shop", 639, fingerprint(finding()))

def test_index_run_rejects_missing_or_malformed_report(tmp_path):
    con = connect(tmp_path / "t.db")
    with pytest.raises(TriageError): index_run(con, tmp_path / "nope")
    bad = tmp_path / "bad"; (bad / "report").mkdir(parents=True)
    (bad / "report/security-report.json").write_text('{"run_id": "r"}')
    with pytest.raises(TriageError): index_run(con, bad)

def test_mark_requires_indexed_finding_and_reason(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    with pytest.raises(TriageError): add_mark(con, "run-1", "F-404", "ok")
    for reason in ("", "   "):
        with pytest.raises(TriageError): add_mark(con, "run-1", "F-001", reason)
    out = add_mark(con, "run-1", "F-001", "Compensating control: WAF rule 12")
    m = out["mark"]
    assert out["created"] and m["status"] == "accepted_risk" and m["application"] == "shop"
    assert m["fingerprint"] == fingerprint(finding()) and m["imported_from_export"] is False and m["withdrawn_at"] is None
    assert set(m) == {"mark_id", "application", "fingerprint", "origin_run_id", "origin_finding_id", "status",
                      "reason", "marked_at", "imported_from_export", "withdrawn_at"}

def test_one_active_mark_per_fingerprint_and_withdraw(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    first = add_mark(con, "run-1", "F-001", "reason A")["mark"]
    again = add_mark(con, "run-1", "F-001", "reason B")
    assert again == {"mark": first, "created": False}
    withdrawn = withdraw_mark(con, first["mark_id"])
    assert withdrawn["withdrawn_at"] is not None
    with pytest.raises(TriageError): withdraw_mark(con, first["mark_id"])
    with pytest.raises(TriageError): withdraw_mark(con, "no-such-id")
    assert add_mark(con, "run-1", "F-001", "reason C")["created"]       # re-accept after withdraw
    assert len(list_marks(con, "shop")) == 1 and len(list_marks(con, "shop", include_withdrawn=True)) == 2
    assert list_marks(con, "other") == []

def test_marks_cannot_be_deleted_or_rewritten(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    mid = add_mark(con, "run-1", "F-001", "reason")["mark"]["mark_id"]
    for sql in ("DELETE FROM mark", "UPDATE mark SET reason='x'", "UPDATE mark SET status='false_alarm'"):
        with pytest.raises(sqlite3.DatabaseError): con.execute(sql)
    withdraw_mark(con, mid)
    with pytest.raises(sqlite3.DatabaseError): con.execute("UPDATE mark SET withdrawn_at=NULL")

def test_cli_mark_list_withdraw_json_contract(tmp_path):
    base = scan(tmp_path, [finding()]); db = tmp_path / "t.db"
    run = lambda *a: subprocess.run([sys.executable, str(ROOT / "scripts/triage_store.py"), "--db", str(db), *a],
                                    capture_output=True, text=True, env={**os.environ, "VULNOPS_CONFIG_PATH": str(ROOT / "config.toml.example")})
    r = run("mark", "--run", str(base), "--finding", "F-001", "--reason", "accepted by risk board")
    assert r.returncode == 0, r.stdout + r.stderr
    mid = json.loads(r.stdout)["mark"]["mark_id"]
    assert [m["mark_id"] for m in json.loads(run("list", "--application", "shop").stdout)["marks"]] == [mid]
    assert json.loads(run("withdraw", mid).stdout)["withdrawn_at"]
    bad = run("mark", "--run", str(base), "--finding", "F-001", "--reason", " ")
    assert bad.returncode == 1 and "error" in json.loads(bad.stdout)
```

- [ ] **Step 2: Run them to verify they fail**

Run: `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest tests/test_triage_store.py -q`
Expected: the 6 new tests FAIL with `ImportError`/`AttributeError` (no `index_run`); Task 1's 7 still pass.

- [ ] **Step 3: Implement**
  - `index_run`: read only `scan_base/"report/security-report.json"`. It must be a dict with string `run_id`, string `repository` and a list `findings`; otherwise raise `TriageError` naming the path. Every finding needs `id`, `title`, `finding_kind`, `root_causes`. Use `INSERT OR REPLACE` per finding (completed bundles are immutable, so replacing writes identical values; it also refreshes rows if the fingerprint version is ever bumped). `cwe_relations` is stored as JSON text (`"[]"` when absent). Open the report read-only with `open(..., "rb")` and never create anything under `scan_base`.
  - `add_mark`: strip the reason, then reject an empty one with `TriageError` before SQL (the `CHECK` is the backstop). Look up `(run_id, finding_id)` in `finding`, raising `TriageError("finding <id> of run <run> is not indexed")` if it's missing. Return the existing active mark for `(application, fingerprint)` with `created: False`. Otherwise insert with `uuid4().hex`, `marked_at` defaulting to UTC ISO-8601 with `Z`, and commit.
  - `withdraw_mark`: `UPDATE … SET withdrawn_at=? WHERE mark_id=? AND withdrawn_at IS NULL`. If no row changed, raise `TriageError` ("unknown mark" vs "already withdrawn"). Commit.
  - `list_marks`: order by `marked_at, mark_id`.
  - CLI: `argparse` subcommands. `--db` goes through `resolve_db_path(root, args.db)`, where `root = Path(__file__).resolve().parents[1]`. Catch `TriageError` → `{"error": ...}`, exit 1. `index` prints `{"runs": [<index_run results>]}`; `list` prints `{"marks": [...]}`.
  - `AGENTS.md` §15: add the row `| \`triage_store.py\` | Sole writer of \`triage/triage.db\`: CWE catalog, finding fingerprints and accepted-risk marks (withdrawn, never deleted) |`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest tests/test_triage_store.py -q`
Expected: 13 passed

- [ ] **Step 5: Commit**

```bash
git add scripts/triage_store.py tests/test_triage_store.py AGENTS.md
git commit -m "feat(triage): index completed runs and add/withdraw/list accepted-risk marks"
```

---

### Task 3: Importing marks exported from browser mode

**Files:**
- Modify: `scripts/triage_store.py`
- Modify: `tests/test_triage_store.py`

**Interfaces:**
- Consumes: Task 2's `add_mark` (with `marked_at=` and `imported=True`), `index_run`, `list_marks`.
- Produces:
  - `EXPORT_SCHEMA = "vulnops.triage-export.v1"`
  - `import_marks(con, document: dict) -> dict` → `{"imported": [mark_id, ...], "merged": [mark_id, ...], "withdrawn": [mark_id, ...], "skipped": ["marks[i]", ...]}`. Raises `TriageError` listing every problem (including a `withdrawn_at` that is neither a string nor null); on error nothing is written. All writes happen in one transaction. Per item, keyed by the indexed finding's `(application, fingerprint)`; timestamps compare as ISO-8601 UTC `Z` strings:
    - `withdrawn_at` non-null: if an active mark exists with `marked_at <= withdrawn_at`, it is withdrawn with that `withdrawn_at` and its `mark_id` is listed under `withdrawn`. Otherwise nothing happens.
    - `withdrawn_at` null: if there is no active mark but a withdrawn mark whose `withdrawn_at` is later than the item's `marked_at`, no mark is created and `"marks[i]"` is listed under `skipped`. Otherwise a new mark is created (`imported`) or the existing active mark is reported (`merged`).
  - CLI `import <file.json> [--run <scan_base>]...` (indexes the given runs first, then imports). Prints the result object.
  - Export file shape (plan 3's browser writer must produce exactly this):

```json
{"schema": "vulnops.triage-export.v1", "exported_at": "2026-11-26T10:00:00Z",
 "marks": [{"origin_run_id": "run-1", "origin_finding_id": "F-001", "fingerprint": "v1:<64 hex>",
            "reason": "accepted by risk board", "marked_at": "2026-11-20T09:00:00Z", "withdrawn_at": null}]}
```

- [ ] **Step 1: Write the failing tests**

```python
def export(*marks): return {"schema": "vulnops.triage-export.v1", "exported_at": "2026-11-26T10:00:00Z", "marks": list(marks)}
def item(**over):
    i = {"origin_run_id": "run-1", "origin_finding_id": "F-001", "fingerprint": fingerprint(finding()),
         "reason": "accepted by risk board", "marked_at": "2026-11-20T09:00:00Z", "withdrawn_at": None}
    i.update(over); return i

def test_import_creates_imported_marks_preserving_marked_at(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    out = import_marks(con, export(item()))
    [m] = list_marks(con, "shop")
    assert out == {"imported": [m["mark_id"]], "merged": []}
    assert m["imported_from_export"] is True and m["marked_at"] == "2026-11-20T09:00:00Z"

def test_import_merges_duplicates_by_fingerprint(tmp_path):
    con = connect(tmp_path / "t.db")
    index_run(con, scan(tmp_path / "a", [finding()], run_id="run-1"))
    index_run(con, scan(tmp_path / "b", [finding(root_causes=[{**finding()["root_causes"][0], "line": 80}])], run_id="run-2"))
    existing = add_mark(con, "run-1", "F-001", "local")["mark"]["mark_id"]
    out = import_marks(con, export(item(), item(origin_run_id="run-2")))   # same fingerprint, two runs
    assert out == {"imported": [], "merged": [existing, existing]}
    assert len(list_marks(con, include_withdrawn=True)) == 1

def test_import_rejects_fingerprint_mismatch_and_unknown_origin(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    with pytest.raises(TriageError) as err:
        import_marks(con, export(item(), item(fingerprint="v1:" + "0" * 64), item(origin_finding_id="F-404"), item(reason="  ")))
    msg = str(err.value)
    assert "marks[1]" in msg and "marks[2]" in msg and "marks[3]" in msg and "marks[0]" not in msg
    assert list_marks(con, include_withdrawn=True) == []                    # atomic: nothing imported

def test_import_rejects_wrong_schema_and_skips_withdrawn(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    for doc in ({"schema": "other", "marks": []}, {"schema": "vulnops.triage-export.v1"}, []):
        with pytest.raises(TriageError): import_marks(con, doc)
    assert import_marks(con, export(item(withdrawn_at="2026-11-21T00:00:00Z"))) == {"imported": [], "merged": []}

def test_cli_import_indexes_runs_first(tmp_path):
    base = scan(tmp_path, [finding()]); db = tmp_path / "t.db"; f = tmp_path / "marks.json"
    f.write_text(json.dumps(export(item())))
    r = subprocess.run([sys.executable, str(ROOT / "scripts/triage_store.py"), "--db", str(db), "import", str(f), "--run", str(base)],
                       capture_output=True, text=True, env={**os.environ, "VULNOPS_CONFIG_PATH": str(ROOT / "config.toml.example")})
    assert r.returncode == 0, r.stdout + r.stderr
    assert len(json.loads(r.stdout)["imported"]) == 1
```

- [ ] **Step 2: Run them to verify they fail**

Run: `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest tests/test_triage_store.py -q`
Expected: the 5 new tests FAIL (no `import_marks`); 13 earlier pass.

- [ ] **Step 3: Implement `import_marks`.** Validate first, write second:
  - The document must be a dict with `schema == EXPORT_SCHEMA` and a list `marks`.
  - For each `marks[i]`, collect `"marks[i]: <problem>"` for each of these:
    - a missing or non-string field;
    - an empty reason;
    - an origin not in `finding`;
    - an exported fingerprint that differs from the indexed row's.
  - Items with a non-null `withdrawn_at` follow the withdrawal rule in the Interfaces block above; a newer local withdrawal makes an import `skipped`.
  - If any problem was found, raise one `TriageError` joining all of them.
  - Otherwise, in a single transaction (`with con:`), call the insert path of `add_mark(..., marked_at=item["marked_at"], imported=True)` for each item. Collect `created` IDs into `imported` and existing ones into `merged`. Factor `add_mark`'s insert so it doesn't commit mid-transaction (one private `_add_mark(con, …)` used by both).
  - CLI `import`: read the file as JSON (malformed JSON → `TriageError`), run `index_run` for each `--run`, then `import_marks`.

- [ ] **Step 4: Run the full test file and the CWE tests**

Run: `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest tests/test_triage_store.py tests/test_cwe_catalog.py tests/test_cwe_relations.py -q`
Expected: all pass (18 in `test_triage_store.py`)

- [ ] **Step 5: Commit**

```bash
git add scripts/triage_store.py tests/test_triage_store.py
git commit -m "feat(triage): import accepted-risk marks exported from browser mode"
```
