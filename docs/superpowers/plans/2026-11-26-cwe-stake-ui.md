# @stake CWE Display and Accepted-Risk Marking Implementation Plan (plan 3 of 5)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** @stake shows each finding's CWEs as links to MITRE, filters findings by CWE, and lets a user accept a finding as a risk or withdraw that acceptance. Local mode writes through `triage_store.py`; browser mode saves marks in IndexedDB, exports them as a file, and local Settings imports that file.

**Architecture:**
- **CWE data:** the CWEs travel inside the existing finding records (`raw.cwe_relations`). Normalization adds a `cwes: number[]` summary field for badges and the filter.
- **Local mode:** the Node server gets four `/api/triage…` routes. Each spawns `scripts/triage_store.py` the same way `server/bridge.ts` spawns the read-only publication bridge, and the bridge stays untouched.
- **Browser mode:** a small IndexedDB store in its own database keeps marks. It computes the same fingerprint as Python, via Web Crypto, pinned by shared test vectors, so its export file imports cleanly.
- **Shared UI:** one `TriageSource` interface hides the two runtimes from the UI.

**Tech Stack:**
- @stake: React 18 + TypeScript, Vite, vitest (+ jsdom, @testing-library, fake-indexeddb), `idb` 8.
- Server: Node 22 `node:http` / `node:child_process`.
- Python 3.11 stdlib for the `triage_store.py` additions.

**Spec:** `docs/superpowers/specs/2026-11-26-cwe-mapping-accepted-risk-design.md`.
- Implements delivery steps 5–6 and §6 "@stake": CWE links, display, local mode, browser mode.
- Relies on §1 (mark shape) and §5 (triage database).

Builds on plan 2 (`scripts/triage_store.py`). Branch `feat/cwe-stake-ui`, a child of `feat/cwe-triage-db`.

## Global Constraints

- **CWE links:** every CWE ID shown links to `https://cwe.mitre.org/data/definitions/<id>.html`. The link is built from the validated integer ID at render time and never stored, and it opens with `target="_blank" rel="noopener noreferrer"`. Everything else stays offline.
- **Display:**
  - CWE badges on findings (table and detail header) and a CWE section in the finding detail.
  - A CWE filter in Findings.
  - For a marked finding, the label `Accepted risk: <reason>`, and each of its relations shows `CWE-<id> · risk accepted`.
- **A mark never hides a finding**: no filter or count changes because of marks. Severity and confirmed totals are untouched.
- **No author field.** The reason is required and non-empty. Marks are withdrawn, never deleted.
- **Local mode routes:** the server gets `POST /api/triage/marks` and `POST /api/triage/marks/<id>/withdraw` (plus `GET /api/triage` and `POST /api/triage/import`). They spawn `scripts/triage_store.py`. `publication_bridge.py` stays read-only and unchanged. The `server.ts` read-only rule lists these routes explicitly; every other non-GET request is still refused.
- **Browser mode:**
  - The same actions save to IndexedDB.
  - **Export marks** downloads `vulnops.triage-export.v1` JSON, with items `{origin_run_id, origin_finding_id, fingerprint, reason, marked_at, withdrawn_at}` and top-level `{schema, exported_at, marks}`.
  - **Import marks** in local Settings sends the file to `triage_store.py import`. The result has keys `imported, merged, withdrawn, skipped`.
- **Who can be marked:** marking (accept/withdraw) applies only to findings of an ordinary audit (`execution_kind: 'audit'`, `origin: 'assessed'`). Advantage findings are plan 5. Labels are shown on every record whose run/finding has an active mark.
- **Fingerprint:** `"v1:" + sha256(json.dumps([file, root_func, sink_func, finding_kind]))`, exactly as `triage_store.fingerprint` computes it, including Python's `ensure_ascii` and `", "` separators.
- **Constraints:**
  - No new npm or Python dependencies; no network at audit time.
  - Never create `config.toml`. Python tests run with `VULNOPS_CONFIG_PATH=config.toml.example`.
  - @stake tests run with `npm --prefix stake test` (vitest). `npm --prefix stake run typecheck` must pass.

## Decisions made in planning (flag at review)

- **Browser marks live in their own IndexedDB database** (`vulnops-stake-triage`, version 1, store `marks`). Adding a store to the existing archive database would mean bumping its version, and that database's code treats unknown versions as unsupported.
- **The server learns marks through a new `triage_store.py status` command.** The command indexes the given runs and returns every finding's fingerprint plus its active mark. A mark made in an earlier run therefore shows on the same finding in a later run in local mode. In browser mode a label appears only on the exact run/finding that was marked; cross-run matching there is out of scope, and plan 4 does it in Python.
- **Import via stdin:** `triage_store.py import -` reads the document from stdin, so the server never writes a temporary file.
- **Test database:** the env var `STAKE_TRIAGE_DB`, when set, is passed to `triage_store.py --db` so tests and the demo launcher use a throwaway database.
- **CWE names are not shown in @stake.** The catalog isn't shipped to the browser. The badge text is `CWE-<id>`, and the MITRE link gives the name.
- **Argparse errors:** the `triage_store.py` CLI reports them as usage text on stderr with exit 2. The server always builds valid arguments, so it maps any non-JSON failure to one generic error message.

## Review Focus

1. **A CWE ID that is not a positive integer in a hand-edited or legacy report** (`"CWE-89"`, `0`, `null`, `1.5`). Expected: no link is built, null shows "No precise CWE", and other values are ignored without crashing. Test: Task 2 `cwes ignores non-integer and null ids`, Task 3 `renders no link for invalid ids`.
2. **Python and TypeScript fingerprints drift apart** (unicode, backslashes, nested parentheses, odd whitespace). Expected: identical strings, so a browser export imports without a fingerprint mismatch. Test: Task 1 `test_fingerprint_vectors_match_committed_file` plus Task 2 `fingerprint matches every shared vector`.
3. **A blank or whitespace-only reason submitted from the UI**, in both runtimes. Expected: the form refuses it before any request, and the server/store also refuses it. Test: Task 5 `accept requires a non-empty reason`, Task 6 `rejects blank reason`.
4. **A forged cross-site POST to the triage routes, or a request with a stale workspace generation.** Expected: 403 (missing/mismatched Origin) or 409/428 (generation), the same as other routes, with no write. Test: Task 4 `triage writes require matching origin and current generation`.
5. **Accepting a finding from an Advantage run, or a historical copy.** Expected: no Accept button; the server rejects a forged request with 400. Test: Task 4 `rejects marks for non-audit runs`, Task 5 `no accept action on advantage or historical records`.

---

### Task 1: `triage_store.py` additions — `status`, `import -`, shared fingerprint vectors

**Files:**
- Modify: `scripts/triage_store.py`
- Modify: `tests/test_triage_store.py`
- Create: `stake/tests/fixtures/fingerprint-vectors.json`

**Interfaces:**
- Consumes (plan 2): `index_run(con, scan_base) -> {"run_id","application","indexed"}`, `fingerprint(finding) -> str`, `import_marks(con, document) -> {"imported","merged","withdrawn","skipped"}`, `_mark(row)`. Mark dict keys: `mark_id, application, fingerprint, origin_run_id, origin_finding_id, status, reason, marked_at, imported_from_export, withdrawn_at`.
- Produces:
  - `status(con, scan_bases: list[Path]) -> dict` → `{"findings": [{"run_id", "finding_id", "application", "fingerprint", "mark": <mark dict> | None}, ...]}`. One entry per finding of the given runs, ordered by `run_id, finding_id`. `mark` is the active mark for `(application, fingerprint)`, whichever run created it.
  - CLI `status --run <scan_base>...` prints that object.
  - CLI `import -` reads the JSON document from stdin. A file path still works.
  - `stake/tests/fixtures/fingerprint-vectors.json`: `{"vectors": [{"finding": {...}, "fingerprint": "v1:..."}]}`.

- [ ] **Step 1: Write the failing tests** in `tests/test_triage_store.py` (reuse the `finding()`/`scan()` helpers):

```python
VECTORS = ROOT / "stake/tests/fixtures/fingerprint-vectors.json"

def test_status_reports_fingerprints_and_cross_run_marks(tmp_path):
    con = connect(tmp_path / "t.db")
    a = scan(tmp_path / "a", [finding()], run_id="run-1")
    b = scan(tmp_path / "b", [finding(root_causes=[{**finding()["root_causes"][0], "line": 99}]), finding(id="F-002", finding_kind="secret")], run_id="run-2")
    index_run(con, a); mark = add_mark(con, "run-1", "F-001", "accepted")["mark"]
    out = status(con, [b])
    assert [(e["run_id"], e["finding_id"]) for e in out["findings"]] == [("run-2", "F-001"), ("run-2", "F-002")]
    assert out["findings"][0]["mark"] == mark and out["findings"][1]["mark"] is None
    assert out["findings"][0]["fingerprint"] == fingerprint(finding()) and out["findings"][0]["application"] == "shop"

def test_cli_status_and_import_from_stdin(tmp_path):
    base = scan(tmp_path, [finding()]); db = tmp_path / "t.db"
    doc = {"schema": "vulnops.triage-export.v1", "exported_at": "2026-11-26T10:00:00Z", "marks": [
        {"origin_run_id": "run-1", "origin_finding_id": "F-001", "fingerprint": fingerprint(finding()),
         "reason": "risk board", "marked_at": "2026-11-20T09:00:00Z", "withdrawn_at": None}]}
    cli = lambda *a, stdin=None: subprocess.run([sys.executable, str(ROOT / "scripts/triage_store.py"), "--db", str(db), *a],
        input=stdin, capture_output=True, text=True, env={**os.environ, "VULNOPS_CONFIG_PATH": str(ROOT / "config.toml.example")})
    r = cli("import", "-", "--run", str(base), stdin=json.dumps(doc))
    assert r.returncode == 0, r.stdout + r.stderr
    assert len(json.loads(r.stdout)["imported"]) == 1
    s = json.loads(cli("status", "--run", str(base)).stdout)
    assert s["findings"][0]["mark"]["reason"] == "risk board"

def test_fingerprint_vectors_match_committed_file():
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]
    assert len(vectors) >= 8
    for v in vectors:
        assert fingerprint(v["finding"]) == v["fingerprint"], v["finding"]
```

  The vectors file must cover at least these cases:
  - plain ASCII;
  - a non-ASCII root scope (`"créer_commande"`);
  - an astral character in the file name (`"src/😀.py"`);
  - a Windows path `".\\src\\a.py"` and a `"./src/a.py"` path;
  - nested parentheses `"a(x).b(y)"`;
  - a scope of only parameters `"(x)"`;
  - whitespace runs including a tab and `" "` and `" "`;
  - no sink in `trace`;
  - each `finding_kind` (`code`, `dependency`, `secret`, `chain`).

  Each `finding` holds only the fields the fingerprint reads: `root_causes[0].file`, `root_causes[0].scope`, `trace[].kind/scope`, `finding_kind`.

- [ ] **Step 2: Run them to verify they fail**

Run: `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest tests/test_triage_store.py -q -k "status or vectors"`
Expected: FAIL (`status` not defined; vectors file missing)

- [ ] **Step 3: Implement**
  - `status`: call `index_run` for each base, then select the rows from `finding` for those run IDs, left-joined to the active `mark` on `(application, fingerprint)`.
  - CLI `status`: `--run` is required and repeatable.
  - `import`: when the path argument is `-`, read `sys.stdin`.
  - Generate the vectors file once with a short throwaway script that calls `triage_store.fingerprint`, then commit the file. The file is the shared contract; don't commit the generator.

- [ ] **Step 4: Run tests**

Run: `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest tests/test_triage_store.py -q`
Expected: all pass

- [ ] **Step 5: Commit**

```bash
git add scripts/triage_store.py tests/test_triage_store.py stake/tests/fixtures/fingerprint-vectors.json
git commit -m "feat(triage): status command, import from stdin and shared fingerprint vectors"
```

---

### Task 2: CWE summary field, CWE filter, TypeScript fingerprint

**Files:**
- Modify: `stake/src/domain/types.ts` (`FindingSummary.cwes`, `FindingFilters.cwe`, `CweRelation`)
- Modify: `stake/src/domain/normalize.ts` (fill `cwes` where `attackSummary` is set, ~line 179)
- Modify: `stake/src/domain/filters.ts`
- Modify: `stake/server/server.ts` (add `'cwe'` to the `/api/findings` filter key list)
- Create: `stake/src/domain/cwe.ts`
- Create: `stake/src/domain/fingerprint.ts`
- Test: `stake/tests/domain.test.ts` (add cases), `stake/tests/fingerprint.test.ts` (new)

**Interfaces:**
- Produces:
  - `interface CweRelation { cwe_id: number | null; role: 'primary' | 'step' | 'advisory' | string; primitive_id?: string | null; source?: string; review?: string; corrected_from?: number | null; rationale?: string }` in `types.ts`.
  - `FindingSummary.cwes: number[]`: distinct positive-integer `cwe_id`s from `raw.cwe_relations`, in first-seen order, `[]` when absent.
  - `FindingFilters.cwe?: string`: a decimal CWE ID. A finding matches when `cwes` includes it.
  - `cwe.ts`: `cweRelations(raw: RawFinding): CweRelation[]` (only object entries, `[]` otherwise), `isCweId(value: unknown): value is number` (positive safe integer), `cweUrl(id: number): string` → `https://cwe.mitre.org/data/definitions/${id}.html`.
  - `fingerprint.ts`: `fingerprint(raw: RawFinding): Promise<string>`, matching Python `triage_store.fingerprint` byte for byte.

- [ ] **Step 1: Write the failing tests**

`stake/tests/fingerprint.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import vectors from './fixtures/fingerprint-vectors.json';
import { fingerprint } from '../src/domain/fingerprint';
describe('fingerprint', () => {
  it('matches every shared vector', async () => {
    for (const v of vectors.vectors) expect(await fingerprint(v.finding as never)).toBe(v.fingerprint);
  });
});
```

Additions to `stake/tests/domain.test.ts` (use the file's existing normalize helpers and `makeFinding`):
```ts
it('cwes lists distinct integer ids from cwe_relations', () => {
  // relations: 639 primary, 639 step, null no_precise, 287 step  → cwes [639, 287]
});
it('cwes ignores non-integer and null ids', () => {
  // cwe_id values "CWE-89", 0, -1, 1.5, null, and a non-object entry → cwes []
});
it('filters by cwe without changing other results', () => {
  // filterFindings(list, { cwe: '639' }) keeps only findings whose cwes include 639; { cwe: 'all' } and {} keep all
});
it('cweUrl builds the MITRE definition link', () => {
  expect(cweUrl(89)).toBe('https://cwe.mitre.org/data/definitions/89.html');
});
```

- [ ] **Step 2: Run them to verify they fail**

Run: `npm --prefix stake test -- tests/fingerprint.test.ts tests/domain.test.ts`
Expected: FAIL (modules or fields missing)

- [ ] **Step 3: Implement**
  - **`fingerprint.ts`** follows the Python algorithm exactly:
    - Python whitespace is the set `[\t\n\v\f\r\x1c-\x1f \x85\xa0  -     　]`. Collapse runs to one space, trim with the same set, then remove one trailing `\([^()]*\)$`, then trim again.
    - `file`: replace `\` with `/` and drop one leading `./`.
    - `sink`: the first `trace` entry with `kind === 'sink'`, else `""`.
    - Payload: `'[' + [file, rootFunc, sinkFunc, kind].map(pyJson).join(', ') + ']'`.
    - `pyJson(s)` is `JSON.stringify(s)` with every UTF-16 code unit `>= 0x80` replaced by `\\u` plus 4 lowercase hex digits.
    - Hash with `crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload))` and output lowercase hex with the `v1:` prefix.
  - Enable `resolveJsonModule` in `stake/tsconfig.json` only if the JSON import fails typecheck; otherwise leave the config alone.
  - Add `'cwe'` to the filter key list in `server.ts` `/api/findings`.

- [ ] **Step 4: Run tests and typecheck**

Run: `npm --prefix stake test -- tests/fingerprint.test.ts tests/domain.test.ts && npm --prefix stake run typecheck`
Expected: PASS, typecheck clean

- [ ] **Step 5: Commit**

```bash
git add stake/src/domain stake/server/server.ts stake/tests/fingerprint.test.ts stake/tests/domain.test.ts
git commit -m "feat(stake): CWE summary field, CWE filter and fingerprint matching triage_store"
```

---

### Task 3: CWE display — badges, detail section, filter control

**Files:**
- Create: `stake/src/features/findings/CweRelations.tsx` (+ `cwe-relations.css` if styles are needed, using existing tokens from `theme.css`)
- Modify: `stake/src/features/findings/FindingHeader.tsx` (badges after the cohort badge)
- Modify: `stake/src/features/findings/FindingsTable.tsx` (CWE badges under the title in the Finding column)
- Modify: `stake/src/features/findings/SummaryPanel.tsx` (a "Weaknesses (CWE)" section)
- Modify: `stake/src/app/App.tsx` (a `cwe` route value in `filters`, the memo deps, `resetFilters`, and a `<select aria-label="Filter CWE">` whose options are the distinct `cwes` across `workspace.findings`, sorted numerically, labelled `CWE-<id>`)
- Test: `stake/tests/cwe-relations.test.tsx` (new, `// @vitest-environment jsdom`)

**Interfaces:**
- Consumes: Task 2 `cweRelations`, `isCweId`, `cweUrl`, `FindingSummary.cwes`.
- Produces:
  - `CweLink({ id }: { id: number })` → `<a href={cweUrl(id)} target="_blank" rel="noopener noreferrer">CWE-{id}</a>`.
  - `CweBadges({ ids }: { ids: number[] })`: one badge per ID, each containing a `CweLink`. Renders nothing for `[]`.
  - `CweRelationsPanel({ relations, accepted }: { relations: CweRelation[]; accepted: boolean })`. One row per relation:
    - `P-001:` prefix for a `step` relation with a `primitive_id`;
    - the link;
    - the review in human form;
    - `corrected from` plus a `CweLink` when `corrected_from` is valid;
    - `per advisory` when `source === 'advisory'`;
    - the rationale.
    - A null ID renders `No precise CWE`.
    - When `accepted`, each valid ID row appends ` · risk accepted`.
    - It renders nothing when `relations` is empty.
  - `FindingHeader` and `SummaryPanel` gain an optional prop `accepted?: boolean` (default `false`), passed through to `CweRelationsPanel`. Task 5 supplies it.

- [ ] **Step 1: Write the failing tests** in `stake/tests/cwe-relations.test.tsx`:

```tsx
it('links each CWE to MITRE in a new tab without referrer', () => {
  render(<CweBadges ids={[89, 639]} />);
  const link = screen.getByRole('link', { name: 'CWE-89' });
  expect(link).toHaveAttribute('href', 'https://cwe.mitre.org/data/definitions/89.html');
  expect(link).toHaveAttribute('target', '_blank');
  expect(link).toHaveAttribute('rel', 'noopener noreferrer');
});
it('renders relation rows: step prefix, corrected from, no precise, advisory', () => {
  render(<CweRelationsPanel accepted={false} relations={[
    { cwe_id: 287, role: 'step', primitive_id: 'P-1', review: 'confirmed', source: 'model' },
    { cwe_id: 639, role: 'primary', review: 'corrected', corrected_from: 284, source: 'model' },
    { cwe_id: null, role: 'primary', review: 'no_precise_cwe', source: 'model' },
    { cwe_id: 1333, role: 'advisory', review: 'confirmed', source: 'advisory' }]} />);
  expect(screen.getByText(/P-1:/)).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'CWE-284' })).toBeInTheDocument();
  expect(screen.getByText('No precise CWE')).toBeInTheDocument();
  expect(screen.getByText(/per advisory/)).toBeInTheDocument();
  expect(screen.queryByText(/risk accepted/)).toBeNull();
});
it('marks relations as risk accepted when the finding is accepted', () => {
  render(<CweRelationsPanel accepted relations={[{ cwe_id: 89, role: 'primary', review: 'confirmed' }]} />);
  expect(screen.getByText(/· risk accepted/)).toBeInTheDocument();
});
it('renders no link for invalid ids', () => {
  render(<CweRelationsPanel accepted={false} relations={[{ cwe_id: 'CWE-89' as never, role: 'primary' }, { cwe_id: 0, role: 'primary' }]} />);
  expect(screen.queryAllByRole('link')).toHaveLength(0);
});
it('renders nothing for empty relations and ids', () => {
  const { container } = render(<><CweBadges ids={[]} /><CweRelationsPanel accepted={false} relations={[]} /></>);
  expect(container).toBeEmptyDOMElement();
});
```

- [ ] **Step 2: Run them to verify they fail**

Run: `npm --prefix stake test -- tests/cwe-relations.test.tsx`
Expected: FAIL (module missing)

- [ ] **Step 3: Implement** the components and wire them into the header, table, summary panel and App filter. Reuse the existing `Badge` from `components/ui`.

- [ ] **Step 4: Run the full @stake suite and typecheck**

Run: `npm --prefix stake test && npm --prefix stake run typecheck`
Expected: all pass (previously 380 tests; existing snapshot or text assertions must not break)

- [ ] **Step 5: Commit**

```bash
git add stake/src stake/tests/cwe-relations.test.tsx
git commit -m "feat(stake): CWE badges with MITRE links, CWE section and CWE filter"
```

---

### Task 4: Local server triage routes

**Files:**
- Create: `stake/server/triage.ts`
- Modify: `stake/server/server.ts` (routes; the 405 `Allow` header and message)
- Modify: `stake/tests/e2e/serve-cwe-demo.ts` (set `STAKE_TRIAGE_DB` to `<demo dir>/triage.db` in the child env)
- Test: `stake/tests/integration/server-triage.test.ts` (new)

**Interfaces:**
- Consumes: Task 1 CLI (`status --run…`, `mark --run --finding --reason`, `withdraw <id>`, `import - --run…`), JSON on stdout, exit 0 or `{"error"}` exit 1. `coordinator.sources.sources: {inputPath, runId, kind}[]`.
- Produces:
  - `triageCall<T>(args: string[], options?: { stdin?: string; python?: string; timeoutMs?: number }): Promise<T>` in `server/triage.ts`:
    - spawns `python3 -B <repo>/scripts/triage_store.py [--db $STAKE_TRIAGE_DB] ...args`, with no shell and `STAKE_PYTHON` honoured;
    - stderr is discarded;
    - on exit 0 it parses and returns stdout;
    - on exit 1 with `{"error"}` it throws `TriageCallError(400, error)`;
    - anything else, or the 30 s timeout, throws `TriageCallError(500, 'The triage store could not complete the request.')`.
  - Routes (all behind the existing host/origin checks and the `X-Stake-Workspace` generation check; POST additionally requires `request.headers.origin === origin`):
    - `GET /api/triage` → `status --run <every audit source inputPath>` → `200 {findings:[...]}`. With no audit source → `200 {findings: []}` without spawning.
    - `POST /api/triage/marks` with JSON body `{runId, findingId, reason}` → the `runId` must be an audit source, else `400`. The reason must be a non-empty string after trim, else `400`. Runs `mark --run <its inputPath> --finding <findingId> --reason <reason>` → `200 {mark, created}`.
    - `POST /api/triage/marks/<markId>/withdraw` → the `markId` must match `^[0-9a-f]{32}$`, else `404`. Runs `withdraw <markId>` → `200 <mark>`.
    - `POST /api/triage/import` with a JSON body that is the export document → `import - --run <every audit inputPath>` with the body on stdin → `200 {imported, merged, withdrawn, skipped}`.
  - Request bodies are capped at 1 MiB (reuse or mirror the limit `sourceRequest` uses) and must parse as JSON objects, else `400`.

- [ ] **Step 1: Write the failing tests** in `stake/tests/integration/server-triage.test.ts`. Follow `tests/integration/server.test.ts`: its `serve()` and `workspaceFetch()` helpers, `writePair` from `tests/fixtures/bundles`, and `vi.stubEnv('STAKE_TRIAGE_DB', join(temporary, 'triage.db'))` in `beforeEach`.

```ts
it('accepts, lists and withdraws a mark for an audit finding', async () => {
  // POST /api/triage/marks {runId: 'audit-fixture', findingId: 'F-001', reason: 'Compensating WAF rule'} with Origin → 200, created true
  // GET /api/triage → entry for audit-fixture/F-001 has mark.reason 'Compensating WAF rule'; F-002 mark null
  // POST /api/triage/marks/<id>/withdraw → 200, withdrawn_at set; GET again → F-001 mark null
});
it('accept requires a non-empty reason', async () => { /* reason '   ' → 400, GET shows no mark */ });
it('rejects marks for non-audit runs', async () => { /* runId 'advantage-fixture' → 400 */ });
it('triage writes require matching origin and current generation', async () => {
  // POST without Origin → 403; with a foreign Origin → 403; with a stale X-Stake-Workspace → 409; GET without the header → 428
});
it('imports an export document through stdin', async () => {
  // build a vulnops.triage-export.v1 doc for audit-fixture/F-001, with the fingerprint taken from GET /api/triage → POST /api/triage/import → imported length 1
});
it('still refuses other non-GET requests', async () => { /* DELETE /api/findings → 405 */ });
```

  The fixture's audit run ID is `audit-fixture` and the Advantage run ID is `advantage-fixture` (`tests/fixtures/bundles.ts:54`, `writePair`).

- [ ] **Step 2: Run them to verify they fail**

Run: `npm --prefix stake test -- tests/integration/server-triage.test.ts`
Expected: FAIL (routes missing → 405/404)

- [ ] **Step 3: Implement** `triage.ts` (modelled on `bridge.ts`'s spawn/timeout/stdout handling) and the routes. Place the POST routes next to the existing `/api/workspace/sources` POST handler, after the generation check for `/api/` paths. Update the 405 branch so its message no longer claims only report sources can change, e.g. `'Only report sources and accepted-risk marks can be changed.'`.

- [ ] **Step 4: Run tests and typecheck**

Run: `npm --prefix stake test -- tests/integration && npm --prefix stake run typecheck`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add stake/server stake/tests/integration/server-triage.test.ts stake/tests/e2e/serve-cwe-demo.ts
git commit -m "feat(stake): local triage routes spawning triage_store.py"
```

---

### Task 5: Accept risk / Withdraw in the UI (local mode) and local import

**Files:**
- Create: `stake/src/data/triage.ts`
- Create: `stake/src/app/useTriage.ts`
- Create: `stake/src/features/findings/AcceptRisk.tsx`
- Modify: `stake/src/features/findings/FindingDetail.tsx`, `FindingHeader.tsx`, `FindingsTable.tsx`, `stake/src/app/App.tsx`
- Modify: `stake/src/features/settings/ReportSources.tsx` (an "Accepted-risk marks" section with a file input and an **Import marks** button, showing counts or the error)
- Modify: `stake/README.md` (a short "Accepted-risk marks" section covering local mode, browser export, and local import)
- Test: `stake/tests/accept-risk.test.tsx` (new, jsdom)

**Interfaces:**
- Consumes: Task 4 routes; Task 3 `accepted` prop.
- Produces in `src/data/triage.ts`:
  - `interface TriageMark { mark_id: string; application: string; fingerprint: string; origin_run_id: string; origin_finding_id: string; status: 'accepted_risk'; reason: string; marked_at: string; imported_from_export: boolean; withdrawn_at: string | null }`
  - `interface TriageEntry { run_id: string; finding_id: string; application: string; fingerprint: string; mark: TriageMark | null }`
  - `interface ImportResult { imported: string[]; merged: string[]; withdrawn: string[]; skipped: string[] }`
  - `interface TriageSource { readonly runtime: 'local' | 'browser'; entries(signal?: AbortSignal): Promise<TriageEntry[]>; accept(finding: FindingRecord, application: string, reason: string): Promise<TriageMark>; withdraw(markId: string): Promise<TriageMark>; importMarks?(document: unknown): Promise<ImportResult>; exportMarks?(): Promise<Blob> }`
  - `httpTriage(generation: () => string): TriageSource` (local mode; sends `X-Stake-Workspace` like `getJson`, `Content-Type: application/json`)
  - `entryKey(runId: string, findingId: string): string` → `` `${runId}\u0000${findingId}` ``
  - `canMark(finding: FindingSummary, assessments: AssessmentSummary[]): boolean` → `finding.origin === 'assessed'` and the run's assessment has `kind === 'audit'`
- Produces in `useTriage.ts`: `useTriage(source: TriageSource | null, generation: string | null) => { marks: Map<string, TriageMark>; error: string | null; accept(finding, application, reason): Promise<void>; withdraw(markId): Promise<void>; refresh(): void }`. It refreshes on mount, whenever `generation` changes, and after each accept/withdraw.
- `AcceptRisk({ finding, mark, canMark, onAccept, onWithdraw })` renders three states:
  - **with a mark:** `Accepted risk: <reason>`, plus a **Withdraw** button if `canMark`;
  - **without a mark and `canMark`:** an **Accept risk** button that reveals a labelled textarea `Reason` (required) and a **Save** button, disabled while the trimmed reason is empty;
  - **otherwise:** nothing.
  Errors from `onAccept`/`onWithdraw` are shown inline.
- `FindingsTable`: an `Accepted risk` badge in the Finding column when `marks` has the row's key. It gets a new optional prop `accepted?: (finding: FindingSummary) => boolean`.
- `application` for a finding = the `repository` of its run's assessment (`AssessmentSummary.repository`), falling back to `'unknown'`.

- [ ] **Step 1: Write the failing tests** in `stake/tests/accept-risk.test.tsx` with a fake `TriageSource` (in-memory) and `makeFinding`-based `FindingRecord`s (use whatever normalize helper the other jsdom tests use to build a `FindingRecord`):

```tsx
it('accept requires a non-empty reason', async () => {
  // Accept risk → Save disabled; type '   ' → still disabled; type 'WAF rule' → Save calls onAccept with 'WAF rule'
});
it('shows the accepted label and withdraws', async () => {
  // mark present → text 'Accepted risk: WAF rule'; Withdraw calls onWithdraw(mark_id)
});
it('no accept action on advantage or historical records', () => {
  // canMark false → no 'Accept risk' button; with a mark → label shown, no Withdraw
});
it('shows the server error inline', async () => { /* onAccept rejects with Error('finding F-9 of run r is not indexed') → that text visible */ });
it('import marks shows the result counts', async () => {
  // ReportSources accepted-risk section: choose a JSON file → importMarks called with parsed doc → '1 imported, 0 merged, 0 withdrawn, 0 skipped'
  // invalid JSON file → error text, importMarks not called
});
```

- [ ] **Step 2: Run them to verify they fail**

Run: `npm --prefix stake test -- tests/accept-risk.test.tsx`
Expected: FAIL (modules missing)

- [ ] **Step 3: Implement**
  - Wire `useTriage(httpTriage(...))` in `App.tsx` when not `browserMode`, building the `marks` map with `entryKey` from each entry that has a `mark`.
  - Pass `mark`, `canMark` and the handlers into `FindingDetail` → `FindingHeader` (render `AcceptRisk` under the summary) and `accepted={!!mark}` into `FindingHeader`/`SummaryPanel`.
  - Pass `accepted` into `FindingsTable`.
  - `ReportSources` import section: render it only when given an `onImportMarks` prop; App passes it in local mode. Read the file with `file.text()`, `JSON.parse` it, and call `onImportMarks`.

- [ ] **Step 4: Run the full @stake suite and typecheck**

Run: `npm --prefix stake test && npm --prefix stake run typecheck`
Expected: all pass

- [ ] **Step 5: Commit**

```bash
git add stake/src stake/tests/accept-risk.test.tsx stake/README.md
git commit -m "feat(stake): accept risk and withdraw in local mode, import marks in Settings"
```

---

### Task 6: Browser mode — IndexedDB marks and export

**Files:**
- Create: `stake/src/data/triage-browser.ts`
- Modify: `stake/src/app/App.tsx` (use the browser source when `browserMode`)
- Modify: `stake/src/features/settings/ArchiveSources.tsx` (an "Accepted-risk marks" line: `N active` and an **Export marks** button that downloads `vulnops-accepted-risk-<YYYY-MM-DD>.json`)
- Test: `stake/tests/triage-browser.test.ts` (new, `import 'fake-indexeddb/auto'`); `stake/tests/integration/triage-export-roundtrip.test.ts` (new)

**Interfaces:**
- Consumes: Task 2 `fingerprint`; Task 5 `TriageSource`, `TriageMark`, `TriageEntry`; Task 4 `triageCall` (round-trip test only).
- Produces:
  - `class BrowserTriageStore implements TriageSource` with `runtime = 'browser'`. Constructor `(options?: { name?: string })`; the default database name is `'vulnops-stake-triage'`, version 1, object store `'marks'` keyed by `mark_id`.
  - `accept(finding, application, reason)`:
    - trims the reason and throws `Error('A reason is required.')` if it's empty;
    - computes `fingerprint(finding.raw)`;
    - if an active mark (`withdrawn_at === null`) exists for `(application, fingerprint)`, returns it;
    - otherwise stores a new `TriageMark` with `mark_id` = 32 lowercase hex characters (from `crypto.randomUUID()` with dashes removed), `imported_from_export: false`, `marked_at` = ISO UTC string.
  - `withdraw(markId)` sets `withdrawn_at` once. It throws if the mark is unknown or already withdrawn, and never deletes.
  - `entries()` returns one `TriageEntry` per **active** stored mark, with `run_id`/`finding_id` taken from its origin.
  - `exportMarks()` returns a `Blob` (`application/json`) of `{schema: 'vulnops.triage-export.v1', exported_at, marks: [...]}`. The marks list contains every stored mark, withdrawn ones included, as `{origin_run_id, origin_finding_id, fingerprint, reason, marked_at, withdrawn_at}`.
  - `importMarks` is not implemented (import is local-only).

- [ ] **Step 1: Write the failing tests**

`stake/tests/triage-browser.test.ts`:
```ts
it('accepts once per fingerprint and returns the existing mark', async () => { /* accept twice on same finding → same mark_id; entries() length 1 */ });
it('rejects blank reason', async () => { /* '  ' → throws 'A reason is required.'; nothing stored */ });
it('withdraws once and never deletes', async () => { /* withdraw → withdrawn_at set; second withdraw throws; entries() empty; export still lists it with withdrawn_at */ });
it('exports the v1 document shape', async () => {
  // JSON.parse(await (await store.exportMarks()).text()) → schema 'vulnops.triage-export.v1', marks[0] keys exactly
  // ['origin_run_id','origin_finding_id','fingerprint','reason','marked_at','withdrawn_at']
});
it('survives reopening the database', async () => { /* new BrowserTriageStore({name}) sees the same marks */ });
```

`stake/tests/integration/triage-export-roundtrip.test.ts`:
```ts
it('a browser export imports into triage_store without fingerprint mismatch', async () => {
  // writePair(temp) → accept audit F-001 in BrowserTriageStore (finding built from the written report's raw finding, application = report.repository)
  // → exportMarks() → triageCall(['import', '-', '--run', ordinaryRoot], { stdin }) with STAKE_TRIAGE_DB stubbed → imported length 1
});
```

- [ ] **Step 2: Run them to verify they fail**

Run: `npm --prefix stake test -- tests/triage-browser.test.ts tests/integration/triage-export-roundtrip.test.ts`
Expected: FAIL (module missing)

- [ ] **Step 3: Implement** with `idb`'s `openDB`, mirroring `browser-store.ts`'s open-timeout and error mapping only as far as needed (an `unavailable` error message is enough). Wire it in `App.tsx` for `browserMode`. Trigger the download in `ArchiveSources` with an object URL and a temporary `<a download>`, revoking the URL afterwards.

- [ ] **Step 4: Run the full @stake suite, typecheck and the browser build**

Run: `npm --prefix stake test && npm --prefix stake run typecheck && npm --prefix stake run build:web`
Expected: all pass; the browser build succeeds

- [ ] **Step 5: Commit**

```bash
git add stake/src stake/tests/triage-browser.test.ts stake/tests/integration/triage-export-roundtrip.test.ts
git commit -m "feat(stake): browser-mode accepted-risk marks in IndexedDB with export"
```
