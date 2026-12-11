// Local manual-testing launcher: @stake's synthetic report pair plus CWE relations. Not a test.
import { readFile, rm, writeFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { writePair } from '../fixtures/bundles.js';

const root = process.env.STAKE_DEMO_DIR ?? '/tmp/stake-cwe-demo';
await rm(root, { recursive: true, force: true });
await mkdir(root, { recursive: true });
const pair = await writePair(root);
const rel = (cwe_id: number | null, extra: Record<string, unknown> = {}) => ({
  cwe_id, role: 'primary', primitive_id: null, source: 'model', rationale: 'Synthetic CWE rationale.',
  evidence_refs: ['storefront/src/orders.ts:42'], review: 'confirmed', corrected_from: null, catalog_version: '4.18', ...extra });
const cwe: Record<string, unknown[]> = {
  'F-001': [rel(287, { role: 'step', primitive_id: 'P-1' }), rel(639, { role: 'step', primitive_id: 'P-2' })],
  'F-002': [rel(null, { review: 'no_precise_cwe', evidence_refs: [] })],
  'F-003': [rel(639, { review: 'corrected', corrected_from: 284 })],
};
// Part 4: accepted-risk matches as finalize_accepted_risk writes them.
const ar = (review: string, review_reason: string, origin_finding_id: string) => ({
  mark_id: `M-${origin_finding_id}`, match: 'confirmed', reason: 'Same root cause and sink as the marked finding.', review, review_reason,
  mark_reason: 'Internal-only admin tool; compensating network control.', marked_at: '2026-11-20T10:00:00Z',
  origin_run_id: 'storefront-2026-11-20', origin_finding_id });
const accepted: Record<string, unknown> = {
  'F-001': ar('holds', 'Same finding, impact unchanged.', 'F-007'),
  'F-003': ar('needs_rereview', 'Severity rose from medium to high.', 'F-002'),
};
for (const run of [pair.ordinary.root, pair.advantage.root]) {
  for (const file of ['report/security-report.json', 'final-verification/findings.json']) {
    const path = join(run, file);
    const doc = JSON.parse(await readFile(path, 'utf8'));
    for (const f of doc.findings) {
      if (cwe[f.id]) f.cwe_relations = cwe[f.id];
      if (accepted[f.id]) f.accepted_risk = accepted[f.id];
    }
    if (doc.summary) Object.assign(doc.summary, { accepted_risk: 1, accepted_risk_needs_rereview: 1 });
    await writeFile(path, JSON.stringify(doc));
  }
}
// Same CWE line format scripts/render-report.py writes, so the Markdown view shows part 1's output.
const link = (id: number) => `[CWE-${id}](https://cwe.mitre.org/data/definitions/${id}.html)`;
await writeFile(join(pair.ordinary.root, 'report/security-report.md'), [
  '# Synthetic assessment', '', 'Examples are inert and not executed.', '',
  '**Accepted risk (of all reported findings):** 1 | **Accepted risk needing re-review:** 1', '',
  '## F-001 A reusable approval session reaches another account’s order', '',
  `**CWE:** P-1: ${link(287)} Improper Authentication (confirmed); P-2: ${link(639)} Authorization Bypass Through User-Controlled Key (confirmed)`, '',
  '**Accepted risk:** Internal-only admin tool; compensating network control. — previously accepted as storefront-2026-11-20/F-007; still holds: Same finding, impact unchanged.', '',
  '## F-002 External order callback requires deployment evidence', '', '**CWE:** no precise CWE', '',
  '## F-003 Reviewed order export scope is limited to one account', '',
  `**CWE:** ${link(639)} Authorization Bypass Through User-Controlled Key (corrected from ${link(284)})`, '',
  '**Accepted risk (needs re-review):** Internal-only admin tool; compensating network control. — previously accepted as storefront-2026-11-20/F-002; changed: Severity rose from medium to high.', ''].join('\n'));
console.log(`Ordinary run: ${pair.ordinary.root}\nAdvantage run: ${pair.advantage.root}`);
const child = spawn(process.execPath, ['dist-server/cli.js', 'serve', '--run', pair.ordinary.root, '--run', pair.advantage.root, '--port', process.env.PORT ?? '43179', '--no-open'],
  { stdio: 'inherit', env: { ...process.env, STAKE_CONFIG_DIR: join(root, 'settings'), STAKE_TRIAGE_DB: join(root, 'triage.db') } });
process.on('SIGINT', () => child.kill('SIGTERM'));
process.on('SIGTERM', () => child.kill('SIGTERM'));
child.once('exit', (code) => process.exit(code ?? 0));
