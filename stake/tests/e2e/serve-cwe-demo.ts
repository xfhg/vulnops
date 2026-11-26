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
for (const run of [pair.ordinary.root, pair.advantage.root]) {
  for (const file of ['report/security-report.json', 'final-verification/findings.json']) {
    const path = join(run, file);
    const doc = JSON.parse(await readFile(path, 'utf8'));
    for (const f of doc.findings) if (cwe[f.id]) f.cwe_relations = cwe[f.id];
    await writeFile(path, JSON.stringify(doc));
  }
}
// Same CWE line format scripts/render-report.py writes, so the Markdown view shows part 1's output.
const link = (id: number) => `[CWE-${id}](https://cwe.mitre.org/data/definitions/${id}.html)`;
await writeFile(join(pair.ordinary.root, 'report/security-report.md'), [
  '# Synthetic assessment', '', 'Examples are inert and not executed.', '',
  '## F-001 A reusable approval session reaches another account’s order', '',
  `**CWE:** P-1: ${link(287)} Improper Authentication (confirmed); P-2: ${link(639)} Authorization Bypass Through User-Controlled Key (confirmed)`, '',
  '## F-002 External order callback requires deployment evidence', '', '**CWE:** no precise CWE', '',
  '## F-003 Reviewed order export scope is limited to one account', '',
  `**CWE:** ${link(639)} Authorization Bypass Through User-Controlled Key (corrected from ${link(284)})`, ''].join('\n'));
console.log(`Ordinary run: ${pair.ordinary.root}\nAdvantage run: ${pair.advantage.root}`);
const child = spawn(process.execPath, ['dist-server/cli.js', 'serve', '--run', pair.ordinary.root, '--run', pair.advantage.root, '--port', process.env.PORT ?? '43179', '--no-open'],
  { stdio: 'inherit', env: { ...process.env, STAKE_CONFIG_DIR: join(root, 'settings'), STAKE_TRIAGE_DB: join(root, 'triage.db') } });
process.on('SIGINT', () => child.kill('SIGTERM'));
process.on('SIGTERM', () => child.kill('SIGTERM'));
child.once('exit', (code) => process.exit(code ?? 0));
