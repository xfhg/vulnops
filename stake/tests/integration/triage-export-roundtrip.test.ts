import 'fake-indexeddb/auto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { BrowserTriageStore } from '../../src/data/triage-browser';
import { triageCall } from '../../server/triage';
import { writePair } from '../fixtures/bundles';

let temporary: string;
beforeEach(async () => { temporary = await mkdtemp(join(tmpdir(), 'stake-roundtrip-')); vi.stubEnv('STAKE_TRIAGE_DB', join(temporary, 'triage.db')); });
afterEach(async () => { vi.unstubAllEnvs(); await rm(temporary, { recursive: true, force: true }); });

it('a browser export imports into triage_store without fingerprint mismatch', async () => {
  const pair = await writePair(join(temporary, 'bundles'));
  const report = JSON.parse(await readFile(join(pair.ordinary.root, 'report/security-report.json'), 'utf8'));
  const raw = report.findings.find((f: any) => f.id === 'F-001');
  const store = new BrowserTriageStore({ name: 'roundtrip' });
  await store.accept({ id: 'F-001', runId: report.run_id, raw } as never, report.repository, 'Compensating control');
  const stdin = await (await store.exportMarks()).text();
  const result = await triageCall<{ imported: string[] }>(['import', '-', '--run', pair.ordinary.root], { stdin });
  expect(result.imported).toHaveLength(1);
});
