import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createStakeServer, type StakeServer } from '../../server/server';
import { writePair } from '../fixtures/bundles';

let temporary: string;
let servers: StakeServer[];
beforeEach(async () => {
  temporary = await mkdtemp(join(tmpdir(), 'stake-triage-')); servers = [];
  vi.stubEnv('STAKE_CONFIG_DIR', join(temporary, 'settings'));
  vi.stubEnv('STAKE_TRIAGE_DB', join(temporary, 'triage.db'));
});
afterEach(async () => { vi.unstubAllEnvs(); await Promise.all(servers.map((s) => s.close())); await rm(temporary, { recursive: true, force: true }); });

async function setup() {
  const pair = await writePair(join(temporary, 'bundles'));
  const staticRoot = join(temporary, 'web');
  await mkdir(staticRoot, { recursive: true });
  await writeFile(join(staticRoot, 'index.html'), '<!doctype html>');
  const server = await createStakeServer({ runs: [pair.ordinary.root, pair.advantage.root], staticRoot });
  servers.push(server);
  const generation = async () => (await (await fetch(`${server.url}/api/workspace`)).json()).generation as string;
  const call = async (path: string, init: { method?: string; body?: unknown; origin?: string | null; generation?: string | null } = {}) => {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (init.origin !== null && (init.method ?? 'GET') !== 'GET') headers.Origin = init.origin ?? server.url;
    const g = init.generation === undefined ? await generation() : init.generation;
    if (g) headers['X-Stake-Workspace'] = g;
    const response = await fetch(`${server.url}${path}`, { method: init.method ?? 'GET', headers, body: init.body === undefined ? undefined : JSON.stringify(init.body) });
    return { status: response.status, json: await response.json() as any };
  };
  return { server, call };
}
const mark = (reason: string, runId = 'audit-fixture') => ({ method: 'POST', body: { runId, findingId: 'F-001', reason } });

describe('triage routes', () => {
  it('accepts, lists and withdraws a mark for an audit finding', async () => {
    const { call } = await setup();
    const created = await call('/api/triage/marks', mark('Compensating WAF rule'));
    expect(created.status).toBe(200);
    expect(created.json.created).toBe(true);
    const list = await call('/api/triage');
    const entry = (id: string) => list.json.findings.find((f: any) => f.run_id === 'audit-fixture' && f.finding_id === id);
    expect(entry('F-001').mark.reason).toBe('Compensating WAF rule');
    expect(entry('F-002').mark).toBeNull();
    const withdrawn = await call(`/api/triage/marks/${created.json.mark.mark_id}/withdraw`, { method: 'POST' });
    expect(withdrawn.status).toBe(200);
    expect(withdrawn.json.withdrawn_at).toBeTruthy();
    const after = await call('/api/triage');
    expect(after.json.findings.find((f: any) => f.finding_id === 'F-001').mark).toBeNull();
  });

  it('accept requires a non-empty reason', async () => {
    const { call } = await setup();
    expect((await call('/api/triage/marks', mark('   '))).status).toBe(400);
    expect((await call('/api/triage')).json.findings.every((f: any) => f.mark === null)).toBe(true);
  });

  it('accepts marks for Advantage findings and lists them in status', async () => {
    const { call } = await setup();
    const created = await call('/api/triage/marks', { method: 'POST', body: { runId: 'advantage-fixture', findingId: 'F-060', reason: 'Edge filter' } });
    expect(created.status).toBe(200);
    const list = await call('/api/triage');
    expect(list.json.findings.find((f: any) => f.run_id === 'advantage-fixture' && f.finding_id === 'F-060').mark.reason).toBe('Edge filter');
  });

  it('rejects marks for unknown runs and bad mark ids', async () => {
    const { call } = await setup();
    expect((await call('/api/triage/marks', mark('x', 'no-such-run'))).status).toBe(400);
    expect((await call('/api/triage/marks/nothex/withdraw', { method: 'POST' })).status).toBe(404);
  });

  it('triage writes require matching origin and current generation', async () => {
    const { call } = await setup();
    expect((await call('/api/triage/marks', { ...mark('x'), origin: null })).status).toBe(403);
    expect((await call('/api/triage/marks', { ...mark('x'), origin: 'http://evil.invalid' })).status).toBe(403);
    expect((await call('/api/triage/marks', { ...mark('x'), generation: 'stale' })).status).toBe(409);
    expect((await call('/api/triage/marks', { ...mark('x'), generation: null })).status).toBe(428);
    expect((await call('/api/triage', { generation: null })).status).toBe(428);
  });

  it('imports an export document through stdin', async () => {
    const { call } = await setup();
    const fingerprint = (await call('/api/triage')).json.findings.find((f: any) => f.finding_id === 'F-001').fingerprint;
    const doc = { schema: 'vulnops.triage-export.v1', marks: [{ origin_run_id: 'audit-fixture', origin_finding_id: 'F-001', fingerprint, reason: 'Imported risk', marked_at: '2026-01-01T00:00:00Z', withdrawn_at: null }] };
    const imported = await call('/api/triage/import', { method: 'POST', body: doc });
    expect(imported.status).toBe(200);
    expect(imported.json.imported).toHaveLength(1);
  });

  it('still refuses other non-GET requests', async () => {
    const { call } = await setup();
    expect((await call('/api/findings', { method: 'DELETE' })).status).toBe(405);
  });

  it('advertises POST for write paths and stores dash-leading reasons', async () => {
    const { server, call } = await setup();
    for (const [path, allow] of [['/api/triage/marks', 'POST'], ['/api/triage/import', 'POST'], [`/api/triage/marks/${'a'.repeat(32)}/withdraw`, 'POST'], ['/api/triage', 'GET, HEAD']] as const) {
      const response = await fetch(`${server.url}${path}`, { method: 'PUT' });
      expect([response.status, response.headers.get('allow')]).toEqual([405, allow]);
    }
    expect((await call('/api/triage/marks', mark('-WAF'))).status).toBe(200);
  });
});
