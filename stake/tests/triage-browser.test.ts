import 'fake-indexeddb/auto';
import { describe, expect, it } from 'vitest';
import { BrowserTriageStore } from '../src/data/triage-browser';
import { makeFinding } from './fixtures/bundles';

const finding = (id = 'F-001') => ({ id, runId: 'audit-fixture', raw: makeFinding({ id }) }) as never;
let n = 0;
const open = () => { const name = `triage-${n++}`; return { name, store: new BrowserTriageStore({ name }) }; };

describe('BrowserTriageStore', () => {
  it('accepts once per fingerprint and returns the existing mark', async () => {
    const { store } = open();
    const a = await store.accept(finding(), 'app', ' reason ');
    const b = await store.accept(finding(), 'app', 'other');
    expect(b.mark_id).toBe(a.mark_id);
    expect(a.mark_id).toMatch(/^[0-9a-f]{32}$/);
    expect(a.reason).toBe('reason');
    expect(await store.entries()).toHaveLength(1);
  });
  it('rejects accepting an equal-fingerprint finding that is already marked elsewhere', async () => {
    const { store } = open();
    const a = await store.accept(finding('F-001'), 'app', 'r');
    expect((await store.accept(finding('F-001'), 'app', 'r')).mark_id).toBe(a.mark_id);
    await expect(store.accept(finding('F-002'), 'app', 'r')).rejects.toThrow('Already accepted as audit-fixture/F-001. Withdraw it there, or use local mode for cross-run labels.');
  });
  it('rejects blank reason', async () => {
    const { store } = open();
    await expect(store.accept(finding(), 'app', '  ')).rejects.toThrow('A reason is required.');
    expect(await store.entries()).toHaveLength(0);
  });
  it('withdraws once and never deletes', async () => {
    const { store } = open();
    const m = await store.accept(finding(), 'app', 'r');
    expect((await store.withdraw(m.mark_id)).withdrawn_at).toBeTruthy();
    await expect(store.withdraw(m.mark_id)).rejects.toThrow();
    await expect(store.withdraw('nope')).rejects.toThrow();
    expect(await store.entries()).toHaveLength(0);
    const doc = JSON.parse(await (await store.exportMarks()).text());
    expect(doc.marks[0].withdrawn_at).toBeTruthy();
  });
  it('exports the v1 document shape', async () => {
    const { store } = open();
    await store.accept(finding(), 'app', 'r');
    const blob = await store.exportMarks();
    expect(blob.type).toBe('application/json');
    const doc = JSON.parse(await blob.text());
    expect(doc.schema).toBe('vulnops.triage-export.v1');
    expect(Object.keys(doc.marks[0])).toEqual(['origin_run_id', 'origin_finding_id', 'fingerprint', 'reason', 'marked_at', 'withdrawn_at']);
  });
  it('survives reopening the database', async () => {
    const { name, store } = open();
    const m = await store.accept(finding(), 'app', 'r');
    const again = await new BrowserTriageStore({ name }).entries();
    expect(again.map(e => e.mark?.mark_id)).toEqual([m.mark_id]);
    expect(again[0]).toMatchObject({ run_id: 'audit-fixture', finding_id: 'F-001', application: 'app' });
  });
});
