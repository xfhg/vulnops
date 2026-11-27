import { openDB, type DBSchema, type IDBPDatabase } from 'idb';
import { fingerprint } from '../domain/fingerprint';
import type { TriageEntry, TriageMark, TriageSource } from './triage';

export const TRIAGE_DB_NAME = 'vulnops-stake-triage';
interface Schema extends DBSchema { marks: { key: string; value: TriageMark } }

/** Browser-mode marks; exported as a file that local mode imports. */
export class BrowserTriageStore implements TriageSource {
  readonly runtime = 'browser' as const;
  private db?: Promise<IDBPDatabase<Schema>>;
  constructor(private readonly options: { name?: string } = {}) {
    // Detached references (e.g. passed as props) must keep working.
    for (const m of ['entries', 'accept', 'withdraw', 'exportMarks'] as const) this[m] = this[m].bind(this) as never;
  }
  private open() {
    return this.db ??= openDB<Schema>(this.options.name ?? TRIAGE_DB_NAME, 1, { upgrade: db => { db.createObjectStore('marks', { keyPath: 'mark_id' }); } })
      .catch(() => { this.db = undefined; throw new Error('Browser storage is unavailable. Allow site storage or try another browser, then retry.'); });
  }
  async entries(): Promise<TriageEntry[]> {
    return (await (await this.open()).getAll('marks')).filter(m => m.withdrawn_at === null)
      .map(mark => ({ run_id: mark.origin_run_id, finding_id: mark.origin_finding_id, application: mark.application, fingerprint: mark.fingerprint, mark }));
  }
  async accept(finding: Parameters<TriageSource['accept']>[0], application: string, reason: string): Promise<TriageMark> {
    const text = reason.trim();
    if (!text) throw new Error('A reason is required.');
    const fp = await fingerprint(finding.raw);
    const db = await this.open();
    const tx = db.transaction('marks', 'readwrite');
    const existing = (await tx.store.getAll()).find(m => m.application === application && m.fingerprint === fp && m.withdrawn_at === null);
    if (existing) {
      if (existing.origin_run_id === finding.runId && existing.origin_finding_id === finding.id) return existing;
      throw new Error(`Already accepted as ${existing.origin_run_id}/${existing.origin_finding_id}. Withdraw it there, or use local mode for cross-run labels.`);
    }
    const mark: TriageMark = { mark_id: crypto.randomUUID().replaceAll('-', ''), application, fingerprint: fp, origin_run_id: finding.runId, origin_finding_id: finding.id,
      status: 'accepted_risk', reason: text, marked_at: new Date().toISOString(), imported_from_export: false, withdrawn_at: null };
    await tx.store.add(mark); await tx.done;
    return mark;
  }
  async withdraw(markId: string): Promise<TriageMark> {
    const tx = (await this.open()).transaction('marks', 'readwrite');
    const mark = await tx.store.get(markId);
    if (!mark) throw new Error('Unknown mark.');
    if (mark.withdrawn_at !== null) throw new Error('Mark is already withdrawn.');
    const next = { ...mark, withdrawn_at: new Date().toISOString() };
    await tx.store.put(next); await tx.done;
    return next;
  }
  async exportMarks(): Promise<Blob> {
    const marks = (await (await this.open()).getAll('marks')).map(m => ({ origin_run_id: m.origin_run_id, origin_finding_id: m.origin_finding_id,
      fingerprint: m.fingerprint, reason: m.reason, marked_at: m.marked_at, withdrawn_at: m.withdrawn_at }));
    return new Blob([JSON.stringify({ schema: 'vulnops.triage-export.v1', exported_at: new Date().toISOString(), marks }, null, 2)], { type: 'application/json' });
  }
}
