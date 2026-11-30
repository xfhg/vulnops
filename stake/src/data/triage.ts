import type { AssessmentSummary, FindingRecord, FindingSummary } from '../domain/types';
import { readJson } from '../app/state';

export interface TriageMark { mark_id: string; application: string; fingerprint: string; origin_run_id: string; origin_finding_id: string; status: 'accepted_risk'; reason: string; marked_at: string; imported_from_export: boolean; withdrawn_at: string | null }
export interface TriageEntry { run_id: string; finding_id: string; application: string; fingerprint: string; mark: TriageMark | null }
export interface ImportResult { imported: string[]; merged: string[]; withdrawn: string[]; skipped: string[] }
export interface TriageSource {
  readonly runtime: 'local' | 'browser';
  entries(signal?: AbortSignal): Promise<TriageEntry[]>;
  accept(finding: FindingRecord, application: string, reason: string): Promise<TriageMark>;
  withdraw(markId: string): Promise<TriageMark>;
  importMarks?(document: unknown): Promise<ImportResult>;
  exportMarks?(): Promise<Blob>;
}

export const entryKey = (runId: string, findingId: string) => `${runId}\u0000${findingId}`;
export const canMark = (finding: FindingSummary, assessments: AssessmentSummary[]) =>
  finding.origin === 'assessed' && ['audit', 'advantage'].includes(assessments.find(a => a.id === finding.runId)?.kind ?? '');

export function httpTriage(generation: () => string): TriageSource {
  const call = async <T,>(url: string, body?: unknown, signal?: AbortSignal): Promise<T> => {
    const headers: Record<string, string> = { Accept: 'application/json', 'X-Stake-Workspace': generation() };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    return readJson<T>(await fetch(url, { signal, headers, ...(body !== undefined ? { method: 'POST', body: JSON.stringify(body) } : {}) }));
  };
  return {
    runtime: 'local',
    entries: async signal => (await call<{ findings: TriageEntry[] }>('/api/triage', undefined, signal)).findings,
    accept: async (finding, _application, reason) => (await call<{ mark: TriageMark }>('/api/triage/marks', { runId: finding.runId, findingId: finding.id, reason })).mark,
    withdraw: markId => call<TriageMark>(`/api/triage/marks/${encodeURIComponent(markId)}/withdraw`, {}),
    importMarks: document => call<ImportResult>('/api/triage/import', document),
  };
}
