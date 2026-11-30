import { useCallback, useEffect, useMemo, useState } from 'react';
import { entryKey, type TriageEntry, type TriageMark, type TriageSource } from '../data/triage';
import type { FindingRecord } from '../domain/types';

export function useTriage(source: TriageSource | null, generation: string | null) {
  const [entries, setEntries] = useState<TriageEntry[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const refresh = useCallback(() => setTick(t => t + 1), []);
  useEffect(() => {
    if (!source || !generation) return;
    const controller = new AbortController();
    source.entries(controller.signal).then(value => { setEntries(value); setError(null); })
      .catch(e => { if (!controller.signal.aborted) setError(e instanceof Error ? e.message : 'Accepted-risk marks are unavailable.'); });
    return () => controller.abort();
  }, [source, generation, tick]);
  const marks = useMemo(() => new Map<string, TriageMark>(entries.flatMap(e => e.mark ? [[entryKey(e.run_id, e.finding_id), e.mark] as [string, TriageMark]] : [])), [entries]);
  const accept = useCallback(async (finding: FindingRecord, application: string, reason: string) => { await source!.accept(finding, application, reason); refresh(); }, [source, refresh]);
  const withdraw = useCallback(async (markId: string) => { await source!.withdraw(markId); refresh(); }, [source, refresh]);
  return { marks, error, accept, withdraw, refresh };
}
