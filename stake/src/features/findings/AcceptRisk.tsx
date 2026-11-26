import { useId, useState } from 'react';
import type { FindingRecord } from '../../domain/types';
import type { TriageMark } from '../../data/triage';
import { Button } from '../../components/ui';

export default function AcceptRisk({ mark, canMark, onAccept, onWithdraw }: {
  finding: FindingRecord; mark: TriageMark | null; canMark: boolean;
  onAccept: (reason: string) => Promise<void>; onWithdraw: (markId: string) => Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  const id = useId();
  const run = async (action: () => Promise<void>) => {
    setError('');
    try { await action(); setOpen(false); setReason(''); } catch (e) { setError(e instanceof Error ? e.message : 'The request failed.'); }
  };
  if (!mark && !canMark) return null;
  return <div className="accept-risk">
    {mark ? <>
      <p>Accepted risk: {mark.reason}</p>
      {canMark && <Button variant="outline" size="sm" onClick={() => run(() => onWithdraw(mark.mark_id))}>Withdraw</Button>}
    </> : open ? <form onSubmit={event => { event.preventDefault(); void run(() => onAccept(reason.trim())); }}>
      <label htmlFor={id}>Reason</label>
      <textarea id={id} required value={reason} onChange={event => setReason(event.target.value)} />
      <Button type="submit" size="sm" disabled={!reason.trim()}>Save</Button>
    </form> : <Button variant="outline" size="sm" onClick={() => setOpen(true)}>Accept risk</Button>}
    {error && <p role="alert" className="error-text">{error}</p>}
  </div>;
}
