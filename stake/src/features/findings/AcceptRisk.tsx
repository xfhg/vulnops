import { useId, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import type { FindingRecord } from '../../domain/types';
import type { TriageMark } from '../../data/triage';
import { Button } from '../../components/ui';
import './accept-risk.css';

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
  const cancel = () => { setOpen(false); setReason(''); setError(''); };
  if (!mark && !canMark) return null;
  return <div className="accept-risk">
    {mark ? <div className="accept-risk-mark">
      <ShieldCheck size={16} aria-hidden="true" />
      <div className="accept-risk-text"><strong>Accepted risk</strong><p>{mark.reason}</p></div>
      {canMark && <Button variant="outline" size="sm" onClick={() => run(() => onWithdraw(mark.mark_id))}>Withdraw</Button>}
    </div> : open ? <form className="accept-risk-form" onSubmit={event => { event.preventDefault(); void run(() => onAccept(reason.trim())); }}>
      <label htmlFor={id}>Reason</label>
      <textarea id={id} required rows={3} autoFocus placeholder="Why is this risk accepted? For example, a compensating control." value={reason} onChange={event => setReason(event.target.value)} />
      <div className="accept-risk-actions">
        <Button type="submit" size="sm" disabled={!reason.trim()}>Save</Button>
        <Button type="button" variant="ghost" size="sm" onClick={cancel}>Cancel</Button>
      </div>
    </form> : <Button variant="outline" size="sm" onClick={() => setOpen(true)}><ShieldCheck size={14} aria-hidden="true" />Accept risk</Button>}
    {error && <p role="alert" className="error-text">{error}</p>}
  </div>;
}
