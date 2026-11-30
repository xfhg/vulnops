// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom/vitest';
import { normalizeWorkspace } from '../src/domain';
import AcceptRisk from '../src/features/findings/AcceptRisk';
import { ReportSourcesSheet } from '../src/features/settings/ReportSources';
import { canMark, entryKey, type TriageMark } from '../src/data/triage';
import { makeFinding, makePublication } from './fixtures/bundles';
import type { WorkspaceSourceState } from '../src/domain/sources';

afterEach(cleanup);
const finding = normalizeWorkspace([makePublication({ runId: 'r', findings: [makeFinding()] })]).findings[0];
const mark: TriageMark = { mark_id: 'a'.repeat(32), application: 'app', fingerprint: 'f', origin_run_id: 'r', origin_finding_id: 'F-1', status: 'accepted_risk', reason: 'WAF rule', marked_at: '2026-01-01T00:00:00Z', imported_from_export: false, withdrawn_at: null };

describe('AcceptRisk', () => {
  it('accept requires a non-empty reason', async () => {
    const user = userEvent.setup(), onAccept = vi.fn().mockResolvedValue(undefined);
    render(<AcceptRisk finding={finding} mark={null} canMark onAccept={onAccept} onWithdraw={vi.fn()} />);
    await user.click(screen.getByRole('button', { name: 'Accept risk' }));
    const save = screen.getByRole('button', { name: 'Save' });
    expect(save).toBeDisabled();
    await user.type(screen.getByLabelText('Reason'), '   ');
    expect(save).toBeDisabled();
    await user.type(screen.getByLabelText('Reason'), 'WAF rule');
    await user.click(save);
    expect(onAccept).toHaveBeenCalledWith('WAF rule');
  });
  it('shows the accepted label and withdraws', async () => {
    const user = userEvent.setup(), onWithdraw = vi.fn().mockResolvedValue(undefined);
    render(<AcceptRisk finding={finding} mark={mark} canMark onAccept={vi.fn()} onWithdraw={onWithdraw} />);
    expect(screen.getByText('Accepted risk')).toBeInTheDocument();
    expect(screen.getByText('WAF rule')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Withdraw' }));
    expect(onWithdraw).toHaveBeenCalledWith(mark.mark_id);
  });
  it('no accept action on advantage or historical records', () => {
    const { unmount } = render(<AcceptRisk finding={finding} mark={null} canMark={false} onAccept={vi.fn()} onWithdraw={vi.fn()} />);
    expect(screen.queryByRole('button')).toBeNull();
    unmount();
    render(<AcceptRisk finding={finding} mark={mark} canMark={false} onAccept={vi.fn()} onWithdraw={vi.fn()} />);
    expect(screen.getByText('Accepted risk')).toBeInTheDocument();
    expect(screen.getByText('WAF rule')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Withdraw' })).toBeNull();
  });
  it('cancel closes the form and clears the reason', async () => {
    const user = userEvent.setup();
    render(<AcceptRisk finding={finding} mark={null} canMark onAccept={vi.fn()} onWithdraw={vi.fn()} />);
    await user.click(screen.getByRole('button', { name: 'Accept risk' }));
    await user.type(screen.getByLabelText('Reason'), 'draft');
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByLabelText('Reason')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Accept risk' }));
    expect(screen.getByLabelText('Reason')).toHaveValue('');
  });
  it('shows the server error inline', async () => {
    const user = userEvent.setup();
    render(<AcceptRisk finding={finding} mark={null} canMark onAccept={() => Promise.reject(new Error('finding F-9 of run r is not indexed'))} onWithdraw={vi.fn()} />);
    await user.click(screen.getByRole('button', { name: 'Accept risk' }));
    await user.type(screen.getByLabelText('Reason'), 'x');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/finding F-9 of run r is not indexed/)).toBeInTheDocument();
  });
});

describe('helpers', () => {
  it('entryKey and canMark', () => {
    expect(entryKey('r', 'F')).toBe('r\u0000F');
    const a = (kind: string) => [{ id: 'r', kind }] as never;
    expect(canMark({ runId: 'r', origin: 'assessed' } as never, a('audit'))).toBe(true);
    expect(canMark({ runId: 'r', origin: 'historical' } as never, a('audit'))).toBe(false);
    expect(canMark({ runId: 'r', origin: 'assessed' } as never, a('advantage'))).toBe(true);
    expect(canMark({ runId: 'r', origin: 'historical' } as never, a('advantage'))).toBe(false);
  });
});

describe('import marks', () => {
  const state: WorkspaceSourceState = { generation: 'g', sources: [], savedPair: null, origin: 'cli', loading: false, lastLoad: null, persistence: { status: 'not_applicable' }, diagnostics: [] };
  const setup = (onImportMarks: (d: unknown) => Promise<unknown>) => render(<ReportSourcesSheet open onOpenChange={() => {}} state={state} busy={false} onLoad={vi.fn()} onImportMarks={onImportMarks as never} />);
  it('shows the result counts', async () => {
    const user = userEvent.setup();
    const onImportMarks = vi.fn().mockResolvedValue({ imported: ['a'], merged: [], withdrawn: [], skipped: [] });
    setup(onImportMarks);
    await user.upload(screen.getByLabelText('Marks export file'), new File(['{"marks":[]}'], 'm.json', { type: 'application/json' }));
    await user.click(screen.getByRole('button', { name: 'Import marks' }));
    expect(await screen.findByText('1 imported, 0 merged, 0 withdrawn, 0 skipped')).toBeInTheDocument();
    expect(onImportMarks).toHaveBeenCalledWith({ marks: [] });
  });
  it('invalid JSON shows an error and does not import', async () => {
    const user = userEvent.setup(), onImportMarks = vi.fn();
    setup(onImportMarks);
    await user.upload(screen.getByLabelText('Marks export file'), new File(['nope'], 'm.json'));
    await user.click(screen.getByRole('button', { name: 'Import marks' }));
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(/not valid JSON/i));
    expect(onImportMarks).not.toHaveBeenCalled();
  });
});
