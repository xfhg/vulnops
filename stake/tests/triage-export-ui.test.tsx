// @vitest-environment jsdom
import 'fake-indexeddb/auto';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import { ArchiveSourceForm, type ArchiveState } from '../src/features/settings/ArchiveSources';
import { BrowserTriageStore } from '../src/data/triage-browser';
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

it('Export marks downloads through a store wired the way App wires it', async () => {
  const source = new BrowserTriageStore({ name: 'export-ui' });
  const create = vi.fn((_: Blob) => 'blob:x'), revoke = vi.fn();
  Object.assign(URL, { createObjectURL: create, revokeObjectURL: revoke });
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  const state: ArchiveState = { generation: 'g', phase: 'empty', error: '' };
  render(<ArchiveSourceForm state={state} onImport={vi.fn()} onRemove={vi.fn()} onCancel={vi.fn()} markCount={0} onExportMarks={() => source.exportMarks!()} />);
  await userEvent.click(screen.getByRole('button', { name: 'Export marks' }));
  await waitFor(() => expect(revoke).toHaveBeenCalledWith('blob:x'));
  expect(create.mock.calls[0][0]).toBeInstanceOf(Blob);
  expect(screen.queryByRole('alert')).toBeNull();
});
