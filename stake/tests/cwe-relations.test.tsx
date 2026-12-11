// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import { CweBadges, CweRelationsPanel } from '../src/features/findings/CweRelations';
afterEach(cleanup);

it('links each CWE to MITRE in a new tab without referrer', () => {
  render(<CweBadges ids={[89, 639]} />);
  const link = screen.getByRole('link', { name: 'CWE-89' });
  expect(link).toHaveAttribute('href', 'https://cwe.mitre.org/data/definitions/89.html');
  expect(link).toHaveAttribute('target', '_blank');
  expect(link).toHaveAttribute('rel', 'noopener noreferrer');
});
it('renders relation rows: step prefix, corrected from, no precise, advisory', () => {
  render(<CweRelationsPanel accepted={false} relations={[
    { cwe_id: 287, role: 'step', primitive_id: 'P-1', review: 'confirmed', source: 'model' },
    { cwe_id: 639, role: 'primary', review: 'corrected', corrected_from: 284, source: 'model' },
    { cwe_id: null, role: 'primary', review: 'no_precise_cwe', source: 'model' },
    { cwe_id: 1333, role: 'advisory', review: 'confirmed', source: 'advisory' }]} />);
  expect(screen.getByText(/P-1:/)).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'CWE-284' })).toBeInTheDocument();
  expect(screen.getByText('No precise CWE')).toBeInTheDocument();
  expect(screen.getByText(/per advisory/)).toBeInTheDocument();
  expect(screen.queryByText(/risk accepted/)).toBeNull();
});
it('marks relations as risk accepted when the finding is accepted', () => {
  render(<CweRelationsPanel accepted relations={[{ cwe_id: 89, role: 'primary', review: 'confirmed' }]} />);
  expect(screen.getByText(/· risk accepted/)).toBeInTheDocument();
});
it('marks a frozen relation as risk accepted even when the finding is not', () => {
  render(<CweRelationsPanel accepted={false} relations={[{ cwe_id: 89, role: 'primary', review: 'confirmed', frozen: { baseline_finding_id: 'F-1', mark_id: 'm' } }]} />);
  expect(screen.getAllByText(/confirmed · risk accepted/)).toHaveLength(1);
});
it('renders no link for invalid ids', () => {
  render(<CweRelationsPanel accepted={false} relations={[{ cwe_id: 'CWE-89' as never, role: 'primary' }, { cwe_id: 0, role: 'primary' }]} />);
  expect(screen.queryAllByRole('link')).toHaveLength(0);
});
it('renders nothing for empty relations and ids', () => {
  const { container } = render(<><CweBadges ids={[]} /><CweRelationsPanel accepted={false} relations={[]} /></>);
  expect(container).toBeEmptyDOMElement();
});
it('omits non-string review, rationale and primitive_id instead of crashing', () => {
  render(<CweRelationsPanel accepted={false} relations={[{ cwe_id: 89, role: 'step', primitive_id: 7, review: 5, rationale: { a: 1 } } as never]} />);
  expect(screen.getByRole('link', { name: 'CWE-89' })).toBeInTheDocument();
});
