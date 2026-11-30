import { describe, expect, it } from 'vitest';
import vectors from './fixtures/fingerprint-vectors.json';
import { fingerprint } from '../src/domain/fingerprint';
describe('fingerprint', () => {
  it('matches every shared vector', async () => {
    for (const v of vectors.vectors) expect(await fingerprint(v.finding as never)).toBe(v.fingerprint);
  });
});
