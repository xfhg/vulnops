import type { CweRelation, RawFinding } from './types';

export const cweRelations = (raw: RawFinding): CweRelation[] =>
  Array.isArray(raw.cwe_relations) ? raw.cwe_relations.filter((row): row is CweRelation => !!row && typeof row === 'object' && !Array.isArray(row)) : [];
export const isCweId = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
export const cweUrl = (id: number): string => `https://cwe.mitre.org/data/definitions/${id}.html`;
