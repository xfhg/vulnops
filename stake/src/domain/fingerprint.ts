import type { RawFinding } from './types';

// Python str.isspace() set; JS \s differs (do not use it).
const WS = '\\u0009\\u000a\\u000b\\u000c\\u000d\\u001c\\u001d\\u001e\\u001f\\u0020\\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
const runs = new RegExp(`[${WS}]+`, 'g'), edges = new RegExp(`^[${WS}]+|[${WS}]+$`, 'g');
const func = (scope: string): string => scope.replace(runs, ' ').replace(edges, '').replace(/\([^()]*\)$/, '').replace(edges, '');
// Python json.dumps default: ensure_ascii, lowercase hex per UTF-16 unit.
const pyJson = (s: string): string => JSON.stringify(s).replace(/[\u0080-￿]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

/** Must match scripts/triage_store.py fingerprint() byte for byte. */
export async function fingerprint(raw: RawFinding): Promise<string> {
  const root = (raw.root_causes as { file: string; scope: string }[])[0];
  const sink = ((raw.trace as { kind?: string; scope: string }[] | undefined) ?? []).find(t => t.kind === 'sink');
  const file = root.file.replace(/\\/g, '/').replace(/^\.\//, '');
  const payload = `[${[file, func(root.scope), sink ? func(sink.scope) : '', String(raw.finding_kind)].map(pyJson).join(', ')}]`;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload)));
  return 'v1:' + Array.from(digest, b => b.toString(16).padStart(2, '0')).join('');
}
