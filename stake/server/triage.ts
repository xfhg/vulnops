import { spawn } from 'node:child_process';
import { resolve } from 'node:path';
import { packageRoot } from './bridge.js';

export class TriageCallError extends Error { constructor(public status: number, message: string) { super(message); } }
const GENERIC = 'The triage store could not complete the request.';
const script = resolve(packageRoot, '../scripts/triage_store.py');

/** triage_store.py over pipes; no shell, stderr discarded. */
export function triageCall<T>(args: string[], options: { stdin?: string; python?: string; timeoutMs?: number } = {}): Promise<T> {
  return new Promise((resolveResult, reject) => {
    const db = process.env.STAKE_TRIAGE_DB;
    const child = spawn(options.python ?? process.env.STAKE_PYTHON ?? 'python3',
      ['-B', script, ...(db ? ['--db', db] : []), ...args], {
        env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1', PYTHONNOUSERSITE: '1' },
        stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true,
      });
    const chunks: Buffer[] = [];
    let settled = false;
    const finish = (error?: Error, value?: T) => {
      if (settled) return;
      settled = true; clearTimeout(timer);
      if (error) reject(error); else resolveResult(value as T);
    };
    const timer = setTimeout(() => { child.kill('SIGKILL'); finish(new TriageCallError(500, GENERIC)); }, options.timeoutMs ?? 30_000);
    child.stdout.on('data', (chunk: Buffer) => chunks.push(chunk));
    child.stderr.resume();
    child.on('error', () => finish(new TriageCallError(500, GENERIC)));
    child.stdin.on('error', () => { /* Reported by close/error. */ });
    child.on('close', (code) => {
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as T & { error?: unknown };
        if (code === 0) return finish(undefined, parsed);
        if (code === 1 && typeof parsed?.error === 'string') return finish(new TriageCallError(400, parsed.error));
      } catch { /* fall through */ }
      finish(new TriageCallError(500, GENERIC));
    });
    child.stdin.end(options.stdin ?? '');
  });
}
