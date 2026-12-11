import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import { EXEMPT_SQL } from '../src/policy/decider';
import { SERVED_ONE_SQL } from '../src/policy/exempt-live';
import type { Env } from '../src/types';

const e = env as unknown as Env;

// Per-request queries must probe this package's rows, never scan the project's whole serve_log window.
async function plan(sql: string, binds: unknown[]): Promise<string> {
  const { results } = await e.DB.prepare(`EXPLAIN QUERY PLAN ${sql}`).bind(...binds).all<{ detail: string }>();
  return results.map((r) => r.detail).join('\n');
}

describe('query plans', () => {
  it('the stored-path security-fix query reads serve_log by its primary key, not the day index', async () => {
    const p = await plan(EXEMPT_SQL, ['go', 'x', 'p', '2026-11-11', 200]);
    expect(p).not.toContain('idx_serve_log_day');
    expect(p).toMatch(/serve_log_1 \(project_id=\? AND eco=\? AND name=\?/);
  });

  it("one package's served versions read by the primary key", async () => {
    const p = await plan(SERVED_ONE_SQL, ['p', 'go', 'x', '2026-11-11']);
    expect(p).not.toContain('idx_serve_log_day');
    expect(p).toMatch(/serve_log_1 \(project_id=\? AND eco=\? AND name=\?/);
  });
});
