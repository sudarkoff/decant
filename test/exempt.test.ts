import { env } from 'cloudflare:workers';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { RequestCtx } from '../src/auth';
import { loadDecision } from '../src/policy/decider';
import { goModRequires, lowestFixes } from '../src/policy/exempt';
import type { Deps, Ecosystem, Env } from '../src/types';
import { fakeFetch, fixedClock, seedProject } from './helpers';

// Security fixes skip the cooldown (docs/superpowers/specs/2026-12-10-security-fix-exemption-design.md).

const NOW = '2026-12-10T12:00:00Z';
const YOUNG = new Date('2026-12-09T00:00:00Z'); // inside the 7-day cooldown
let e: Env;

beforeAll(() => {
  e = env as unknown as Env;
});
afterEach(() => vi.restoreAllMocks());

const rc = (projectId: string): RequestCtx => ({ projectId, ref: 'main', base: 'https://h' });
const deps = (): Deps => ({ fetch: fakeFetch({}), now: fixedClock(NOW) });

async function served(project: string, eco: Ecosystem, name: string, version: string, day = '2026-12-01') {
  await e.DB.prepare('INSERT OR IGNORE INTO serve_log (project_id, eco, name, version, day) VALUES (?, ?, ?, ?, ?)')
    .bind(project, eco, name, version, day)
    .run();
}

async function vuln(eco: Ecosystem, name: string, version: string, id: string, fixed: string[] | null) {
  await e.DB.prepare(
    "INSERT OR REPLACE INTO vulns (eco, name, version, id, severity, summary, checked_at, fixed_versions) VALUES (?, ?, ?, ?, 'high', '', '2026-12-01T00:00:00Z', ?)",
  )
    .bind(eco, name, version, id, fixed === null ? null : JSON.stringify(fixed))
    .run();
}

const pin = { publishTime: YOUNG, conflict: false };

describe('lowestFixes', () => {
  it('maps each installed version to the lowest fix above it, ignoring MAL- ids and unknown lists', () => {
    const m = lowestFixes(
      [
        { version: '1.2.0', id: 'GHSA-a', fixed: '["1.2.5","1.3.1","2.0.0"]' },
        { version: '1.2.0', id: 'MAL-1', fixed: '["1.2.7"]' },
        { version: '1.2.0', id: 'GHSA-b', fixed: null },
        { version: '1.2.0', id: 'GHSA-c', fixed: 'not json' },
      ],
      'npm',
    );
    expect([...m.keys()]).toEqual(['1.2.5']);
    expect(m.get('1.2.5')).toEqual({ rule: 'lowest-fix', advisory: 'GHSA-a', installed: '1.2.0' });
  });
});

describe('goModRequires', () => {
  it('reads block and single-line requires, drops comments, skips replace and exclude', () => {
    const r = goModRequires(`module golang.org/x/net

go 1.24.0

require golang.org/x/crypto v0.45.0 // first one wins
require (
\tgolang.org/x/sync v0.18.0
\tgolang.org/x/sys v0.38.0 // indirect
\t"golang.org/x/text" v0.31.0
)

replace golang.org/x/term => golang.org/x/term v0.1.0
replace (
\tgolang.org/x/mod v0.1.0 => ./mod
)
exclude golang.org/x/tools v0.2.0
exclude (
\tgolang.org/x/tools v0.3.0
)
`);
    expect(Object.fromEntries(r)).toEqual({
      'golang.org/x/crypto': 'v0.45.0',
      'golang.org/x/sync': 'v0.18.0',
      'golang.org/x/sys': 'v0.38.0',
      'golang.org/x/text': 'v0.31.0',
    });
  });
});

describe('decider: stored security-fix exemptions', () => {
  it('exempts the lowest fix of an installed version, and nothing else', async () => {
    const p = 'ex-stored';
    await seedProject(e, p);
    const name = 'ex-stored-pkg';
    await served(p, 'npm', name, '1.2.0');
    await vuln('npm', name, '1.2.0', 'GHSA-low', ['1.2.5', '1.3.0', '1.1.9']);
    // A fix for a version this project never installed.
    await vuln('npm', name, '0.9.0', 'GHSA-other', ['0.9.4']);
    // A MAL- record with a "fix" listed never counts.
    await vuln('npm', name, '1.2.0', 'MAL-2026-1', ['1.2.2']);
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const l = await loadDecision(e, deps(), rc(p), 'npm', name);
    expect(l.decide('1.2.5', pin)).toBe('allow'); // the lowest fix above 1.2.0
    expect(l.decide('1.3.0', pin)).toBe('hidden'); // a higher fix
    expect(l.decide('1.1.9', pin)).toBe('hidden'); // below the installed version
    expect(l.decide('0.9.4', pin)).toBe('hidden'); // never installed 0.9.0
    expect(l.decide('1.2.2', pin)).toBe('hidden'); // MAL- ids are ignored
    expect(log.mock.calls.flat().join('\n')).toMatch(
      /cooldown skipped: security fix project=ex-stored npm:ex-stored-pkg@1\.2\.5 rule=lowest-fix advisory=GHSA-low/,
    );
  });

  it('another project that installed the version, or an install older than 30 days, does not count', async () => {
    await seedProject(e, 'ex-other-a');
    await seedProject(e, 'ex-other-b');
    const name = 'ex-other-pkg';
    await served('ex-other-a', 'npm', name, '2.0.0');
    await served('ex-other-b', 'npm', name, '3.0.0', '2026-11-01'); // 39 days before NOW
    await vuln('npm', name, '2.0.0', 'GHSA-x', ['2.0.1']);
    await vuln('npm', name, '3.0.0', 'GHSA-y', ['3.0.1']);
    const b = await loadDecision(e, deps(), rc('ex-other-b'), 'npm', name);
    expect(b.decide('2.0.1', pin)).toBe('hidden');
    expect(b.decide('3.0.1', pin)).toBe('hidden');
    const a = await loadDecision(e, deps(), rc('ex-other-a'), 'npm', name);
    expect(a.decide('2.0.1', pin)).toBe('allow');
  });

  it('an exemption never beats a block or a conflict, and needs a pinned publish time', async () => {
    const p = 'ex-block';
    await seedProject(e, p);
    const name = 'ex-block-pkg';
    await served(p, 'npm', name, '1.0.0');
    await vuln('npm', name, '1.0.0', 'GHSA-z', ['1.0.1']);
    await e.DB.prepare("INSERT INTO global_blocks (eco, name, version, source, reason, at) VALUES ('npm', ?, '1.0.1', 'manual', 'bad', 'x')")
      .bind(name)
      .run();
    const l = await loadDecision(e, deps(), rc(p), 'npm', name);
    expect(l.decide('1.0.1', pin)).toBe('blocked');
    const name2 = 'ex-conflict-pkg';
    await served(p, 'npm', name2, '1.0.0');
    await vuln('npm', name2, '1.0.0', 'GHSA-z', ['1.0.1']);
    const l2 = await loadDecision(e, deps(), rc(p), 'npm', name2);
    expect(l2.decide('1.0.1', { publishTime: YOUNG, conflict: true })).toBe('blocked');
    expect(l2.decide('1.0.1', null)).toBe('hidden');
    expect(l2.decide('1.0.1', pin)).toBe('allow');
  });

  it('the read is driven by this project\'s installs, not by every vulns row of the package', async () => {
    const p = 'ex-bound';
    await seedProject(e, p);
    const name = 'ex-bound-pkg';
    // 400 advisory rows on versions this project never installed (other projects' history).
    await e.DB.prepare(
      `INSERT INTO vulns (eco, name, version, id, severity, summary, checked_at, fixed_versions)
       SELECT 'npm', ?1, '0.' || value || '.0', 'GHSA-n' || value, 'high', '', 'x', '["9.9.9"]' FROM json_each(?2)`,
    ).bind(name, JSON.stringify(Array.from({ length: 400 }, (_, i) => i))).run();
    await served(p, 'npm', name, '1.0.0');
    await vuln('npm', name, '1.0.0', 'GHSA-mine', ['1.0.1']);
    const rows: number[] = [];
    const db = e.DB;
    const spy: D1Database = Object.assign(Object.create(db) as D1Database, {
      batch: async (stmts: D1PreparedStatement[]) => {
        const res = await db.batch(stmts);
        for (const r of res) rows.push(r.meta.rows_read ?? 0);
        return res;
      },
    });
    const l = await loadDecision({ ...e, DB: spy }, deps(), rc(p), 'npm', name);
    expect(l.decide('1.0.1', pin)).toBe('allow');
    expect(Math.max(...rows)).toBeLessThan(20);
  });

  it('works for Go versions (fixed versions carry the v prefix)', async () => {
    const p = 'ex-go';
    await seedProject(e, p);
    const name = 'golang.org/x/ex-net';
    await served(p, 'go', name, 'v0.62.0');
    await vuln('go', name, 'v0.62.0', 'GO-2026-7051', ['v0.64.0', 'v0.70.0']);
    const l = await loadDecision(e, deps(), rc(p), 'go', name);
    expect(l.decide('v0.64.0', pin)).toBe('allow');
    expect(l.decide('v0.65.0', pin)).toBe('hidden');
  });
});
