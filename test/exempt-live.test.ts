import { env } from 'cloudflare:workers';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { handle } from '../src/index';
import { REFRESH_TTL_MS } from '../src/policy/exempt-live';
import type { Deps, Ecosystem, Env } from '../src/types';
import { fakeFetch, seedProject } from './helpers';

// The live paths of the security-fix exemption: a direct request for a version still in cooldown refreshes
// the package's advisories from OSV (rate-limited), and for Go also the requirements of exempt fixes.

const REG = 'https://registry.npmjs.org';
const PROXY = 'https://proxy.golang.org';
const OSV = 'https://api.osv.dev';
const OLD = '2026-11-01T00:00:00.000Z';
const YOUNG = '2026-12-09T00:00:00.000Z'; // inside the 7-day cooldown
const T0 = Date.parse('2026-12-10T12:00:00Z');

let e: Env;
beforeAll(() => {
  e = env as unknown as Env;
});
afterEach(() => vi.restoreAllMocks());

type Routes = Record<string, Response | ((r: Request) => Response | Promise<Response>)>;
/** OSV's answer for one query (Go versions without the 'v', as OSV takes them): advisory ids. */
type Osv = { up: boolean; vulns: (eco: string, name: string, version: string) => string[] };

function osvRoutes(osv: Osv, records: Record<string, unknown>): Routes {
  const r: Routes = {
    [`${OSV}/v1/querybatch`]: async (req) => {
      if (!osv.up) return new Response('down', { status: 503 });
      const { queries } = (await req.json()) as { queries: { package: { name: string; ecosystem: string }; version: string }[] };
      return new Response(
        JSON.stringify({
          results: queries.map((q) => {
            const ids = osv.vulns(q.package.ecosystem, q.package.name, q.version);
            return ids.length ? { vulns: ids.map((id) => ({ id })) } : {};
          }),
        }),
      );
    },
  };
  for (const [id, rec] of Object.entries(records)) r[`${OSV}/v1/vulns/${id}`] = () => (osv.up ? new Response(JSON.stringify(rec)) : new Response('down', { status: 503 }));
  return r;
}

const record = (id: string, ecosystem: string, name: string, fixed: string) => ({
  id,
  summary: 's',
  affected: [{ package: { ecosystem, name }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed }] }] }],
});

async function served(project: string, eco: Ecosystem, name: string, version: string, day = '2026-12-01') {
  await e.DB.prepare('INSERT OR IGNORE INTO serve_log (project_id, eco, name, version, day) VALUES (?, ?, ?, ?, ?)')
    .bind(project, eco, name, version, day)
    .run();
}

function client(token: string, routes: Routes) {
  let t = T0;
  const f = fakeFetch(routes);
  const deps: Deps = { fetch: f, now: () => new Date(t) };
  const get = async (path: string) => {
    const pending: Promise<unknown>[] = [];
    const ctx = { waitUntil: (p: Promise<unknown>) => void pending.push(p), passThroughOnException() {} } as unknown as ExecutionContext;
    const r = await handle(new Request(`https://h${path}`, { headers: { authorization: `Bearer ${token}` } }), e, deps, ctx);
    const body = await r.text();
    while (pending.length) await Promise.allSettled(pending.splice(0));
    return { status: r.status, body };
  };
  const osvCalls = () => f.calls.filter((u) => u.startsWith(OSV)).length;
  return { get, f, osvCalls, at: (ms: number) => void (t = T0 + ms) };
}

/** An npm package with 1.0.0 (old), 1.0.1 and 1.1.0 (young). */
function npmRoutes(name: string): Routes {
  const times: Record<string, string> = { '1.0.0': OLD, '1.0.1': YOUNG, '1.1.0': YOUNG };
  const url = (v: string) => `${REG}/${name}/-/${name}-${v}.tgz`;
  const versions = Object.fromEntries(Object.keys(times).map((v) => [v, { name, version: v, dist: { tarball: url(v), shasum: 'x' } }]));
  const full = { name, 'dist-tags': { latest: '1.1.0' }, versions, time: { created: OLD, modified: YOUNG, ...times } };
  const r: Routes = { [`${REG}/${name}`]: () => new Response(JSON.stringify(full)) };
  for (const v of Object.keys(times)) r[url(v)] = () => new Response('tgz', { headers: { 'content-length': '3' } });
  return r;
}

describe('live path: npm tarball', () => {
  it('a fix OSV lists for an installed version is served; a newer version still waits; the refresh happens once', async () => {
    const project = 'lv-npm';
    const tok = (await seedProject(e, project)).read;
    const name = 'lv-pkg';
    await served(project, 'npm', name, '1.0.0');
    const osv: Osv = { up: true, vulns: (_, n, v) => (n === name && v === '1.0.0' ? ['GHSA-lv'] : []) };
    const c = client(tok, { ...npmRoutes(name), ...osvRoutes(osv, { 'GHSA-lv': record('GHSA-lv', 'npm', name, '1.0.1') }) });
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});

    expect((await c.get(`/npm/${name}/-/${name}-1.0.1.tgz`)).status).toBe(200);
    expect(log.mock.calls.flat().join('\n')).toMatch(/cooldown skipped: security fix project=lv-npm npm:lv-pkg@1\.0\.1 rule=lowest-fix advisory=GHSA-lv/);
    // The refresh wrote the row the cron would write.
    const row = await e.DB.prepare("SELECT fixed_versions FROM vulns WHERE eco = 'npm' AND name = ? AND version = '1.0.0' AND id = 'GHSA-lv'")
      .bind(name)
      .first<{ fixed_versions: string }>();
    expect(JSON.parse(row!.fixed_versions)).toEqual(['1.0.1']);

    const before = c.osvCalls();
    expect(await c.get(`/npm/${name}/-/${name}-1.1.0.tgz`)).toMatchObject({ status: 404, body: expect.stringContaining('in cooldown') });
    expect(c.osvCalls()).toBe(before); // rate-limited: no new OSV call
  });

  it('fetches advisory records with bounded concurrency (at most 4 at once)', async () => {
    const project = 'lv-par';
    const tok = (await seedProject(e, project)).read;
    const name = 'lv-par-pkg';
    await served(project, 'npm', name, '1.0.0');
    const ids = Array.from({ length: 9 }, (_, i) => `GHSA-par-${i}`);
    const osv: Osv = { up: true, vulns: (_, n, v) => (n === name && v === '1.0.0' ? ids : []) };
    let inFlight = 0;
    let max = 0;
    const records: Routes = {};
    for (const id of ids) {
      records[`${OSV}/v1/vulns/${id}`] = async () => {
        max = Math.max(max, ++inFlight);
        await new Promise((r) => setTimeout(r, 5));
        inFlight--;
        return new Response(JSON.stringify(record(id, 'npm', name, '1.0.1')));
      };
    }
    const c = client(tok, { ...npmRoutes(name), ...osvRoutes(osv, {}), ...records });
    vi.spyOn(console, 'log').mockImplementation(() => {});
    expect((await c.get(`/npm/${name}/-/${name}-1.0.1.tgz`)).status).toBe(200);
    expect(max).toBeGreaterThan(1);
    expect(max).toBeLessThanOrEqual(4);
  });

  it('rate-limits a negative result for 10 minutes, then refreshes again', async () => {
    const project = 'lv-rate';
    const tok = (await seedProject(e, project)).read;
    const name = 'lv-rate-pkg';
    await served(project, 'npm', name, '1.0.0');
    let listed = false;
    const osv: Osv = { up: true, vulns: (_, n, v) => (listed && n === name && v === '1.0.0' ? ['GHSA-rate'] : []) };
    const c = client(tok, { ...npmRoutes(name), ...osvRoutes(osv, { 'GHSA-rate': record('GHSA-rate', 'npm', name, '1.0.1') }) });
    const path = `/npm/${name}/-/${name}-1.0.1.tgz`;

    expect((await c.get(path)).status).toBe(404);
    expect(c.osvCalls()).toBe(1);
    listed = true; // OSV learns of the advisory
    c.at(REFRESH_TTL_MS - 1_000);
    expect((await c.get(path)).status).toBe(404);
    expect(c.osvCalls()).toBe(1);
    c.at(REFRESH_TTL_MS);
    expect((await c.get(path)).status).toBe(200);
  });

  it('OSV down: the version stays in cooldown', async () => {
    const project = 'lv-down';
    const tok = (await seedProject(e, project)).read;
    const name = 'lv-down-pkg';
    await served(project, 'npm', name, '1.0.0');
    const osv: Osv = { up: false, vulns: () => ['GHSA-down'] };
    const c = client(tok, { ...npmRoutes(name), ...osvRoutes(osv, { 'GHSA-down': record('GHSA-down', 'npm', name, '1.0.1') }) });
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    expect(await c.get(`/npm/${name}/-/${name}-1.0.1.tgz`)).toMatchObject({ status: 404, body: expect.stringContaining('in cooldown') });
  });

  it('a project that never installed the package makes no OSV call', async () => {
    const project = 'lv-none';
    const tok = (await seedProject(e, project)).read;
    const name = 'lv-none-pkg';
    const osv: Osv = { up: true, vulns: () => [] };
    const c = client(tok, { ...npmRoutes(name), ...osvRoutes(osv, {}) });
    expect((await c.get(`/npm/${name}/-/${name}-1.0.1.tgz`)).status).toBe(404);
    expect(c.osvCalls()).toBe(0);
  });

  it('the packument (a listing) never calls OSV and shows only stored exemptions', async () => {
    const project = 'lv-list';
    const tok = (await seedProject(e, project)).read;
    const name = 'lv-list-pkg';
    await served(project, 'npm', name, '1.0.0');
    const osv: Osv = { up: true, vulns: (_, n, v) => (n === name && v === '1.0.0' ? ['GHSA-list'] : []) };
    const c = client(tok, { ...npmRoutes(name), ...osvRoutes(osv, { 'GHSA-list': record('GHSA-list', 'npm', name, '1.0.1') }) });
    const doc = JSON.parse((await c.get(`/npm/${name}`)).body) as { versions: Record<string, unknown> };
    expect(Object.keys(doc.versions)).toEqual(['1.0.0']);
    expect(c.osvCalls()).toBe(0);
  });
});

describe('live path: Go, and requirements carried by a Go fix', () => {
  // Module names differ per test: vulns rows are global, so one test's refresh would feed the next's stored path.
  function mods(tag: string) {
    const NET = `golang.org/x/${tag}net`;
    const CRYPTO = `golang.org/x/${tag}crypto`;
    const OTHER = `golang.org/x/${tag}other`;
    const NEW = `golang.org/x/${tag}new`; // required by the fix, never installed by the project
    const versions: Record<string, Record<string, string>> = {
      [NET]: { 'v0.62.0': OLD, 'v0.64.0': YOUNG },
      [CRYPTO]: { 'v0.40.0': YOUNG, 'v0.41.0': YOUNG },
      [OTHER]: { 'v1.0.0': YOUNG },
      [NEW]: { 'v1.0.0': YOUNG },
    };
    const goMods: Record<string, string> = {
      [`${NET}@v0.64.0`]: `module ${NET}\n\ngo 1.24\n\nrequire (\n\t${CRYPTO} v0.40.0 // indirect\n\t${NEW} v1.0.0\n)\n`,
    };
    const r: Routes = {};
    for (const [mod, vs] of Object.entries(versions)) {
      r[`${PROXY}/${mod}/@v/list`] = () => new Response(Object.keys(vs).join('\n') + '\n');
      for (const [v, t] of Object.entries(vs)) {
        const base = `${PROXY}/${mod}/@v/${v}`;
        r[`${base}.info`] = () => new Response(JSON.stringify({ Version: v, Time: t }));
        r[`${base}.mod`] = () => new Response(goMods[`${mod}@${v}`] ?? `module ${mod}\n`);
        r[`${base}.zip`] = () => new Response('zip', { headers: { 'content-length': '3' } });
      }
    }
    return { NET, CRYPTO, OTHER, NEW, routes: r };
  }

  async function setup(project: string, up = true) {
    const m = mods(project.replace(/-/g, ''));
    const tok = (await seedProject(e, project)).read;
    await served(project, 'go', m.NET, 'v0.62.0');
    await served(project, 'go', m.CRYPTO, 'v0.39.0'); // the project already uses CRYPTO (an older version)
    const osv: Osv = { up, vulns: (eco, n, v) => (eco === 'Go' && n === m.NET && v === '0.62.0' ? ['GO-2026-7051'] : []) };
    return { ...m, c: client(tok, { ...m.routes, ...osvRoutes(osv, { 'GO-2026-7051': record('GO-2026-7051', 'Go', m.NET, '0.64.0') }) }) };
  }

  it('the fix is served, its exact requirement is carried, a newer one and a non-requirement are not', async () => {
    const { c, NET, CRYPTO, OTHER } = await setup('lv-go');
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    expect((await c.get(`/go/${NET}/@v/v0.64.0.info`)).status).toBe(200);
    expect((await c.get(`/go/${NET}/@v/v0.64.0.mod`)).status).toBe(200);
    expect((await c.get(`/go/${CRYPTO}/@v/v0.40.0.mod`)).status).toBe(200);
    expect((await c.get(`/go/${CRYPTO}/@v/v0.40.0.zip`)).status).toBe(200);
    expect(log.mock.calls.flat().join('\n')).toMatch(
      new RegExp(`cooldown skipped: security fix project=lv-go go:${CRYPTO}@v0\\.40\\.0 rule=go-required advisory=GO-2026-7051 \\(required by ${NET}@v0\\.64\\.0\\)`),
    );
    expect(await c.get(`/go/${CRYPTO}/@v/v0.41.0.mod`)).toMatchObject({ status: 404, body: expect.stringContaining('in cooldown') });
    expect(await c.get(`/go/${OTHER}/@v/v1.0.0.mod`)).toMatchObject({ status: 404, body: expect.stringContaining('in cooldown') });
    // Listings never call OSV and never carry: the fix (stored lowest fix) is listed, the requirement is not.
    const before = c.osvCalls();
    expect((await c.get(`/go/${NET}/@v/list`)).body).toBe('v0.62.0\nv0.64.0\n');
    expect((await c.get(`/go/${CRYPTO}/@v/list`)).body).toBe('');
    expect(c.osvCalls()).toBe(before);
  });

  it('a requirement is carried even before the fix itself was requested, with one OSV batch for the project', async () => {
    const { c, CRYPTO } = await setup('lv-go-first');
    expect((await c.get(`/go/${CRYPTO}/@v/v0.40.0.info`)).status).toBe(200);
    // CRYPTO's own refresh makes one; the project's Go refresh makes one.
    const batches = () => c.f.calls.filter((u) => u.endsWith('/v1/querybatch')).length;
    expect(batches()).toBe(2);
    expect((await c.get(`/go/${CRYPTO}/@v/v0.41.0.info`)).status).toBe(404);
    expect(batches()).toBe(2); // rate-limited per package and per project
  });

  it('concurrent requests (go mod download) share one refresh instead of seeing it rate-limited', async () => {
    const { c, NET, CRYPTO } = await setup('lv-go-par');
    const rs = await Promise.all([c.get(`/go/${NET}/@v/v0.64.0.mod`), c.get(`/go/${CRYPTO}/@v/v0.40.0.mod`), c.get(`/go/${CRYPTO}/@v/v0.40.0.info`)]);
    expect(rs.map((r) => r.status)).toEqual([200, 200, 200]);
    // NET's and CRYPTO's package refreshes, and one project refresh shared by both CRYPTO requests.
    expect(c.f.calls.filter((u) => u.endsWith('/v1/querybatch')).length).toBe(3);
  });

  it('fixes for versions the project has already moved past do not crowd out the current fix (go.mod read cap)', async () => {
    const m = mods('lvgocap');
    const tok = (await seedProject(e, 'lv-go-cap')).read;
    await served('lv-go-cap', 'go', m.NET, 'v0.62.0');
    await served('lv-go-cap', 'go', m.CRYPTO, 'v0.39.0');
    // Twelve modules installed more recently, each at an old vulnerable version and at a newer one past its fix.
    const noise = Array.from({ length: 12 }, (_, i) => `golang.org/x/lvgocapold${i}`);
    for (const n of noise) {
      await served('lv-go-cap', 'go', n, 'v1.0.0', '2026-12-05');
      await served('lv-go-cap', 'go', n, 'v1.5.0', '2026-12-05');
    }
    const ids = Object.fromEntries(noise.map((n, i) => [n, `GO-2026-90${String(i).padStart(2, '0')}`]));
    const osv: Osv = {
      up: true,
      vulns: (eco, n, v) => (eco !== 'Go' ? [] : n === m.NET && v === '0.62.0' ? ['GO-2026-7051'] : ids[n] && v === '1.0.0' ? [ids[n]!] : []),
    };
    const records: Record<string, unknown> = { 'GO-2026-7051': record('GO-2026-7051', 'Go', m.NET, '0.64.0') };
    for (const n of noise) records[ids[n]!] = record(ids[n]!, 'Go', n, '1.1.0');
    const c = client(tok, { ...m.routes, ...osvRoutes(osv, records) });
    // The fix itself was already fetched (so it is now the newest NET installed): it still carries.
    await served('lv-go-cap', 'go', m.NET, 'v0.64.0', '2026-12-06');
    expect((await c.get(`/go/${m.CRYPTO}/@v/v0.40.0.mod`)).status).toBe(200);
    // Only the current fix's go.mod is read: the noise fixes (v1.1.0, below v1.5.0 already installed) are skipped.
    expect(c.f.calls.filter((u) => u.endsWith('.mod') && u.includes('lvgocapold'))).toEqual([]);
  });

  it('more current fixes than the old cap still reach the one that matters; only the highest fix per module is read', async () => {
    const m = mods('lvgomany');
    const tok = (await seedProject(e, 'lv-go-many')).read;
    await served('lv-go-many', 'go', m.NET, 'v0.62.0');
    await served('lv-go-many', 'go', m.CRYPTO, 'v0.39.0');
    // Twelve modules installed more recently, each with an open fix; one of them has two (v1.1.0 and v1.3.0).
    const noise = Array.from({ length: 12 }, (_, i) => `golang.org/x/lvgomanyold${i}`);
    for (const n of noise) await served('lv-go-many', 'go', n, 'v1.0.0', '2026-12-05');
    await served('lv-go-many', 'go', noise[0]!, 'v1.2.0', '2026-12-05');
    const ids = Object.fromEntries(noise.map((n, i) => [n, `GO-2026-91${String(i).padStart(2, '0')}`]));
    const osv: Osv = {
      up: true,
      vulns: (eco, n, v) =>
        eco !== 'Go' ? [] : n === m.NET && v === '0.62.0' ? ['GO-2026-7051'] : n === noise[0] && v === '1.2.0' ? ['GO-2026-9199'] : ids[n] && v === '1.0.0' ? [ids[n]!] : [],
    };
    const records: Record<string, unknown> = {
      'GO-2026-7051': record('GO-2026-7051', 'Go', m.NET, '0.64.0'),
      'GO-2026-9199': record('GO-2026-9199', 'Go', noise[0]!, '1.3.0'),
    };
    for (const n of noise) records[ids[n]!] = record(ids[n]!, 'Go', n, '1.1.0');
    const c = client(tok, { ...m.routes, ...osvRoutes(osv, records) });
    expect((await c.get(`/go/${m.CRYPTO}/@v/v0.40.0.mod`)).status).toBe(200);
    expect(c.f.calls.filter((u) => u.includes(`${noise[0]}/@v/`) && u.endsWith('.mod'))).toEqual([`${PROXY}/${noise[0]}/@v/v1.3.0.mod`]);
  });

  it('a module the project never installed stays in cooldown even when the fix requires it', async () => {
    const { c, NET, CRYPTO, NEW } = await setup('lv-go-new');
    expect((await c.get(`/go/${CRYPTO}/@v/v0.40.0.mod`)).status).toBe(200);
    expect(await c.get(`/go/${NEW}/@v/v1.0.0.mod`)).toMatchObject({ status: 404, body: expect.stringContaining('in cooldown') });
    expect(c.f.calls).toContain(`${PROXY}/${NET}/@v/v0.64.0.mod`);
  });

  for (const how of ['blocked', 'conflicted'] as const) {
    it(`a ${how} fix carries nothing, and its go.mod is never read`, async () => {
      const { c, NET, CRYPTO } = await setup(`lv-go-${how}`);
      if (how === 'blocked') {
        await e.DB.prepare("INSERT INTO global_blocks (eco, name, version, source, reason, at) VALUES ('go', ?, 'v0.64.0', 'manual', 'bad', 'x')")
          .bind(NET)
          .run();
      } else {
        await e.DB.prepare("INSERT INTO versions (eco, name, version, publish_time, first_seen, conflict) VALUES ('go', ?, 'v0.64.0', ?, ?, 1)")
          .bind(NET, YOUNG, YOUNG)
          .run();
      }
      expect(await c.get(`/go/${CRYPTO}/@v/v0.40.0.mod`)).toMatchObject({ status: 404, body: expect.stringContaining('in cooldown') });
      expect(c.f.calls).not.toContain(`${PROXY}/${NET}/@v/v0.64.0.mod`);
    });
  }

  it('OSV down: neither the fix nor its requirement is served', async () => {
    const { c, NET, CRYPTO } = await setup('lv-go-down', false);
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    expect((await c.get(`/go/${NET}/@v/v0.64.0.mod`)).status).toBe(404);
    expect((await c.get(`/go/${CRYPTO}/@v/v0.40.0.mod`)).status).toBe(404);
  });
});
