import type { RequestCtx } from '../auth';
import { TtlCache } from '../cache';
import { vulnDetails, vulnIds, type VulnDetails } from '../osv';
import { lowestFixed, parseVersion } from '../semver';
import { formatPackageId, type Deps, type Ecosystem, type Env, type PackageRef } from '../types';
import { detailsFor, fixedJson, fromOsv, recordVulns, type Details } from '../vulns';
import type { Decision } from './decide';
import { forgetPolicyView, loadDecision, type Loaded } from './decider';
import { goModRequires, servedSince, type Exemption } from './exempt';
import type { PinnedTime } from './store';

/*
 * The live paths of the security-fix exemption (exempt.ts), for a direct request of one version that the
 * stored path still hides in cooldown. The stored vulns rows can lag OSV by up to a day (the cron runs daily),
 * so these refresh them from OSV first. Both are rate-limited per isolate for REFRESH_TTL_MS, failures and
 * empty results included; concurrent requests share one refresh. OSV unavailable → nothing new is exempt.
 *
 * - Package: this package's versions the project installed in the window → OSV → vulns rows → re-decide.
 * - Go carried (Go only, when still hidden): every Go version the project installed in the window → OSV →
 *   vulns rows → the exempt fixes → each fix's go.mod → its exact requirements are exempt.
 *
 * Package listings never come here: they use the stored path only.
 */

export const REFRESH_TTL_MS = 10 * 60_000;
/** OSV advisory records fetched per refresh (each is a subrequest); the rest keep their stored details. */
const MAX_DETAIL_FETCHES = 20;
/** go.mod files read per carried refresh (each is an R2 read, and an upstream fetch the first time). */
const MAX_GOMOD_FETCHES = 10;
/** OSV querybatch takes at most 1000 queries: the most recently installed Go versions, one batch. */
const MAX_GO_REFS = 1000;
const REQUIRES_TTL_MS = 24 * 60 * 60_000;

/** Per project+eco+package: the refresh in flight or done (true when it wrote rows). */
const refreshed = new TtlCache<Promise<boolean>>(10_000);
/** Per project: module → version → exemption, from the carried refresh. */
const carriedSets = new TtlCache<Promise<Map<string, Map<string, Exemption>>>>(1_000);
/** Per module@version: its go.mod's requirements (a module version is immutable). */
const requiresOf = new TtlCache<Map<string, string>>(2_000);

export function clearLiveExemptions(): void {
  refreshed.clear();
  carriedSets.clear();
  requiresOf.clear();
}

/** Reads a module version's go.mod text, or null when it cannot be had. */
export type GoModReader = (name: string, version: string) => Promise<string | null>;

/**
 * Refreshes the vulns rows of `refs` from OSV the way the cron does (recordVulns). Returns the advisory ids
 * per ref and the details written, or null when OSV or D1 failed (nothing is then exempted from it).
 */
async function refreshRows(
  env: Env,
  deps: Deps,
  refs: PackageRef[],
  now: Date,
): Promise<{ hits: Map<string, string[]>; details: Map<string, Details> } | null> {
  const hits = await vulnIds(deps, refs);
  if (hits === null) return null;
  const ids = [...new Set([...hits.values()].flat())];
  // Stored details first (no OSV fetches), then fresh records: those whose stored rows lack this
  // package's fixed versions first (OSV added the package to an existing advisory), then the rest.
  const details = await detailsFor(env, deps, ids, new Map(), { left: 0, refresh: 0 }, now);
  const missing = new Set<string>();
  for (const ref of refs) {
    for (const id of hits.get(formatPackageId(ref)) ?? []) {
      const d = details.get(id);
      if (!d || d.pending || fixedJson(d, ref) === null) missing.add(id);
    }
  }
  const todo = ids
    .filter((id) => !id.startsWith('MAL-'))
    .sort((a, b) => Number(missing.has(b)) - Number(missing.has(a)))
    .slice(0, MAX_DETAIL_FETCHES);
  const at = now.toISOString();
  const cache = new Map<string, VulnDetails>();
  for (const id of todo) {
    const d = await vulnDetails(deps, id, cache);
    if (d === null) break; // OSV unavailable: keep what is stored
    details.set(id, fromOsv(d, at));
  }
  await recordVulns(env, refs, hits, details, now);
  return { hits, details };
}

/** The served versions of one package, or of every Go module (most recent first), in the window. */
async function servedRefs(env: Env, projectId: string, eco: Ecosystem, name: string | null, now: Date): Promise<PackageRef[]> {
  const since = servedSince(now);
  const { results } =
    name === null
      ? await env.DB.prepare(
          `SELECT name, version FROM serve_log WHERE project_id = ?1 AND eco = ?2 AND day >= ?3
           GROUP BY name, version ORDER BY MAX(day) DESC LIMIT ?4`,
        ).bind(projectId, eco, since, MAX_GO_REFS).all<{ name: string; version: string }>()
      : await env.DB.prepare(
          'SELECT DISTINCT ?3 AS name, version FROM serve_log WHERE project_id = ?1 AND eco = ?2 AND name = ?3 AND day >= ?4',
        ).bind(projectId, eco, name, since).all<{ name: string; version: string }>();
  return results.map((r) => ({ eco, name: r.name, version: r.version }));
}

/** Refreshes one package's rows; true when new rows were written (the policy view is then re-read). */
function refreshPackage(env: Env, deps: Deps, rc: RequestCtx, eco: Ecosystem, name: string): Promise<boolean> {
  const now = deps.now();
  const key = `${rc.projectId}\u0000${eco}\u0000${name}`;
  const hit = refreshed.get(key, now.getTime());
  if (hit) return hit;
  const p = (async () => {
    try {
      const refs = await servedRefs(env, rc.projectId, eco, name, now);
      if (refs.length === 0) return false;
      if ((await refreshRows(env, deps, refs, now)) === null) {
        console.warn(`security-fix refresh: osv unavailable ${eco}:${name}`);
        return false;
      }
      forgetPolicyView(rc, eco, name);
      return true;
    } catch {
      console.warn(`security-fix refresh failed ${eco}:${name}`);
      return false;
    }
  })();
  refreshed.set(key, p, now.getTime(), REFRESH_TTL_MS);
  return p;
}

/** Rule 2: module → version → exemption, for every exempt Go fix (rule 1) of the project. */
function carried(env: Env, deps: Deps, projectId: string, goMod: GoModReader): Promise<Map<string, Map<string, Exemption>>> {
  const now = deps.now();
  const hit = carriedSets.get(projectId, now.getTime());
  if (hit) return hit;
  const p = (async () => {
    const out = new Map<string, Map<string, Exemption>>();
    try {
      const refs = await servedRefs(env, projectId, 'go', null, now);
      if (refs.length === 0) return out;
      const fresh = await refreshRows(env, deps, refs, now);
      if (fresh === null) {
        console.warn(`security-fix refresh: osv unavailable (go, project ${projectId})`);
        return out;
      }
      // Rule 1 over every installed Go version, from the rows just written.
      const fixes = new Map<string, { name: string; version: string; advisory: string }>();
      for (const ref of refs) {
        for (const id of fresh.hits.get(formatPackageId(ref)) ?? []) {
          if (id.startsWith('MAL-')) continue;
          const d = fresh.details.get(id);
          const v = d ? lowestFixed(fixedJson(d, ref), ref.version, 'go') : null;
          if (v !== null && !fixes.has(`${ref.name}@${v}`)) fixes.set(`${ref.name}@${v}`, { name: ref.name, version: v, advisory: id });
        }
      }
      let reads = 0;
      for (const [via, fix] of fixes) {
        let req = requiresOf.get(via, now.getTime());
        if (!req) {
          if (reads++ >= MAX_GOMOD_FETCHES) break;
          const text = await goMod(fix.name, fix.version);
          if (text === null) continue; // fail closed: its requirements stay in cooldown
          req = goModRequires(text);
          requiresOf.set(via, req, now.getTime(), REQUIRES_TTL_MS);
        }
        for (const [mod, ver] of req) {
          if (!parseVersion(ver, 'go')) continue;
          const m = out.get(mod) ?? new Map<string, Exemption>();
          if (!m.has(ver)) m.set(ver, { rule: 'go-required', advisory: fix.advisory, via });
          out.set(mod, m);
        }
      }
    } catch {
      console.warn(`security-fix go refresh failed (project ${projectId})`);
      return new Map<string, Map<string, Exemption>>();
    }
    return out;
  })();
  carriedSets.set(projectId, p, now.getTime(), REFRESH_TTL_MS);
  return p;
}

/**
 * A direct request for `version`, which `loaded` decided 'hidden' (cooldown): refresh the package from OSV and
 * decide again; for Go (`goMod` given), then also try the carried path. Blocks and conflicts are never
 * re-decided here: only a 'hidden' version with a pinned publish time comes in.
 */
export async function retryHidden(
  env: Env,
  deps: Deps,
  rc: RequestCtx,
  eco: Ecosystem,
  name: string,
  version: string,
  pin: PinnedTime,
  loaded: Loaded,
  goMod?: GoModReader,
): Promise<Decision> {
  let l = loaded;
  if (await refreshPackage(env, deps, rc, eco, name)) l = await loadDecision(env, deps, rc, eco, name);
  const d = l.decide(version, pin);
  if (d !== 'hidden' || eco !== 'go' || !goMod) return d;
  const ex = (await carried(env, deps, rc.projectId, goMod)).get(name)?.get(version);
  return ex ? l.decide(version, pin, ex) : d;
}
