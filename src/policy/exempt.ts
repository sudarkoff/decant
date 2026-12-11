import { TtlCache } from '../cache';
import { lowestFixed } from '../semver';
import type { Ecosystem } from '../types';

/*
 * Security fixes skip the cooldown (docs/superpowers/specs/2026-12-10-security-fix-exemption-design.md).
 *
 * 1. lowest-fix: this project installed version U of the package in the last SERVED_WINDOW_DAYS (serve_log),
 *    an OSV advisory (not MAL-) affects U, and V is the lowest version above U that the advisory lists as fixed.
 * 2. go-required: V is exactly the version of a module that the go.mod of an exempt Go fix (rule 1, not itself
 *    blocked or conflicted) requires, and the project already installed some version of that module.
 *
 * Advisory data only ever comes from OSV (the vulns table, or a live OSV refresh). An exemption skips the
 * cooldown only (decide.ts): blocks, conflicts and the first-serve MAL check still apply.
 */

export type ExemptRule = 'lowest-fix' | 'go-required';

export interface Exemption {
  rule: ExemptRule;
  advisory: string;
  /** lowest-fix: the installed version it fixes. */
  installed?: string;
  /** go-required: the exempt fix (module@version) whose go.mod requires it. */
  via?: string;
}

export const SERVED_WINDOW_DAYS = 30;

/** The first serve_log day inside the window. */
export function servedSince(now: Date): string {
  return new Date(now.getTime() - SERVED_WINDOW_DAYS * 86_400_000).toISOString().slice(0, 10);
}

/** A vulns row of an installed version: `fixed` is the stored fixed_versions JSON (null: unknown). */
export interface InstalledVuln {
  version: string;
  id: string;
  fixed: string | null;
}

function parseFixed(json: string | null): string[] | null {
  if (json === null) return null;
  try {
    const v: unknown = JSON.parse(json);
    return Array.isArray(v) && v.every((x) => typeof x === 'string') ? (v as string[]) : null;
  } catch {
    return null;
  }
}

/** Rule 1 for one package: lowest fixed version above each installed version, per advisory. MAL- ids never count. */
export function lowestFixes(rows: InstalledVuln[], eco: Ecosystem): Map<string, Exemption> {
  const out = new Map<string, Exemption>();
  for (const r of rows) {
    if (r.id.startsWith('MAL-')) continue;
    const v = lowestFixed(parseFixed(r.fixed), r.version, eco);
    if (v !== null && !out.has(v)) out.set(v, { rule: 'lowest-fix', advisory: r.id, installed: r.version });
  }
  return out;
}

/**
 * The `require` directives of a go.mod: module path → version. Both the block and the single-line form;
 * `// indirect` and other comments are ignored; replace, exclude, retract, tool and godebug are skipped.
 */
export function goModRequires(text: string): Map<string, string> {
  const out = new Map<string, string>();
  let inBlock: string | null = null;
  const unquote = (s: string) => (s.length >= 2 && (s[0] === '"' || s[0] === '`') && s.at(-1) === s[0] ? s.slice(1, -1) : s);
  const add = (fields: string[]) => {
    if (fields.length !== 2) return;
    const mod = unquote(fields[0]!);
    if (mod && !out.has(mod)) out.set(mod, fields[1]!);
  };
  for (const raw of text.split('\n')) {
    const line = raw.replace(/\/\/.*$/, '').trim();
    if (!line) continue;
    if (inBlock !== null) {
      if (line === ')') inBlock = null;
      else if (inBlock === 'require') add(line.split(/\s+/));
      continue;
    }
    const m = /^(\w+)\s*(.*)$/.exec(line);
    if (!m) continue;
    const [, verb, rest] = m as unknown as [string, string, string];
    if (rest === '(') {
      inBlock = verb;
      continue;
    }
    if (verb === 'require') add(rest.split(/\s+/));
  }
  return out;
}

// One log line per exemption granted, per isolate and hour: listings decide every version on each request.
const logged = new TtlCache<true>(5_000);
const LOG_TTL_MS = 60 * 60_000;

export function logExemption(projectId: string, eco: Ecosystem, name: string, version: string, ex: Exemption, now: number): void {
  const key = `${projectId}\u0000${eco}\u0000${name}\u0000${version}`;
  if (logged.get(key, now)) return;
  logged.set(key, true, now, LOG_TTL_MS);
  const why = ex.rule === 'lowest-fix' ? `fixes ${ex.installed ?? '?'}` : `required by ${ex.via ?? '?'}`;
  console.log(`cooldown skipped: security fix project=${projectId} ${eco}:${name}@${version} rule=${ex.rule} advisory=${ex.advisory} (${why})`);
}

export function clearExemptionLog(): void {
  logged.clear();
}
