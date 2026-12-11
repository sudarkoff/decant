# Security fixes skip the cooldown

Approved by George, 2026-12-10: "regular updates should still cool down, but security patches with known vulnerabilities probably should be let through", with these guardrails.

## Problem

A version that fixes a known vulnerability is held for the cooldown (7 days by default) like any other new version. Projects stay on the vulnerable version for that week, and their own vulnerability gates block every PR. An example is TIC PR #938: `golang.org/x/net` v0.62.0 → v0.64.0 fixes GO-2026-7051 and 7052, and v0.64.0's go.mod requires newer `x/crypto`, `x/sync`, `x/sys` and `x/text`. Today the only way through is the daily audit's advisory-cited allow entries or a hand-written allow entry.

## Rule

A version skips the cooldown (a block or a publish-time conflict still wins) when either holds:

1. **Lowest fix.** For package P, this project installed version U of P in the last 30 days (`serve_log`), an advisory (any non-`MAL-` id) affects U, and V is the lowest version above U that the advisory lists as fixed for P (`lowestFixed` semantics: `src/dashboard/attention.ts`). Only that version is exempt; newer ones still cool down.
2. **Go: required by a lowest fix.** V is exactly the version of P that the go.mod of an exempt Go fix (rule 1, any package, same project; the fix itself not globally blocked or publish-time conflicted) requires, and this project already installed some version of P in the last 30 days (`serve_log`): a fix never brings in a new module. One level only: since Go 1.17 a go.mod lists its full requirement set. Newer versions still cool down.

Advisory data must come from OSV, the same source the cron and `verifyAdvisoryFix` use, and never from the package or its publisher. The first-serve OSV `MAL-` check, global blocks and the Action's GuardDog scan all still apply. If OSV is unavailable, the version stays in cooldown (fail closed).

## Where

### Worker (install time). This is what unblocks builds.
- **Stored path (every decision):** add one statement to `loadDecision`'s D1 batch (`src/policy/decider.ts`): this package's `vulns` rows (non-`MAL-`, `fixed_versions` not null) for versions in this project's `serve_log` for the package in the last 30 days. Compute the exempt set with `lowestFixed` and cache it with the allow set (`POLICY_TTL_MS`). `decide()` gets an `exempt` input that skips the cooldown only.
- **Live path (a direct request for one version that is still hidden by cooldown):** npm tarball, Go `.info`/`.mod`/`.zip`. The stored `vulns` rows can lag up to a day (the cron runs at 04:17 UTC; OSV added x/net to GO-2026-7051 later). Refresh from OSV for this package's served versions with `vulnIds` and `vulnDetails` (`src/osv.ts`), write the rows the cron would write (reuse `recordVulns` or extract it from `src/cron.ts`), then recompute. Rate-limit per project+eco+name per isolate (10 minutes, including negative results).
- **Go carried path (a direct Go version request still hidden after the above):** refresh OSV for the project's served Go versions (last 30 days, one batch query, rate-limited per project per isolate for 10 minutes), compute the project's exempt Go fixes, read each fix's go.mod (use the Go handler's existing upstream and cache path), parse `require` lines (block and single-line forms; ignore `// indirect` markers; skip `replace`/`exclude`), and exempt exact matches. Cache the parsed requires of a module version (immutable).
- Package listings (npm packument, Go `@v/list`) use the stored path only, with no live OSV call per listing.
- Log one line per exemption granted (project, package@version, rule, advisory).

### Action, Docker images (the PR gate and the daily audit). Images are not served through decant, so only the gate enforces.
- **Docker Official Images only.** The image exemption applies only to repositories under `docker.io/library/`. Any other image (other Docker Hub namespaces, ghcr.io, …) keeps the full cooldown, whatever it fixes.
- **PR gate** (`action/src/docker-gate.ts`): a candidate digest in cooldown skips it when it **replaces** a digest of the same image repository in the base version of the same Dockerfile, it removes at least one fixable High/Critical Grype finding that the replaced digest has, and it introduces no High/Critical finding the replaced digest lacks. Tags may differ (golang 1.26.11 → 1.26.12 qualifies). Scan the replaced digest with Grype too. Report it as `cooldown skipped: security fix (removes CVE-…)`.
- **Audit** (`action/src/audit-images.ts`): the same comparison already runs (fixes/introduced). Let a candidate that is still in cooldown through when that comparison qualifies, instead of "newer digest waiting". A bump that skipped the cooldown never auto-merges: the security PR turns auto-merge off (as for a major upgrade), and the PR body and summary say "cooldown skipped as a security fix; needs a person to merge" next to that bump.

## Not in scope
- npm transitive requirements (semver ranges, usually satisfied by versions already installed).
- Changing the PR scan's vulnerability failures: it already fails only on dependencies a PR adds (`diffDeps`), and digests already on base skip the image gate.

## Tests
- `decide()`: exempt skips the cooldown but never a block or conflict.
- Decider: the lowest fix is exempt, a higher fix is not, a fix for a version this project never installed is not, a version below the installed one is not, and `MAL-` ids are ignored.
- Live path: refreshes once, then rate-limits; OSV down → still hidden.
- Go carried: a requirement of an exempt fix is exempt at exactly that version, a newer one is not, and a module that isn't a requirement is not.
- Image gate: a same-repo replacement that removes a finding skips cooldown; one that adds a finding, or has no replaced digest, does not.
- Audit images: a cooldown candidate that fixes and introduces nothing is bumped.
