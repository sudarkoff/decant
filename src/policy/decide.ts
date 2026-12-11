export type Decision = 'allow' | 'hidden' | 'blocked';

const DAY_MS = 86_400_000;

/**
 * `exempt`: the version fixes a known vulnerability of one this project installed (see exempt.ts). It skips
 * the cooldown only: a block or conflict still wins, and an unpinned publish time still hides it.
 */
export function decide(i: {
  publishTime: Date | null;
  conflict: boolean;
  blocked: boolean;
  allowed: boolean;
  exempt?: boolean;
  cooldownDays: number;
  now: Date;
}): Decision {
  if (i.blocked || i.conflict) return 'blocked';
  if (i.allowed) return 'allow';
  if (i.publishTime === null) return 'hidden';
  if (i.exempt) return 'allow';
  return i.now.getTime() - i.publishTime.getTime() >= i.cooldownDays * DAY_MS ? 'allow' : 'hidden';
}
