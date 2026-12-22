import { readFileSync } from "node:fs"
import {
  type FixPlan,
  type Manager,
  type Match,
  addSafeVersions,
  advisoryUrl,
  matchLockfile,
  parseLockfile,
  planFixes,
} from "@mene/sdk"
import { type MeneConfig, findLockfile } from "./config"
import { loadIndex } from "./store"

export interface CheckResult {
  lockfile: string
  manager: Manager
  /** Packages read from the lockfile. */
  scanned: number
  matches: Match[]
  fix: FixPlan
  index: { generated: string; advisories: number; source: "network" | "cache" }
  warnings: string[]
}

export interface CheckOptions {
  lockfile?: string
  offline?: boolean
  /** Skip the npm registry lookup that suggests safe versions of flagged packages. */
  noRegistry?: boolean
}

/** Checks one lockfile. Throws when it can't give an answer; it never reports "clean" by default. */
export async function runCheck(cfg: MeneConfig, opts: CheckOptions = {}): Promise<CheckResult> {
  const lockfile = findLockfile(opts.lockfile)
  const lock = parseLockfile(readFileSync(lockfile, "utf8"))
  const { index, source, warnings } = await loadIndex(cfg.indexUrl, opts)
  if (!lock.packages.length) warnings.push(`${lockfile} lists no packages`)
  const matches = matchLockfile(lock, index, cfg.ignore)
  if (!opts.offline && !opts.noRegistry) await addSafeVersions(matches, index)
  return {
    lockfile,
    manager: lock.manager,
    scanned: lock.packages.length,
    matches,
    fix: planFixes(matches, lock),
    index: { generated: index.generated, advisories: index.advisories, source },
    warnings,
  }
}

/** What to do about one match, in a few words. */
export function advice(m: Match): string {
  if (m.removeEntirely) return "remove it: every version is malicious"
  return m.safeVersion ? `use ${m.safeVersion}` : "move to a version that isn't flagged"
}

export function matchTable(matches: Match[]): string {
  return [
    "| Package | Installed | What to do | Advisory |",
    "|---|---|---|---|",
    ...matches.map(
      (m) =>
        `| \`${m.name}\` | \`${m.version}\` | ${advice(m)} | ${m.advisories.map((id) => `[${id}](${advisoryUrl(id)})`).join(", ")} |`,
    ),
  ].join("\n")
}
