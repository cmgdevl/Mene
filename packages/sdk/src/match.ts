import semver from "semver"
import { type MalwareIndex, isWhollyMalicious, lookup } from "./index-format"
import type { InstalledPackage, Lockfile, Manager } from "./lockfile"

export interface Match extends InstalledPackage {
  advisories: string[]
  /** Every version of the package is malicious: remove it rather than change version. */
  removeEntirely: boolean
  /** A published version that isn't flagged, once {@link addSafeVersions} has looked one up. */
  safeVersion?: string
}

/**
 * Finds malicious packages in a lockfile. Runs entirely locally: no package name leaves the machine.
 * `ignore` holds advisory ids, package names or `name@version` that the project has reviewed.
 */
export function matchLockfile(lock: Lockfile, index: MalwareIndex, ignore: string[] = []): Match[] {
  const skip = new Set(ignore)
  const out: Match[] = []
  for (const p of lock.packages) {
    if (skip.has(p.name) || skip.has(`${p.name}@${p.version}`)) continue
    const advisories = lookup(index, p.name, p.version).filter((id) => !skip.has(id))
    if (advisories.length) out.push({ ...p, advisories, removeEntirely: isWhollyMalicious(index, p.name) })
  }
  return out
}

/**
 * The version to move to: the highest clean release below the installed one, in the same major if
 * possible (it predates the hijack and is the smallest change), else the highest clean release.
 */
export function pickSafeVersion(index: MalwareIndex, name: string, installed: string, published: string[]) {
  const clean = published
    .filter((v) => semver.valid(v) && !semver.prerelease(v) && !lookup(index, name, v).length)
    .sort(semver.rcompare)
  if (!semver.valid(installed)) return clean[0]
  const older = clean.filter((v) => semver.lt(v, installed))
  return older.find((v) => semver.major(v) === semver.major(installed)) ?? older[0] ?? clean[0]
}

/**
 * Looks up safe versions on the npm registry. Only the names of packages already known to be
 * malicious are sent. A failed lookup leaves the match without a suggestion.
 */
export async function addSafeVersions(matches: Match[], index: MalwareIndex, get: typeof fetch = fetch) {
  const names = [...new Set(matches.filter((m) => !m.removeEntirely).map((m) => m.name))]
  await Promise.all(
    names.map(async (name) => {
      try {
        const r = await get(`https://registry.npmjs.org/${name.replace("/", "%2f")}`, {
          headers: { accept: "application/vnd.npm.install-v1+json" },
          signal: AbortSignal.timeout(10_000),
        })
        if (!r.ok) return
        const published = Object.keys(((await r.json()) as { versions?: object }).versions ?? {})
        for (const m of matches) if (m.name === name) m.safeVersion = pickSafeVersion(index, name, m.version, published)
      } catch {
        // Offline or blocked: the match is still reported.
      }
    }),
  )
}

export interface FixPlan {
  /** Commands to run, in order. */
  commands: string[]
  /** package.json content that forces safe versions of nested copies. */
  overrides?: Record<string, unknown>
  /** Packages that have to go but that something else pulls in. */
  removeParentsOf: string[]
}

const ADD: Record<Manager, string> = { npm: "npm install", pnpm: "pnpm add", yarn: "yarn add", bun: "bun add" }
const REMOVE: Record<Manager, string> = {
  npm: "npm uninstall",
  pnpm: "pnpm remove",
  yarn: "yarn remove",
  bun: "bun remove",
}
export const WHY: Record<Manager, string> = { npm: "npm ls", pnpm: "pnpm why", yarn: "yarn why", bun: "bun why" }

/** Turns matches into copy-pasteable steps for the project's package manager. */
export function planFixes(matches: Match[], { manager, packages }: Lockfile): FixPlan {
  const add = new Set<string>()
  const remove = new Set<string>()
  const parents = new Set<string>()
  const force: Record<string, string> = {}
  for (const m of matches) {
    if (m.removeEntirely) (m.direct ? remove : parents).add(m.name)
    else if (!m.safeVersion) continue
    else if (m.direct) add.add(`${m.name}@${m.safeVersion}`)
    else force[m.name] = m.safeVersion
  }
  // npm rejects an override that conflicts with a direct dependency unless it refers to it as "$name".
  if (manager === "npm") for (const p of packages) if (p.direct && force[p.name]) force[p.name] = `$${p.name}`
  const commands: string[] = []
  if (remove.size) commands.push(`${REMOVE[manager]} ${[...remove].join(" ")}`)
  if (add.size) commands.push(`${ADD[manager]} ${[...add].join(" ")}`)
  const plan: FixPlan = { commands, removeParentsOf: [...parents] }
  if (Object.keys(force).length) {
    plan.overrides =
      manager === "yarn"
        ? { resolutions: force }
        : manager === "pnpm"
          ? { pnpm: { overrides: force } }
          : { overrides: force }
  }
  return plan
}
