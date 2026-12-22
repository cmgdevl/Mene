import { spawnSync } from "node:child_process"
import { readFileSync, readdirSync } from "node:fs"
import { join } from "node:path"
import { LOCKFILES, type MalwareIndex, type Match, addSafeVersions, matchLockfile, parseLockfile } from "@mene/sdk"
import { type Exposure, searchHistory } from "./history"

export interface Scan {
  lockfiles: number
  packages: number
  /** Projects that contain a malicious package now. */
  affected: { lockfile: string; matches: Match[] }[]
  /** Repositories whose history contained one, when the history was searched. */
  repositories?: number
  exposed?: { repository: string; exposures: Exposure[] }[]
  /** Anything that couldn't be checked. */
  problems: string[]
}

/** Every lockfile under a folder, leaving out installed packages and hidden folders. */
function findLockfiles(dir: string): string[] {
  const out: string[] = []
  const walk = (at: string) => {
    let entries: import("node:fs").Dirent[]
    try {
      entries = readdirSync(at, { withFileTypes: true })
    } catch {
      return // Not readable by this user.
    }
    for (const e of entries) {
      if (e.isDirectory()) {
        if (e.name !== "node_modules" && !e.name.startsWith(".")) walk(join(at, e.name))
      } else if (e.isFile() && (LOCKFILES as readonly string[]).includes(e.name)) out.push(join(at, e.name))
    }
  }
  walk(dir)
  return out.sort()
}

/** Checks every project under a folder, and optionally the Git history of each repository. */
export async function scanFolder(
  index: MalwareIndex,
  dir: string,
  opts: { history?: boolean; registry?: boolean; ignore?: string[] } = {},
): Promise<Scan> {
  const files = findLockfiles(dir)
  if (!files.length) throw new Error(`no lockfiles under ${dir} (looked for ${LOCKFILES.join(", ")})`)
  const scan: Scan = { lockfiles: files.length, packages: 0, affected: [], problems: [] }
  for (const lockfile of files) {
    try {
      const lock = parseLockfile(readFileSync(lockfile, "utf8"))
      scan.packages += lock.packages.length
      const matches = matchLockfile(lock, index, opts.ignore)
      if (matches.length) scan.affected.push({ lockfile, matches })
    } catch (err) {
      scan.problems.push(`${lockfile}: ${(err as Error).message}`)
    }
  }
  if (opts.registry)
    await addSafeVersions(
      scan.affected.flatMap((a) => a.matches),
      index,
    )
  if (opts.history) {
    const roots = new Set<string>()
    for (const f of files) {
      const r = spawnSync("git", ["-C", join(f, ".."), "rev-parse", "--show-toplevel"], { encoding: "utf8" })
      if (r.status === 0) roots.add(r.stdout.trim())
      else scan.problems.push(`${f}: not in a Git repository, so its past is unknown`)
    }
    scan.repositories = roots.size
    scan.exposed = []
    for (const repository of roots) {
      try {
        const h = searchHistory(index, { cwd: repository, ignore: opts.ignore })
        if (h.exposures.length) scan.exposed.push({ repository, exposures: h.exposures })
        if (!h.complete) scan.problems.push(...h.warnings.map((w) => `${repository}: ${w}`))
      } catch (err) {
        scan.problems.push(`${repository}: ${(err as Error).message}`)
      }
    }
  }
  return scan
}
