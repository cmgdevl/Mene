import { spawnSync } from "node:child_process"
import { basename } from "node:path"
import { LOCKFILES, type MalwareIndex, matchLockfile, parseLockfile } from "@mene/sdk"

/** A commit that added or removed a malicious release. */
export interface Change {
  commit: string
  date: string
  author: string
}

/** One malicious release that a lockfile has contained. */
export interface Exposure {
  name: string
  version: string
  advisories: string[]
  lockfile: string
  added: Change[]
  /** A fix made on a branch is listed there and again where it was merged, when it reached that line. */
  removed: Change[]
  /** Still in the lockfile at the revision that was checked. */
  current: boolean
}

export interface History {
  exposures: Exposure[]
  lockfiles: string[]
  /** Versions of lockfiles that were read. */
  revisions: number
  warnings: string[]
  /** False when part of the history is missing or unreadable, so "nothing found" proves nothing. */
  complete: boolean
}

interface Commit {
  hash: string
  parents: string[]
  authored: string
  committed: string
  author: string
}

/** Blobs read per git call: large enough to be quick, small enough to keep big lockfiles out of memory. */
const BATCH = 25

function git(cwd: string, args: string[], input?: string): Buffer {
  const r = spawnSync("git", ["-c", "core.quotePath=false", ...args], {
    cwd,
    input,
    maxBuffer: Number.POSITIVE_INFINITY,
  })
  if (r.error) throw new Error(`couldn't run git: ${r.error.message}`)
  if (r.status !== 0) throw new Error(r.stderr.toString().trim().split("\n")[0] || `git ${args[0]} failed`)
  return r.stdout
}

/**
 * Finds every malicious release that the repository's lockfiles have ever contained, and when. Each
 * commit is compared with its parents, so a release that only lived on a merged branch counts too.
 */
export function searchHistory(
  index: MalwareIndex,
  opts: { cwd?: string; lockfile?: string; all?: boolean; ignore?: string[] } = {},
): History {
  const cwd = opts.cwd ?? "."
  let root: string
  try {
    root = git(cwd, ["rev-parse", "--show-toplevel"]).toString().trim()
  } catch (err) {
    throw new Error(`history needs a Git repository: ${(err as Error).message}`)
  }
  const revs = opts.all ? ["HEAD", "--all"] : ["HEAD"]
  const warnings: string[] = []
  let complete = true
  if (git(root, ["rev-parse", "--is-shallow-repository"]).toString().trim() === "true") {
    complete = false
    warnings.push("this is a shallow clone, so older history is missing; run `git fetch --unshallow` and try again")
  }

  const lockfiles = opts.lockfile
    ? [git(cwd, ["ls-files", "--full-name", "--", opts.lockfile]).toString().trim() || opts.lockfile]
    : findLockfiles(root, revs)
  if (!lockfiles.length) throw new Error(`no lockfile was ever committed here (looked for ${LOCKFILES.join(", ")})`)

  const exposures: Exposure[] = []
  const flaggedByBlob = new Map<string, Map<string, string[]> | null>()
  let unreadable = 0
  let revisions = 0
  for (const lockfile of lockfiles) {
    const commits = commitsTouching(root, revs, lockfile)
    const blobs = blobsAt(
      root,
      commits.map((c) => c.hash),
      lockfile,
    )
    const unread = [...new Set(blobs.values())].filter((b) => !flaggedByBlob.has(b))
    revisions += unread.length
    for (let i = 0; i < unread.length; i += BATCH) {
      for (const [blob, text] of readBlobs(root, unread.slice(i, i + BATCH))) {
        try {
          const found = matchLockfile(parseLockfile(text), index, opts.ignore)
          flaggedByBlob.set(blob, new Map(found.map((m) => [`${m.name}\n${m.version}`, m.advisories])))
        } catch {
          // A commit can hold a broken lockfile, such as one with conflict markers in it.
          unreadable++
          flaggedByBlob.set(blob, null)
        }
      }
    }
    const head = blobsAt(root, ["HEAD"], lockfile).get("HEAD")
    exposures.push(...timeline(commits, blobs, flaggedByBlob, lockfile, head ? flaggedByBlob.get(head) : undefined))
  }
  if (unreadable) {
    warnings.push(`couldn't read ${unreadable} old lockfile version${unreadable === 1 ? "" : "s"}; skipped`)
    if (unreadable === revisions) complete = false
  }
  return { exposures, lockfiles, revisions, warnings, complete }
}

/** Every path at which a lockfile was ever committed, including deleted ones. */
function findLockfiles(root: string, revs: string[]): string[] {
  const specs = LOCKFILES.map((f) => `:(glob)**/${f}`)
  const out = git(root, ["log", ...revs, "--full-history", "-m", "--format=", "--name-only", "-z", "--", ...specs])
  const paths = new Set(out.toString().split(/[\0\n]+/))
  return [...paths]
    .filter((p) => (LOCKFILES as readonly string[]).includes(basename(p)) && !`/${p}`.includes("/node_modules/"))
    .sort()
}

/** Commits that changed the lockfile, newest first, with parents rewritten to the previous such commits. */
function commitsTouching(root: string, revs: string[], lockfile: string): Commit[] {
  const format = "%H%x1f%P%x1f%aI%x1f%cI%x1f%an%x1e"
  const args = ["log", ...revs, "--full-history", "--parents", "--topo-order", `--format=${format}`, "--"]
  const out = git(root, [...args, `:(literal,top)${lockfile}`]).toString()
  return out
    .split("\x1e")
    .map((r) => r.trim())
    .filter(Boolean)
    .map((r) => {
      const [hash, parents, authored, committed, author] = r.split("\x1f") as [string, string, string, string, string]
      return { hash, parents: parents.split(" ").filter(Boolean), authored, committed, author }
    })
}

/** The lockfile's blob in each commit; commits where it doesn't exist are left out. */
function blobsAt(root: string, commits: string[], lockfile: string): Map<string, string> {
  const out = new Map<string, string>()
  if (!commits.length) return out
  const input = commits.map((c) => `${c}:${lockfile}\n`).join("")
  const lines = git(root, ["cat-file", "--batch-check=%(objectname) %(objecttype)"], input).toString().split("\n")
  for (const [i, c] of commits.entries()) {
    const m = lines[i]?.match(/^([0-9a-f]+) blob$/)
    if (m) out.set(c, m[1]!)
  }
  return out
}

function* readBlobs(root: string, blobs: string[]): Generator<[blob: string, text: string]> {
  const out = git(root, ["cat-file", "--batch"], `${blobs.join("\n")}\n`)
  let at = 0
  for (const blob of blobs) {
    const eol = out.indexOf(10, at)
    const size = Number(out.toString("utf8", at, eol).split(" ")[2])
    yield [blob, out.toString("utf8", eol + 1, eol + 1 + size)]
    at = eol + 1 + size + 1
  }
}

function timeline(
  commits: Commit[],
  blobs: Map<string, string>,
  flagged: Map<string, Map<string, string[]> | null>,
  lockfile: string,
  head: Map<string, string[]> | null | undefined,
): Exposure[] {
  const byHash = new Map(commits.map((c) => [c.hash, c]))
  const found = new Map<string, Exposure>()
  /** What a commit's lockfile was flagged for. An unreadable one counts as whatever came before it. */
  const memo = new Map<string, Map<string, string[]>>()
  // Oldest first, so parents are always settled before their children.
  for (const c of [...commits].reverse()) {
    const before = c.parents.filter((p) => byHash.has(p)).map((p) => memo.get(p) ?? new Map<string, string[]>())
    const blob = blobs.get(c.hash)
    const own = blob ? flagged.get(blob) : new Map<string, string[]>()
    const now = own ?? before[0] ?? new Map<string, string[]>()
    memo.set(c.hash, now)
    const change = (date: string): Change => ({ commit: c.hash, date, author: c.author })
    for (const [key, advisories] of now) {
      if (before.some((b) => b.has(key))) continue
      const [name, version] = key.split("\n") as [string, string]
      const e = found.get(key) ?? { name, version, advisories, lockfile, added: [], removed: [], current: false }
      // The author date is when the change was made on somebody's machine.
      e.added.push(change(c.authored))
      found.set(key, e)
    }
    for (const key of new Set(before.flatMap((b) => [...b.keys()])))
      if (!now.has(key)) found.get(key)?.removed.push(change(c.committed))
  }
  for (const [key, e] of found) e.current = head?.has(key) ?? false
  return [...found.values()]
}
