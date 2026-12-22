import type { MalwareIndex } from "./index-format"
import { LOCKFILES, parseLockfile } from "./lockfile"
import { type Match, matchLockfile } from "./match"

export interface OwnerReport {
  /** Repositories looked at, forks left out. */
  repositories: number
  /** Repositories whose root folder has a lockfile that was read. */
  checked: number
  affected: { repository: string; lockfile: string; matches: Match[] }[]
  /** Repositories that couldn't be checked, with the reason. */
  failed: { repository: string; why: string }[]
  /** The account has more repositories than were looked at. */
  truncated: boolean
}

export class GitHubError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "GitHubError"
  }
}

const RAW = "https://raw.githubusercontent.com"
/** GitHub lists at most this many repositories in one request. */
const LIMIT = 100
const PARALLEL = 8

/** Checks the lockfile in the root folder of each public repository of a GitHub user or organisation. */
export async function checkOwner(
  owner: string,
  index: MalwareIndex,
  opts: { get?: typeof fetch; onProgress?: (done: number, total: number) => void } = {},
): Promise<OwnerReport> {
  const get: typeof fetch = opts.get ?? ((...a) => fetch(...a))
  const r = await get(`https://api.github.com/users/${encodeURIComponent(owner)}/repos?per_page=${LIMIT}&sort=pushed`)
  if (r.status === 404) throw new GitHubError(`GitHub has no user or organisation called ${owner}.`)
  if (r.status === 403 || r.status === 429)
    throw new GitHubError(
      "GitHub only allows a limited number of these an hour. Try again later, or check one repository.",
    )
  if (!r.ok) throw new GitHubError(`GitHub answered with an error (${r.status}). Try again in a moment.`)
  const listed = (await r.json()) as { full_name: string; fork: boolean }[]
  const names = listed.filter((x) => !x.fork).map((x) => x.full_name)

  const report: OwnerReport = {
    repositories: names.length,
    checked: 0,
    affected: [],
    failed: [],
    truncated: listed.length === LIMIT,
  }
  /** A file's text, or undefined when the repository doesn't have it. */
  const file = async (repository: string, path: string) => {
    const f = await get(`${RAW}/${repository}/HEAD/${path}`)
    if (f.status === 404) return undefined
    if (!f.ok) throw new Error(f.status === 429 ? "GitHub is limiting requests" : `GitHub answered ${f.status}`)
    return f.text()
  }
  const check = async (repository: string) => {
    // Without a package.json there is nothing to look for, which saves a request per lockfile name.
    if ((await file(repository, "package.json")) === undefined) return
    for (const lockfile of LOCKFILES) {
      const text = await file(repository, lockfile)
      if (text === undefined) continue
      const matches = matchLockfile(parseLockfile(text), index)
      report.checked++
      if (matches.length) report.affected.push({ repository, lockfile, matches })
      return
    }
  }
  let next = 0
  let done = 0
  const worker = async () => {
    while (next < names.length) {
      const repository = names[next++]!
      try {
        await check(repository)
      } catch (err) {
        report.failed.push({ repository, why: (err as Error).message })
      }
      opts.onProgress?.(++done, names.length)
    }
  }
  await Promise.all(Array.from({ length: PARALLEL }, worker))
  const byName = (a: { repository: string }, b: { repository: string }) => (a.repository < b.repository ? -1 : 1)
  report.affected.sort(byName)
  report.failed.sort(byName)
  return report
}
