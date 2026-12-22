import semver from "semver"

/**
 * The malware index: every npm package version that OSV lists as malicious (the OpenSSF
 * malicious-packages records), squeezed into one JSON file so matching can run locally.
 * Built by scripts/build-index.ts and published on the repository's `data` branch.
 */
export interface MalwareIndex {
  format: 1
  /** When the index was built (ISO 8601). */
  generated: string
  /** The newest change in the source data (ISO 8601). */
  latest: string
  advisories: number
  packages: Record<string, IndexEntry[]>
}

/** `[introduced, fixed, lastAffected]`; the end bounds are null when open. */
export type IndexRange = [string, string | null, string | null]

/** `[id]` flags every version of the package; otherwise the listed versions and ranges only. */
export type IndexEntry = [id: string] | [id: string, versions: string[], ranges?: IndexRange[]]

export interface RecentAdvisory {
  id: string
  package: string
  versions: string[]
  published: string
}

/** recent.json: the short lists the site shows. */
export interface RecentFeed {
  generated: string
  latest: string
  advisories: number
  /** Hijacked releases of widely used packages, newest first. */
  notable: RecentAdvisory[]
  /** The newest advisories that flag specific versions. */
  recent: RecentAdvisory[]
}

export class IndexError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "IndexError"
  }
}

const REPO_RAW = "https://raw.githubusercontent.com/cmgdevl/Mene/data"
export const INDEX_URL = `${REPO_RAW}/index.json.gz`
export const RECENT_URL = `${REPO_RAW}/recent.json`

/** Past this age the index is still used, but the caller warns: new malware may be missing from it. */
export const STALE_AFTER_MS = 48 * 60 * 60 * 1000

export function parseIndex(text: string): MalwareIndex {
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch {
    throw new IndexError("the malware index is not valid JSON")
  }
  const i = v as Partial<MalwareIndex> | null
  if (!i || typeof i !== "object" || i.format !== 1) throw new IndexError("unknown malware index format; update Mene")
  if (!i.packages || typeof i.packages !== "object" || Number.isNaN(Date.parse(i.generated ?? "")))
    throw new IndexError("the malware index is malformed")
  // An empty index would make every project look clean.
  if (!Object.keys(i.packages).length) throw new IndexError("the malware index is empty")
  return i as MalwareIndex
}

/** Decompresses and parses the published index. Works in Node 20+ and in browsers. */
export async function readIndex(gz: Uint8Array | ArrayBuffer): Promise<MalwareIndex> {
  let text: string
  try {
    const body = new Response(gz as ArrayBuffer).body!
    text = await new Response(body.pipeThrough(new DecompressionStream("gzip"))).text()
  } catch {
    throw new IndexError("the malware index could not be decompressed")
  }
  return parseIndex(text)
}

/** The advisories that flag `name@version`. */
export function lookup(index: MalwareIndex, name: string, version: string): string[] {
  // npm replaces removed malware with an empty "0.0.1-security" placeholder, which is harmless.
  if (/-security(\.\d+)?$/.test(version)) return []
  const entries = Object.hasOwn(index.packages, name) ? index.packages[name]! : []
  return entries.filter((e) => flags(e, version)).map((e) => e[0])
}

/** Whether an advisory flags every version of the package, so there is no safe version to move to. */
export function isWhollyMalicious(index: MalwareIndex, name: string): boolean {
  return Object.hasOwn(index.packages, name) && index.packages[name]!.some((e) => e.length === 1)
}

function flags([, versions, ranges]: IndexEntry, version: string): boolean {
  if (!versions) return true
  if (versions.includes(version)) return true
  if (!ranges || !semver.valid(version)) return false
  return ranges.some(
    ([from, fixed, last]) =>
      (from === "0" || semver.gte(version, from)) &&
      (fixed === null || semver.lt(version, fixed)) &&
      (last === null || semver.lte(version, last)),
  )
}

export const advisoryUrl = (id: string) => `https://osv.dev/vulnerability/${encodeURIComponent(id)}`
