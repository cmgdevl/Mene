import semver from "semver"

/**
 * The malware index: every npm package version that OSV lists as malicious (the OpenSSF
 * malicious-packages records) in one text file, so matching can run locally. Built by
 * scripts/build-index.ts and published on the repository's `data` branch.
 *
 * The first line is the JSON header. Every other line is one package, sorted by name:
 *
 *     name <tab> 2025-46969=5.6.1,>=1.0.0<1.2.11 <tab> …
 *
 * Each entry is an advisory id without its "MAL-", then the versions and ranges it flags; without
 * "=" it flags every version. Lookups are a binary search over the text. Parsing 226,000 records
 * into objects froze phones for most of a second, and a project needs only a few of them.
 */
export interface MalwareIndex {
  /** When the index was built (ISO 8601). */
  generated: string
  /** The newest change in the source data (ISO 8601). */
  latest: string
  advisories: number
  /** The package lines, each one between newlines. */
  lines: string
}

/** `[introduced, fixed, lastAffected]`; the end bounds are null when open. */
export type IndexRange = [string, string | null, string | null]

export interface IndexEntry {
  id: string
  /** The releases flagged; both undefined when every version is. */
  versions?: string[]
  ranges?: IndexRange[]
}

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
export const INDEX_URL = `${REPO_RAW}/index.txt.gz`
export const RECENT_URL = `${REPO_RAW}/recent.json`

/** Past this age the index is still used, but the caller warns: new malware may be missing from it. */
export const STALE_AFTER_MS = 48 * 60 * 60 * 1000

const FORMAT = 2

export function encodeIndex(
  meta: Pick<MalwareIndex, "generated" | "latest" | "advisories">,
  packages: Record<string, IndexEntry[]>,
): string {
  const lines = Object.keys(packages)
    .sort()
    .map((name) => [name, ...packages[name]!.map(encodeEntry)].join("\t"))
  return `${JSON.stringify({ format: FORMAT, ...meta })}\n${lines.join("\n")}\n`
}

function encodeEntry({ id, versions = [], ranges = [] }: IndexEntry): string {
  const range = ([from, fixed, last]: IndexRange) =>
    `>=${from}${fixed === null ? "" : `<${fixed}`}${last === null ? "" : `<=${last}`}`
  const flagged = [...versions, ...ranges.map(range)]
  return id.replace(/^MAL-/, "") + (flagged.length ? `=${flagged.join(",")}` : "")
}

function decodeEntry(text: string): IndexEntry {
  const at = text.indexOf("=")
  if (at === -1) return { id: `MAL-${text}` }
  const versions: string[] = []
  const ranges: IndexRange[] = []
  for (const part of text.slice(at + 1).split(",")) {
    const m = part.match(/^>=([^<]+)(?:<(?!=)([^<]+))?(?:<=(.+))?$/)
    if (m) ranges.push([m[1]!, m[2] ?? null, m[3] ?? null])
    else versions.push(part)
  }
  return { id: `MAL-${text.slice(0, at)}`, versions, ranges }
}

export function parseIndex(text: string): MalwareIndex {
  const eol = text.indexOf("\n")
  let head: Partial<MalwareIndex & { format: number }> | null
  try {
    head = JSON.parse(text.slice(0, eol))
  } catch {
    throw new IndexError("the malware index is malformed")
  }
  if (head?.format !== FORMAT) throw new IndexError("unknown malware index format; update Mene")
  const { generated = "", latest = "", advisories = 0 } = head
  const lines = text.slice(eol)
  // An empty or cut-off index would make projects look clean.
  if (Number.isNaN(Date.parse(generated)) || lines.length < 3 || !lines.endsWith("\n"))
    throw new IndexError("the malware index is malformed or incomplete")
  return { generated, latest, advisories, lines }
}

/** What the index says about a package; empty when it isn't known to be malicious. */
export function entriesFor({ lines }: MalwareIndex, name: string): IndexEntry[] {
  // `lo` and `hi` always sit on newlines, with the line sought somewhere between them.
  let lo = 0
  let hi = lines.length - 1
  while (lo < hi) {
    const mid = (lo + hi) >> 1
    const start = lines.lastIndexOf("\n", mid)
    const end = lines.indexOf("\n", start + 1)
    const tab = lines.indexOf("\t", start)
    const found = lines.slice(start + 1, tab)
    if (found === name)
      return lines
        .slice(tab + 1, end)
        .split("\t")
        .map(decodeEntry)
    if (found < name) lo = end
    else hi = start
  }
  return []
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
  return entriesFor(index, name)
    .filter((e) => flags(e, version))
    .map((e) => e.id)
}

/** Whether an advisory flags every version of the package, so there is no safe version to move to. */
export function isWhollyMalicious(index: MalwareIndex, name: string): boolean {
  return entriesFor(index, name).some((e) => !e.versions)
}

function flags({ versions, ranges = [] }: IndexEntry, version: string): boolean {
  if (!versions || versions.includes(version)) return true
  if (!semver.valid(version)) return false
  return ranges.some(
    ([from, fixed, last]) =>
      (from === "0" || semver.gte(version, from)) &&
      (fixed === null || semver.lt(version, fixed)) &&
      (last === null || semver.lte(version, last)),
  )
}

export const advisoryUrl = (id: string) => `https://osv.dev/vulnerability/${encodeURIComponent(id)}`
