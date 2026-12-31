/** Reads one OSV malware record into the index entry for a package. */
import semver from "semver"
import type { IndexEntry, IndexRange } from "../packages/sdk/src/index"

type OsvEvent = { introduced?: string; fixed?: string; last_affected?: string }
interface OsvAffected {
  package?: { ecosystem?: string; name?: string }
  versions?: string[]
  ranges?: { type: string; events: OsvEvent[] }[]
}
export interface OsvRecord {
  id: string
  modified: string
  published?: string
  withdrawn?: string
  details?: string
  affected?: OsvAffected[]
}

const ok = (v: string) => v === "0" || semver.valid(v) !== null

/** OSV events alternate openings and closings; each opening pairs with the closing after it. */
function toRanges(events: OsvEvent[]): IndexRange[] {
  const out: IndexRange[] = []
  for (const e of events) {
    if (e.introduced !== undefined && ok(e.introduced)) out.push([e.introduced, null, null])
    const open = out.at(-1)
    if (open && e.fixed !== undefined && ok(e.fixed)) open[1] = e.fixed
    if (open && e.last_affected !== undefined && ok(e.last_affected)) open[2] = e.last_affected
  }
  return out
}

/**
 * How OpenSSF words a record for a real package that a worm took over. Keep this narrow: looser words such
 * as "hijack" also appear in records for packages that were always malware, and those must stay flagged whole.
 */
const TAKEN_OVER = /\bpackage was compromised by\b/i

const everyVersion = ([from, fixed, last]: IndexRange) => from === "0" && fixed === null && last === null

/**
 * The entry for one affected package, or null when the record names no version Mene can check. An entry
 * without versions or ranges flags every version.
 *
 * Some records for a package that was taken over name the hijacked releases and also carry the range "every
 * version". The named releases win there, so the project's clean releases aren't flagged.
 */
export function toEntry(record: Pick<OsvRecord, "id" | "details">, affected: OsvAffected): IndexEntry | null {
  const versions = affected.versions ?? []
  let ranges = (affected.ranges ?? []).filter((x) => x.type === "SEMVER").flatMap((x) => toRanges(x.events))
  if (versions.length && TAKEN_OVER.test(record.details ?? "")) ranges = ranges.filter((x) => !everyVersion(x))
  if (ranges.some(everyVersion)) return { id: record.id }
  return versions.length || ranges.length ? { id: record.id, versions, ranges } : null
}
