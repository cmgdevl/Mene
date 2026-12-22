import { existsSync, mkdirSync, readFileSync, renameSync, statSync, utimesSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"
import { type MalwareIndex, STALE_AFTER_MS, readIndex } from "@mene/sdk"

/** A saved index younger than this is used without asking the network. */
const FRESH_MS = 60 * 60 * 1000

export function cachePath(): string {
  const dir = process.env.MENE_CACHE_DIR ?? join(process.env.XDG_CACHE_HOME ?? join(homedir(), ".cache"), "mene")
  return join(dir, "index.json.gz")
}

export interface Loaded {
  index: MalwareIndex
  source: "network" | "cache"
  warnings: string[]
}

/**
 * Loads the malware index: the saved copy if it is recent, else a fresh download, else the saved
 * copy with a warning. With neither it throws, so an unverifiable project never looks clean.
 */
export async function loadIndex(url: string, opts: { offline?: boolean; refresh?: boolean } = {}): Promise<Loaded> {
  const warnings: string[] = []
  const path = cachePath()
  let saved: MalwareIndex | undefined
  let age = Number.POSITIVE_INFINITY
  if (existsSync(path)) {
    try {
      saved = await readIndex(readFileSync(path))
      age = Date.now() - statSync(path).mtimeMs
    } catch {
      warnings.push(`ignored the unreadable saved index at ${path}`)
    }
  }
  const done = (index: MalwareIndex, source: Loaded["source"]): Loaded => {
    const old = Date.now() - Date.parse(index.generated)
    if (old > STALE_AFTER_MS)
      warnings.push(`the malware index is ${Math.floor(old / 86_400_000)} days old; newer malware may be missed`)
    return { index, source, warnings }
  }

  if (saved && (opts.offline || (age < FRESH_MS && !opts.refresh))) return done(saved, "cache")
  if (opts.offline) throw new Error("--offline needs a saved index; run `mene update` online first")
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(60_000) })
    if (!r.ok) throw new Error(`HTTP ${r.status}`)
    const gz = new Uint8Array(await r.arrayBuffer())
    const index = await readIndex(gz)
    if (saved && Date.parse(index.generated) < Date.parse(saved.generated)) {
      // A CDN edge can lag; never step back to an index that knows less.
      utimesSync(path, new Date(), new Date())
      return done(saved, "cache")
    }
    try {
      save(path, gz)
    } catch (err) {
      warnings.push(`couldn't save the index: ${(err as Error).message}`)
    }
    return done(index, "network")
  } catch (err) {
    const why = (err as Error).message
    if (!saved) throw new Error(`couldn't download the malware index and none is saved: ${why}`)
    warnings.push(`couldn't download the malware index, using the saved one: ${why}`)
    return done(saved, "cache")
  }
}

/** Written to a temporary file first, so a parallel run never reads half an index. */
function save(path: string, gz: Uint8Array) {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.${process.pid}.tmp`
  writeFileSync(tmp, gz)
  renameSync(tmp, path)
}
