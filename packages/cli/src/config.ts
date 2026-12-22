import { existsSync, readFileSync } from "node:fs"
import { join, resolve } from "node:path"
import { INDEX_URL, LOCKFILES } from "@mene/sdk"

export interface MeneConfig {
  /** Advisory ids, package names or name@version that the project has reviewed and accepts. */
  ignore: string[]
  indexUrl: string
}

/** ./mene.config.json (or --config), then MENE_INDEX_URL, then the defaults. */
export function loadConfig(path?: string): MeneConfig {
  const file = resolve(path ?? "mene.config.json")
  let raw: { ignore?: unknown; indexUrl?: unknown } = {}
  if (existsSync(file)) {
    try {
      raw = JSON.parse(readFileSync(file, "utf8"))
    } catch {
      throw new Error(`${file} is not valid JSON`)
    }
  } else if (path) throw new Error(`config file not found: ${path}`)
  const ignore = raw.ignore ?? []
  if (!Array.isArray(ignore) || ignore.some((x) => typeof x !== "string"))
    throw new Error(`"ignore" in ${file} must be a list of strings`)
  if (raw.indexUrl !== undefined && typeof raw.indexUrl !== "string")
    throw new Error(`"indexUrl" in ${file} must be a string`)
  return { ignore, indexUrl: raw.indexUrl ?? (process.env.MENE_INDEX_URL || INDEX_URL) }
}

/** The lockfile to scan: the one asked for, else the first supported one in the directory. */
export function findLockfile(asked?: string, dir = "."): string {
  if (asked) {
    if (!existsSync(asked)) throw new Error(`lockfile not found: ${asked}`)
    return asked
  }
  const found = LOCKFILES.map((f) => join(dir, f)).find((f) => existsSync(f))
  if (found) return found
  if (existsSync(join(dir, "bun.lockb")))
    throw new Error("bun.lockb is binary; run `bun install --save-text-lockfile` to get a bun.lock")
  throw new Error(`no lockfile here (looked for ${LOCKFILES.join(", ")}); pass --lockfile <path>`)
}
