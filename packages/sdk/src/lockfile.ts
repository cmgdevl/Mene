export type Manager = "npm" | "pnpm" | "yarn" | "bun"

/** One installed package from a lockfile. */
export interface InstalledPackage {
  name: string
  version: string
  /** Where it is installed (npm), or the lockfile entry that names it (pnpm, yarn, bun). */
  path: string
  /** Whether the project depends on it directly; undefined when the lockfile doesn't say. */
  direct?: boolean
}

export interface Lockfile {
  manager: Manager
  packages: InstalledPackage[]
}

export class LockfileError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "LockfileError"
  }
}

/** Lockfile names in the order Mene looks for them. */
export const LOCKFILES = [
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lock",
] as const

/** Parses any supported lockfile, telling them apart by content. Pure: runs in Node and in browsers. */
export function parseLockfile(raw: string): Lockfile {
  const text = raw.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n")
  if (/^\s*\{/.test(text)) {
    // bun.lock is JSON with trailing commas, and its packages are arrays.
    const bun = /"packages"\s*:\s*\{\s*(?:"[^"\n]+"\s*:\s*\[|\})/.test(text) && /"workspaces"\s*:/.test(text)
    return bun ? parseBun(text) : parseNpm(text)
  }
  if (/^lockfileVersion:/m.test(text)) return parsePnpm(text)
  if (/^# yarn lockfile v1|^__metadata:/m.test(text)) return parseYarn(text)
  throw new LockfileError(`unrecognised lockfile (supported: ${LOCKFILES.join(", ")})`)
}

/** Splits "name@version" at the "@" after the name, which may itself start with "@". */
export function splitSpec(spec: string): [name: string, version: string] | undefined {
  const at = spec.indexOf("@", 1)
  return at === -1 ? undefined : [spec.slice(0, at), spec.slice(at + 1)]
}

// ------------------------------------------------------------------ npm

interface V1Dep {
  version?: string
  dependencies?: Record<string, V1Dep>
}

function parseNpm(text: string): Lockfile {
  let json: unknown
  try {
    json = JSON.parse(text)
  } catch {
    throw new LockfileError("lockfile is not valid JSON")
  }
  const lock = json as {
    packages?: Record<string, { version?: string; name?: string; link?: boolean } & Record<string, unknown>>
    dependencies?: Record<string, V1Dep>
  }
  const packages: InstalledPackage[] = []
  if (lock.packages && typeof lock.packages === "object") {
    const direct = new Set<string>()
    // The root and each workspace: every entry outside node_modules.
    for (const [path, meta] of Object.entries(lock.packages)) {
      if (path.includes("node_modules/")) continue
      for (const f of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"])
        for (const n of Object.keys((meta?.[f] as object | undefined) ?? {})) direct.add(n)
    }
    for (const [path, meta] of Object.entries(lock.packages)) {
      if (!path || !meta || meta.link || typeof meta.version !== "string") continue
      const installedAs = nameFromPath(path)
      if (!installedAs) continue
      // `name` is present when the package is installed under an alias.
      const top = path === `node_modules/${installedAs}`
      packages.push({
        name: meta.name ?? installedAs,
        version: meta.version,
        path,
        direct: top && direct.has(installedAs),
      })
    }
    return { manager: "npm", packages }
  }
  if (lock.dependencies && typeof lock.dependencies === "object") {
    walkV1(lock.dependencies, "", packages)
    return { manager: "npm", packages }
  }
  throw new LockfileError("unsupported lockfile: no `packages` or `dependencies` map")
}

function walkV1(deps: Record<string, V1Dep>, prefix: string, out: InstalledPackage[]) {
  for (const [name, dep] of Object.entries(deps)) {
    const path = `${prefix}node_modules/${name}`
    if (typeof dep.version === "string") {
      const alias = dep.version.startsWith("npm:") ? splitSpec(dep.version.slice(4)) : undefined
      if (alias) out.push({ name: alias[0], version: alias[1], path })
      else if (!dep.version.includes(":")) out.push({ name, version: dep.version, path })
    }
    if (dep.dependencies) walkV1(dep.dependencies, `${path}/`, out)
  }
}

/** `node_modules/a/node_modules/@scope/b` → `@scope/b`. Workspace paths without node_modules → null. */
export function nameFromPath(path: string): string | null {
  const idx = path.lastIndexOf("node_modules/")
  if (idx === -1) return null
  const parts = path.slice(idx + "node_modules/".length).split("/")
  if (parts[0]?.startsWith("@")) return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : null
  return parts[0] || null
}

// ------------------------------------------------------------------ pnpm, yarn, bun
// These formats are machine-written with fixed layouts, so entries are read line by line.

/** Adds a package once per name and version. */
function collector(manager: Manager) {
  const seen = new Map<string, InstalledPackage>()
  return {
    add(name: string, version: string, path: string) {
      if (/^\d/.test(version)) seen.set(`${name}@${version}`, { name, version, path })
    },
    done(): Lockfile {
      return { manager, packages: [...seen.values()] }
    },
  }
}

/** The top-level `packages:` keys: `/a/1.0.0` (v5), `/a@1.0.0` (v6), `a@1.0.0` (v9), plus peer suffixes. */
function parsePnpm(text: string): Lockfile {
  const out = collector("pnpm")
  let inside = false
  for (const line of text.split("\n")) {
    if (/^\S/.test(line)) inside = /^packages:/.test(line)
    const key = inside && line.match(/^ {2}(?! )(?:'([^']+)'|"([^"]+)"|([^\s'"].*?)):(?:\s|$)/)
    if (!key) continue
    const path = (key[1] ?? key[2] ?? key[3])!
    const spec = path.replace(/^\//, "").replace(/\(.*$/, "")
    const v5 = spec.match(/^((?:@[^/@]+\/)?[^/@]+)\/(\d[^_/]*)/)
    const [name, version] = v5 ? [v5[1]!, v5[2]!] : (splitSpec(spec) ?? [])
    if (name && version) out.add(name, version, path)
  }
  return out.done()
}

/** Yarn v1 and Berry: an unindented key listing ranges, then an indented version (and resolution). */
function parseYarn(text: string): Lockfile {
  const out = collector("yarn")
  for (const block of text.split(/\n(?=\S)/)) {
    const head = block.match(/^(?!#|__metadata)(\S.*):\n/)
    const version = block.match(/^ {2}version:? "?([^"\n]+)"?$/m)?.[1]
    if (!head || !version) continue
    const path = head[1]!.replace(/"/g, "")
    const resolution = block.match(/^ {2}resolution: "?([^"\n]+)"?$/m)?.[1]
    const [asked, range] = splitSpec(path.split(/,\s*/)[0]!) ?? []
    // Berry names the real package in `resolution`; v1 aliases carry it in the range.
    const alias = range?.startsWith("npm:") ? splitSpec(range.slice(4))?.[0] : undefined
    const name = resolution ? splitSpec(resolution)?.[0] : (alias ?? asked)
    if (name && !resolution?.includes("@workspace:")) out.add(name, version, path)
  }
  return out.done()
}

/** bun.lock: `"key": ["name@version", …]` entries under `packages`. */
function parseBun(text: string): Lockfile {
  const out = collector("bun")
  const body = text.slice(text.search(/"packages"\s*:/))
  for (const m of body.matchAll(/^\s*"([^"]+)"\s*:\s*\[\s*"([^"]+)"/gm)) {
    const [name, version] = splitSpec(m[2]!) ?? []
    if (name && version) out.add(name, version, m[1]!)
  }
  return out.done()
}
