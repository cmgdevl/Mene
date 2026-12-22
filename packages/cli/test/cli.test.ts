import { spawn, spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, utimesSync, writeFileSync } from "node:fs"
import { type Server, createServer } from "node:http"
import type { AddressInfo } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { gzipSync } from "node:zlib"
import { encodeIndex } from "@mene/sdk"
import { afterAll, beforeAll, describe, expect, it } from "vitest"

const root = fileURLToPath(new URL("../../../", import.meta.url))
const example = (n: string) => join(root, "examples", n, "package-lock.json")
const gz = (generated = new Date().toISOString(), extra = {}) =>
  gzipSync(
    encodeIndex(
      { generated, latest: generated, advisories: 3 },
      {
        chalk: [{ id: "MAL-1", versions: ["5.6.1"] }],
        debug: [{ id: "MAL-2", versions: ["4.4.2"] }],
        evil: [{ id: "MAL-3" }],
        ...extra,
      },
    ),
  )
const dir = () => mkdtempSync(join(tmpdir(), "mene-"))
/** A cache directory holding an index saved `ageMs` ago. */
function cache(body = gz(), ageMs = 0) {
  const d = dir()
  const f = join(d, "index.txt.gz")
  writeFileSync(f, body)
  const t = new Date(Date.now() - ageMs)
  utimesSync(f, t, t)
  return d
}

let server: Server
let served: { status: number; body: Buffer } = { status: 200, body: gz() }
let hits = 0
beforeAll(async () => {
  server = createServer((_q, r) => {
    hits++
    r.writeHead(served.status).end(served.body)
  })
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok))
})
afterAll(() => void server.close())

function mene(args: string[], cacheDir = dir(), cwd = dir()) {
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/index.txt.gz`
  const child = spawn(
    process.execPath,
    ["--import", join(root, "node_modules/tsx/dist/loader.mjs"), join(root, "packages/cli/src/index.ts"), ...args],
    {
      cwd,
      env: {
        ...process.env,
        MENE_CACHE_DIR: cacheDir,
        MENE_INDEX_URL: url,
        TSX_TSCONFIG_PATH: join(root, "tsconfig.base.json"),
      },
    },
  )
  let out = ""
  let err = ""
  child.stdout.on("data", (d) => {
    out += d
  })
  child.stderr.on("data", (d) => {
    err += d
  })
  return new Promise<{ code: number | null; out: string; err: string }>((ok) =>
    child.on("close", (code) => ok({ code, out, err })),
  )
}

describe("mene check", { timeout: 60_000 }, () => {
  it("exits 1 on a hijacked project and 0 on a clean one", async () => {
    const [bad, good] = await Promise.all([
      mene(["check", "--no-registry", "--lockfile", example("chalk-attack")]),
      mene(["check", "--no-registry", "--lockfile", example("clean")]),
    ])
    expect(bad.code).toBe(1)
    expect(bad.out).toContain("chalk@5.6.1")
    expect(bad.out).toContain("https://osv.dev/vulnerability/MAL-1")
    expect(good.code).toBe(0)
    expect(good.out).toContain("no known malicious packages")
  })
  it("finds the lockfile by itself, and honours mene.config.json", async () => {
    const cwd = dir()
    writeFileSync(join(cwd, "yarn.lock"), '# yarn lockfile v1\n\nchalk@^5:\n  version "5.6.1"\n')
    expect((await mene(["--no-registry"], cache(), cwd)).code).toBe(1)
    writeFileSync(join(cwd, "mene.config.json"), JSON.stringify({ ignore: ["chalk@5.6.1"] }))
    expect((await mene([], cache(), cwd)).code).toBe(0)
  })
  it("--json is machine-readable", async () => {
    const r = await mene(["check", "--offline", "--json", "--lockfile", example("chalk-attack")], cache())
    expect(JSON.parse(r.out)).toMatchObject({ manager: "npm", matches: [{}, {}], index: { source: "cache" } })
  })
  it("exits 2, never 0 or 1, when it can't tell", async () => {
    const cwd = dir()
    writeFileSync(join(cwd, "mene.config.json"), "{ nope")
    mkdirSync(join(cwd, "sub"))
    const runs = await Promise.all([
      mene(["check", "--offline", "--lockfile", example("clean")]), // nothing saved
      mene(["check"], cache()), // no lockfile here
      mene(["check", "--lockfile", "missing.json"], cache()),
      mene(["check", "--bogus"], cache()),
      mene(["check", "--lockfile", example("clean")], cache(), cwd), // broken config
    ])
    expect(runs.map((r) => r.code)).toEqual([2, 2, 2, 2, 2])
    expect((await mene(["--version"])).code).toBe(0)
  })
})

describe("the saved index", { timeout: 60_000 }, () => {
  const check = (c: string) => mene(["check", "--no-registry", "--lockfile", example("clean")], c)
  const HOUR = 3_600_000
  it("is reused while fresh and refreshed after an hour", async () => {
    hits = 0
    await check(cache())
    expect(hits).toBe(0)
    await check(cache(gz("2026-01-01T00:00:00Z"), 2 * HOUR))
    expect(hits).toBe(1)
  })
  it("is used with a warning when the download fails, and says when it is old", async () => {
    served = { status: 503, body: Buffer.from("") }
    const r = await check(cache(gz("2026-01-01T00:00:00Z"), 2 * HOUR))
    expect(r.code).toBe(0)
    expect(r.err).toMatch(/HTTP 503/)
    expect(r.err).toMatch(/days old/)
    expect((await check(dir())).code).toBe(2)
    served = { status: 200, body: gz() }
  })
  it("isn't replaced by a corrupt or older download", async () => {
    served = { status: 200, body: Buffer.from("<html>") }
    const c = cache(gz(undefined, { "node-kept": [{ id: "MAL-9" }] }), 2 * HOUR)
    expect((await check(c)).err).toMatch(/decompressed/)
    served = { status: 200, body: gz("2020-01-01T00:00:00Z") }
    await check(c)
    expect(readFileSync(join(c, "index.txt.gz")).length).toBeGreaterThan(gz().length)
    served = { status: 200, body: gz() }
  })
})

describe("mene scan", { timeout: 60_000 }, () => {
  it("checks every project under a folder, and says what it couldn't read", async () => {
    const cwd = dir()
    const put = (p: string, text: string) => {
      mkdirSync(join(cwd, p, ".."), { recursive: true })
      writeFileSync(join(cwd, p), text)
    }
    const yarn = (v: string) => `# yarn lockfile v1\n\nchalk@^5:\n  version "${v}"\n`
    put("a/yarn.lock", yarn("5.6.0"))
    put("a/node_modules/x/yarn.lock", yarn("5.6.1"))
    put("b/c/yarn.lock", yarn("5.6.0"))
    const clean = await mene(["scan", "--no-registry"], cache(), cwd)
    expect(clean.code).toBe(0)
    expect(clean.out).toContain("2 projects")

    // None of this is in Git, so nothing can be said about the past.
    const past = await mene(["scan", "--history", "--no-registry"], cache(), cwd)
    expect(past.code).toBe(2)
    expect(past.err).toContain("its past is unknown")
    expect(past.out).not.toContain("✓")
    for (const args of [
      ["init", "-q"],
      ["add", "-A"],
      ["commit", "-qm", "x"],
    ])
      spawnSync("git", ["-c", "user.name=A", "-c", "user.email=a@example.com", ...args], { cwd })
    expect((await mene(["scan", "--history", "--no-registry"], cache(), cwd)).out).toContain("now or in the past")

    put("broken/yarn.lock", "nope")
    expect((await mene(["scan", "--no-registry"], cache(), cwd)).code).toBe(2)
    put("d/yarn.lock", yarn("5.6.1"))
    const bad = await mene(["scan", ".", "--no-registry"], cache(), cwd)
    expect(bad.code).toBe(1)
    expect(bad.out).toContain("d/yarn.lock")
    expect(bad.err).toContain("broken/yarn.lock")
    expect((await mene(["scan", "a/node_modules/x/.."], cache(), dir())).code).toBe(2)
  })
})

describe("mene package", { timeout: 60_000 }, () => {
  it("tells a hijacked release from a clean one and from pure malware", async () => {
    const c = cache()
    const [bad, good, some, all] = await Promise.all([
      mene(["package", "chalk@5.6.1"], c),
      mene(["package", "chalk@5.6.0", "@s/fine"], c),
      mene(["package", "chalk"], c),
      mene(["package", "evil"], c),
    ])
    expect([bad.code, good.code, some.code, all.code]).toEqual([1, 0, 0, 1])
    expect(some.out).toContain("5.6.1")
  })
})
