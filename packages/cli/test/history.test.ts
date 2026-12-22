import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { encodeIndex, parseIndex } from "@mene/sdk"
import { describe, expect, it } from "vitest"
import { searchHistory } from "../src/history"

const index = parseIndex(
  encodeIndex(
    { generated: "2026-12-22T00:00:00Z", latest: "2026-12-22T00:00:00Z", advisories: 2 },
    { axios: [{ id: "MAL-1", versions: ["1.14.1"] }], evil: [{ id: "MAL-2" }] },
  ),
)
const yarn = (...specs: string[]) =>
  `# yarn lockfile v1\n\n${specs.map((s) => `${s.split("@")[0]}@*:\n  version "${s.split("@")[1]}"\n`).join("\n")}`

/** A throwaway repository whose commits are a day apart. */
function repo() {
  const cwd = mkdtempSync(join(tmpdir(), "mene-git-"))
  let day = 0
  const git = (...args: string[]) => {
    const at = `2026-03-${String(day || 1).padStart(2, "0")}T12:00:00Z`
    const r = spawnSync("git", ["-c", "user.name=Ann", "-c", "user.email=a@example.com", ...args], {
      cwd,
      encoding: "utf8",
      env: { ...process.env, GIT_AUTHOR_DATE: at, GIT_COMMITTER_DATE: at, GIT_CONFIG_GLOBAL: "/dev/null" },
    })
    if (r.status !== 0) throw new Error(r.stderr)
    return r.stdout.trim()
  }
  git("init", "-q", "-b", "main")
  return {
    cwd,
    git,
    commit(files: Record<string, string>) {
      day++
      for (const [f, text] of Object.entries(files)) {
        mkdirSync(dirname(join(cwd, f)), { recursive: true })
        writeFileSync(join(cwd, f), text)
      }
      git("add", "-A")
      git("commit", "-q", "--allow-empty", "-m", `day ${day}`)
    },
  }
}
const dates = (cs: { date: string }[]) => cs.map((c) => c.date.slice(8, 10))

describe("searchHistory", () => {
  it("dates a hijacked release that has since been removed", () => {
    const r = repo()
    r.commit({ "yarn.lock": yarn("axios@1.14.0") })
    r.commit({ "yarn.lock": yarn("axios@1.14.1") })
    r.commit({ "readme.md": "unrelated" })
    r.commit({ "yarn.lock": yarn("axios@1.14.1", "left@1.0.0") })
    r.commit({ "yarn.lock": yarn("axios@1.15.0") })
    const h = searchHistory(index, { cwd: r.cwd })
    expect(h).toMatchObject({ complete: true, revisions: 4, lockfiles: ["yarn.lock"] })
    expect(h.exposures).toHaveLength(1)
    expect(h.exposures[0]).toMatchObject({ name: "axios", version: "1.14.1", advisories: ["MAL-1"], current: false })
    expect(dates(h.exposures[0]!.added)).toEqual(["02"])
    expect(dates(h.exposures[0]!.removed)).toEqual(["05"])
    expect(h.exposures[0]!.added[0]!.author).toBe("Ann")
  })

  it("reports each time it came back, and that it is still there", () => {
    const r = repo()
    r.commit({ "yarn.lock": yarn("evil@1.0.0") })
    r.commit({ "yarn.lock": yarn("ok@1.0.0") })
    r.commit({ "yarn.lock": yarn("evil@1.0.0") })
    const [e] = searchHistory(index, { cwd: r.cwd }).exposures
    expect(dates(e!.added)).toEqual(["01", "03"])
    expect(dates(e!.removed)).toEqual(["02"])
    expect(e!.current).toBe(true)
  })

  it("finds one that only lived on a branch, once merged or with --all", () => {
    const r = repo()
    r.commit({ "yarn.lock": yarn("axios@1.14.0") })
    r.git("checkout", "-q", "-b", "feature")
    r.commit({ "yarn.lock": yarn("axios@1.14.1") })
    r.commit({ "yarn.lock": yarn("axios@1.14.0") })
    r.git("checkout", "-q", "main")
    r.commit({ "readme.md": "main moves on" })
    expect(searchHistory(index, { cwd: r.cwd }).exposures).toEqual([])
    expect(searchHistory(index, { cwd: r.cwd, all: true }).exposures).toHaveLength(1)
    r.git("merge", "-q", "--no-ff", "-m", "merge", "feature")
    const [e] = searchHistory(index, { cwd: r.cwd }).exposures
    expect(dates(e!.added)).toEqual(["02"])
    expect(dates(e!.removed)).toEqual(["03"])
    expect(e!.current).toBe(false)
  })

  it("lists a fix where it was made and where it was merged", () => {
    const r = repo()
    r.commit({ "yarn.lock": yarn("evil@1.0.0") })
    r.git("checkout", "-q", "-b", "fix")
    r.commit({ "yarn.lock": yarn("ok@1.0.0") })
    r.git("checkout", "-q", "main")
    r.commit({ "readme.md": "x" })
    r.git("merge", "-q", "--no-ff", "-m", "merge", "fix")
    const [e] = searchHistory(index, { cwd: r.cwd }).exposures
    expect(e!.added).toHaveLength(1)
    expect(dates(e!.removed)).toEqual(["02", "03"])
    expect(e!.current).toBe(false)
  })

  it("judges what is there now by HEAD, whatever --all finds elsewhere", () => {
    const r = repo()
    r.commit({ "yarn.lock": yarn("ok@1.0.0") })
    r.git("checkout", "-q", "-b", "other")
    r.commit({ "yarn.lock": yarn("evil@1.0.0") })
    expect(searchHistory(index, { cwd: r.cwd }).exposures[0]!.current).toBe(true)
    r.git("checkout", "-q", "main")
    expect(searchHistory(index, { cwd: r.cwd, all: true }).exposures[0]!.current).toBe(false)
  })

  it("covers every lockfile, deleted ones too, from any folder; --lockfile narrows it", () => {
    const r = repo()
    r.commit({ "apps/web/yarn.lock": yarn("evil@1.0.0"), "yarn.lock": yarn("ok@1.0.0"), "apps/api/x": "" })
    r.git("rm", "-q", "apps/web/yarn.lock")
    r.commit({})
    const h = searchHistory(index, { cwd: join(r.cwd, "apps/api") })
    expect(h.lockfiles).toEqual(["apps/web/yarn.lock", "yarn.lock"])
    expect(h.exposures[0]).toMatchObject({ lockfile: "apps/web/yarn.lock", current: false })
    expect(searchHistory(index, { cwd: r.cwd, lockfile: "yarn.lock" }).exposures).toEqual([])
    expect(searchHistory(index, { cwd: r.cwd, ignore: ["MAL-2"] }).exposures).toEqual([])
  })

  it("skips a broken old lockfile without inventing a gap", () => {
    const r = repo()
    r.commit({ "package-lock.json": JSON.stringify({ packages: { "node_modules/evil": { version: "1.0.0" } } }) })
    r.commit({ "package-lock.json": "{\n<<<<<<< HEAD\n" })
    r.commit({ "package-lock.json": JSON.stringify({ packages: { "node_modules/ok": { version: "1.0.0" } } }) })
    const h = searchHistory(index, { cwd: r.cwd })
    expect(h.warnings[0]).toMatch(/1 old lockfile version;/)
    expect(dates(h.exposures[0]!.removed)).toEqual(["03"])
  })

  it("won't call a shallow clone clean, and explains missing repositories and lockfiles", () => {
    const r = repo()
    r.commit({ "yarn.lock": yarn("evil@1.0.0") })
    r.commit({ "yarn.lock": yarn("ok@1.0.0") })
    const shallow = mkdtempSync(join(tmpdir(), "mene-shallow-"))
    spawnSync("git", ["clone", "-q", "--depth", "1", `file://${r.cwd}`, shallow])
    const h = searchHistory(index, { cwd: shallow })
    expect(h).toMatchObject({ exposures: [], complete: false })
    expect(h.warnings[0]).toMatch(/unshallow/)

    expect(() => searchHistory(index, { cwd: mkdtempSync(join(tmpdir(), "mene-none-")) })).toThrow(/Git repository/)
    const empty = repo()
    empty.commit({ a: "" })
    expect(() => searchHistory(index, { cwd: empty.cwd })).toThrow(/no lockfile was ever committed/)
  })
})
