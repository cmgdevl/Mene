import { readFileSync } from "node:fs"
import { describe, expect, it, vi } from "vitest"
import { encodeIndex, parseIndex } from "../src/index-format"
import { type InstalledPackage, type Manager, parseLockfile } from "../src/lockfile"
import { addSafeVersions, matchLockfile, pickSafeVersion, planFixes } from "../src/match"

const index = parseIndex(
  encodeIndex(
    { generated: "2026-12-22T00:00:00Z", latest: "2026-12-22T00:00:00Z", advisories: 3 },
    {
      chalk: [{ id: "MAL-1", versions: ["5.6.1"] }],
      debug: [{ id: "MAL-2", versions: ["4.4.2"] }],
      evil: [{ id: "MAL-3" }],
    },
  ),
)
const example = (n: string) =>
  parseLockfile(readFileSync(new URL(`../../../examples/${n}/package-lock.json`, import.meta.url), "utf8"))
const lock = (manager: Manager, ...packages: InstalledPackage[]) => ({ manager, packages })
const pkg = (name: string, version: string, direct?: boolean, path = name): InstalledPackage => ({
  name,
  version,
  path,
  direct,
})

describe("matchLockfile", () => {
  it("flags the hijacked example and passes the clean one", () => {
    const hits = matchLockfile(example("chalk-attack"), index)
    expect(hits.map((m) => `${m.name}@${m.version}`).sort()).toEqual(["chalk@5.6.1", "debug@4.4.2"])
    expect(matchLockfile(example("clean"), index)).toEqual([])
  })
  it("ignores by advisory, package or exact version", () => {
    const l = lock("npm", pkg("chalk", "5.6.1"))
    for (const i of ["MAL-1", "chalk", "chalk@5.6.1"]) expect(matchLockfile(l, index, [i])).toEqual([])
    expect(matchLockfile(l, index, ["chalk@5.6.0", "MAL-2"])).toHaveLength(1)
  })
})

describe("safe versions", () => {
  it("prefers the last clean release before the hijack, in the same major", () => {
    expect(pickSafeVersion(index, "chalk", "5.6.1", ["4.1.2", "5.6.0", "5.6.1", "5.6.2", "6.0.0-beta"])).toBe("5.6.0")
    expect(pickSafeVersion(index, "chalk", "5.6.1", ["4.1.2", "5.6.1", "5.6.2"])).toBe("4.1.2")
    expect(pickSafeVersion(index, "chalk", "5.6.1", ["5.6.1", "5.6.2"])).toBe("5.6.2")
    expect(pickSafeVersion(index, "chalk", "5.6.1", ["5.6.1"])).toBeUndefined()
  })
  it("asks the registry only about flagged packages, and survives it being down", async () => {
    const matches = matchLockfile(lock("npm", pkg("chalk", "5.6.1"), pkg("evil", "1.0.0"), pkg("fine", "1.0.0")), index)
    const get = vi.fn(async () => new Response(JSON.stringify({ versions: { "5.6.0": {}, "5.6.1": {} } })))
    await addSafeVersions(matches, index, get as never)
    expect(get.mock.calls.map((c) => (c as unknown[])[0])).toEqual(["https://registry.npmjs.org/chalk"])
    expect(matches[0]!.safeVersion).toBe("5.6.0")

    const offline = matchLockfile(lock("npm", pkg("chalk", "5.6.1")), index)
    await addSafeVersions(offline, index, (() => Promise.reject(new Error("offline"))) as never)
    expect(offline[0]!.safeVersion).toBeUndefined()
  })
})

describe("planFixes", () => {
  const plan = (l: ReturnType<typeof lock>) => {
    const m = matchLockfile(l, index)
    for (const x of m) if (!x.removeEntirely) x.safeVersion = x.name === "chalk" ? "5.6.0" : "4.4.1"
    return planFixes(m, l)
  }
  it("installs direct dependencies, overrides nested ones, removes pure malware", () => {
    expect(
      plan(lock("npm", pkg("chalk", "5.6.1", true), pkg("debug", "4.4.2", false), pkg("evil", "1.0.0", true))),
    ).toEqual({
      commands: ["npm uninstall evil", "npm install chalk@5.6.0"],
      overrides: { overrides: { debug: "4.4.1" } },
      removeParentsOf: [],
    })
  })
  it("refers to a direct dependency as $name, even when only the nested copy is flagged", () => {
    const l = lock("npm", pkg("chalk", "5.6.0", true, "node_modules/chalk"), pkg("chalk", "5.6.1", false, "nested"))
    expect(plan(l)).toMatchObject({ commands: [], overrides: { overrides: { chalk: "$chalk" } } })
  })
  it.each([
    ["pnpm", { pnpm: { overrides: { chalk: "5.6.0" } } }],
    ["yarn", { resolutions: { chalk: "5.6.0" } }],
    ["bun", { overrides: { chalk: "5.6.0" } }],
  ] as const)("uses %s's own override field", (manager, overrides) => {
    expect(plan(lock(manager, pkg("chalk", "5.6.1"), pkg("evil", "1.0.0")))).toEqual({
      commands: [],
      overrides,
      removeParentsOf: ["evil"],
    })
  })
})
