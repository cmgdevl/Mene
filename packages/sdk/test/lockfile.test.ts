import { readFileSync } from "node:fs"
import { describe, expect, it } from "vitest"
import { nameFromPath, parseLockfile, splitSpec } from "../src/lockfile"

const fixture = (p: string) => readFileSync(new URL(`../../../examples/${p}`, import.meta.url), "utf8")
const specs = (text: string) => parseLockfile(text).packages.map((p) => `${p.name}@${p.version}`)

describe("npm", () => {
  it("reads v3 packages, nested copies and which ones are direct", () => {
    const { manager, packages } = parseLockfile(fixture("chalk-attack/package-lock.json"))
    expect(manager).toBe("npm")
    expect(packages).toContainEqual({ name: "chalk", version: "5.6.1", path: "node_modules/chalk", direct: true })
    const nested = "node_modules/express/node_modules/debug"
    expect(packages).toContainEqual({ name: "debug", version: "2.6.9", path: nested, direct: false })
    expect(packages.find((p) => p.path === "")).toBeUndefined()
  })
  it("counts a workspace's dependencies as direct, and skips links", () => {
    const text = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { workspaces: ["app"] },
        app: { version: "1.0.0", dependencies: { a: "1" } },
        "node_modules/a": { version: "1.0.0" },
        "node_modules/app": { resolved: "app", link: true },
      },
    })
    expect(parseLockfile(text).packages).toEqual([
      { name: "a", version: "1.0.0", path: "node_modules/a", direct: true },
    ])
  })
  it("reads aliases under their real name", () => {
    const text = JSON.stringify({
      packages: {
        "": { dependencies: { mine: "npm:chalk@5.6.1" } },
        "node_modules/mine": { name: "chalk", version: "5.6.1" },
      },
    })
    expect(parseLockfile(text).packages[0]).toMatchObject({ name: "chalk", version: "5.6.1", direct: true })
  })
  it("reads v1 dependencies and aliases", () => {
    const text = JSON.stringify({
      lockfileVersion: 1,
      dependencies: {
        a: { version: "1.0.0", dependencies: { "@s/b": { version: "2.0.0" } } },
        c: { version: "npm:@x/y@3.0.0" },
        d: { version: "git+ssh://git@github.com/x/d.git#abc" },
      },
    })
    expect(specs(text)).toEqual(["a@1.0.0", "@s/b@2.0.0", "@x/y@3.0.0"])
  })
})

describe("pnpm", () => {
  const lock = (version: string, keys: string[]) =>
    `lockfileVersion: ${version}\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n        specifier: 1\n\npackages:\n\n${keys.map((k) => `  ${k}:\n    resolution: {integrity: sha512-x}\n    dependencies:\n      zzz: 9.9.9\n`).join("\n")}\nsnapshots:\n\n  snap@7.7.7: {}\n`
  it.each([
    ["5.4", ["/a/1.0.0", "/@s/b/2.0.0", "/c/3.0.0_react@18.0.0"]],
    ["'6.0'", ["/a@1.0.0", "/@s/b@2.0.0", "/c@3.0.0(react@18.0.0)"]],
    ["'9.0'", ["a@1.0.0", "'@s/b@2.0.0'", "c@3.0.0"]],
  ])("reads lockfileVersion %s", (version, keys) => {
    const text = lock(version, keys)
    expect(parseLockfile(text).manager).toBe("pnpm")
    expect(specs(text)).toEqual(["a@1.0.0", "@s/b@2.0.0", "c@3.0.0"])
  })
  it("reads files with Windows line endings", () => {
    expect(specs(lock("'9.0'", ["a@1.0.0"]).replace(/\n/g, "\r\n"))).toEqual(["a@1.0.0"])
  })
})

describe("yarn", () => {
  it("reads v1", () => {
    const text = `# yarn lockfile v1\n\n\n"@s/b@^2.0.0", "@s/b@^2.1.0":\n  version "2.1.0"\n  dependencies:\n    a "1"\n\na@1:\n  version "1.0.0"\n\n"mine@npm:chalk@5.6.1":\n  version "5.6.1"\n`
    expect(parseLockfile(text).manager).toBe("yarn")
    expect(specs(text)).toEqual(["@s/b@2.1.0", "a@1.0.0", "chalk@5.6.1"])
  })
  it("reads Berry, using the resolved name and skipping workspaces", () => {
    const text = `# This file is generated\n\n__metadata:\n  version: 8\n\n"a@npm:^1.0.0, a@npm:^1.1.0":\n  version: 1.1.0\n  resolution: "a@npm:1.1.0"\n\n"mine@npm:chalk@5.6.1":\n  version: 5.6.1\n  resolution: "chalk@npm:5.6.1"\n\n"t@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "t@workspace:."\n`
    expect(specs(text)).toEqual(["a@1.1.0", "chalk@5.6.1"])
  })
})

describe("bun", () => {
  it("reads bun.lock, trailing commas included", () => {
    const text = `{\n  "lockfileVersion": 1,\n  "workspaces": {\n    "": { "dependencies": { "a": "1", }, },\n  },\n  "packages": {\n    "a": ["a@1.0.0", "", { "dependencies": { "b": "2" } }, "sha512-x"],\n\n    "mine": ["chalk@5.6.1", "", {}, "sha512-x"],\n\n    "x/@s/b": ["@s/b@2.0.0", "", {}, "sha512-x"],\n  }\n}\n`
    expect(parseLockfile(text).manager).toBe("bun")
    expect(specs(text)).toEqual(["a@1.0.0", "chalk@5.6.1", "@s/b@2.0.0"])
  })
})

it("rejects files it can't read", () => {
  expect(() => parseLockfile("nope")).toThrow(/unrecognised/)
  expect(() => parseLockfile("{ broken")).toThrow(/JSON/)
  expect(() => parseLockfile("{}")).toThrow(/unsupported/)
})

it("splits names from versions and paths", () => {
  expect(splitSpec("@a/b@1.0.0")).toEqual(["@a/b", "1.0.0"])
  expect(splitSpec("@a/b")).toBeUndefined()
  expect(nameFromPath("node_modules/a/node_modules/@scope/b")).toBe("@scope/b")
  expect(nameFromPath("packages/app")).toBeNull()
})
