import { gzipSync } from "node:zlib"
import { describe, expect, it } from "vitest"
import { type MalwareIndex, isWhollyMalicious, lookup, parseIndex, readIndex } from "../src/index-format"

const index: MalwareIndex = {
  format: 1,
  generated: "2026-12-22T00:00:00Z",
  latest: "2026-12-22T00:00:00Z",
  advisories: 4,
  packages: {
    chalk: [["MAL-1", ["5.6.1"]]],
    evil: [["MAL-2"]],
    fsevents: [["MAL-3", [], [["1.0.0", "1.2.11", null]]]],
    tiny: [["MAL-4", ["4.1.1"], [["4.1.1", null, "4.1.2"]]]],
  },
}

describe("lookup", () => {
  it.each([
    ["chalk", "5.6.1", ["MAL-1"]],
    ["chalk", "5.6.0", []],
    ["evil", "0.0.1", ["MAL-2"]],
    ["evil", "not-semver", ["MAL-2"]],
    ["fsevents", "0.9.9", []],
    ["fsevents", "1.2.10", ["MAL-3"]],
    ["fsevents", "1.2.11", []],
    ["tiny", "4.1.2", ["MAL-4"]],
    ["tiny", "4.1.3", []],
    ["unknown", "1.0.0", []],
  ])("%s@%s → %j", (name, version, want) => expect(lookup(index, name, version)).toEqual(want))

  it("doesn't flag npm's empty security placeholders", () => {
    expect(lookup(index, "evil", "0.0.1-security")).toEqual([])
    expect(lookup(index, "evil", "0.0.1-security.0")).toEqual([])
  })
  it("isn't fooled by package names that are object properties", () => {
    for (const n of ["constructor", "toString", "__proto__", "hasOwnProperty"]) {
      expect(lookup(index, n, "1.0.0")).toEqual([])
      expect(isWhollyMalicious(index, n)).toBe(false)
    }
  })
})

describe("reading an index", () => {
  it("round-trips the published format", async () => {
    expect(await readIndex(gzipSync(JSON.stringify(index)))).toEqual(index)
  })
  it("refuses anything that would make every project look clean", async () => {
    expect(() => parseIndex("nope")).toThrow(/JSON/)
    expect(() => parseIndex("null")).toThrow(/format/)
    expect(() => parseIndex(JSON.stringify({ ...index, format: 2 }))).toThrow(/update Mene/)
    expect(() => parseIndex(JSON.stringify({ ...index, packages: {} }))).toThrow(/empty/)
    expect(() => parseIndex(JSON.stringify({ ...index, generated: undefined }))).toThrow(/malformed/)
    await expect(readIndex(new TextEncoder().encode("<html>"))).rejects.toThrow(/decompressed/)
  })
})
