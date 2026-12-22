import { gzipSync } from "node:zlib"
import { describe, expect, it } from "vitest"
import { encodeIndex, entriesFor, isWhollyMalicious, lookup, parseIndex, readIndex } from "../src/index-format"

const meta = { generated: "2026-12-22T00:00:00Z", latest: "2026-12-21T00:00:00Z", advisories: 4 }
const packages = {
  chalk: [{ id: "MAL-1", versions: ["5.6.1"] }],
  evil: [{ id: "MAL-2" }],
  "evil-more": [{ id: "MAL-5" }, { id: "MAL-6", versions: ["1.0.0", "2.0.0-rc.1"] }],
  fsevents: [{ id: "MAL-3", ranges: [["1.0.0", "1.2.11", null] as [string, string | null, null]] }],
  tiny: [{ id: "MAL-4", versions: ["4.1.1"], ranges: [["4.1.1", null, "4.1.2"] as [string, null, string]] }],
}
const text = encodeIndex(meta, packages)
const index = parseIndex(text)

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

describe("the text format", () => {
  it("finds every package, wherever it sits, and nothing else", () => {
    const names = Array.from({ length: 500 }, (_, i) => `p${i * 7}`).concat(Object.keys(packages), "@a/b", "Z")
    const big = parseIndex(encodeIndex(meta, Object.fromEntries(names.map((n) => [n, [{ id: `MAL-${n}` }]]))))
    for (const n of names) expect(entriesFor(big, n)).toEqual([{ id: `MAL-${n}` }])
    for (const n of ["", "p", "p1", "p3500", "@a", "@a/bb", "zzz", "MAL-p7", "\n", "p0\t"])
      expect(entriesFor(big, n)).toEqual([])
  })
  it("keeps versions, ranges and several advisories", () => {
    expect(entriesFor(index, "tiny")).toEqual([
      { id: "MAL-4", versions: ["4.1.1"], ranges: [["4.1.1", null, "4.1.2"]] },
    ])
    expect(entriesFor(index, "fsevents")[0]!.ranges).toEqual([["1.0.0", "1.2.11", null]])
    expect(lookup(index, "evil-more", "2.0.0-rc.1")).toEqual(["MAL-5", "MAL-6"])
    expect(index).toMatchObject(meta)
  })
})

describe("reading an index", () => {
  it("round-trips the published file", async () => {
    expect(await readIndex(gzipSync(text))).toEqual(index)
  })
  it("refuses anything that would make every project look clean", async () => {
    expect(() => parseIndex("nope")).toThrow(/malformed/)
    expect(() => parseIndex("null\n")).toThrow(/format/)
    expect(() => parseIndex(text.replace('"format":2', '"format":3'))).toThrow(/update Mene/)
    expect(() => parseIndex(encodeIndex(meta, {}))).toThrow(/incomplete/)
    expect(() => parseIndex(text.slice(0, -5))).toThrow(/incomplete/)
    expect(() => parseIndex(encodeIndex({ ...meta, generated: "" }, packages))).toThrow(/malformed/)
    await expect(readIndex(new TextEncoder().encode("<html>"))).rejects.toThrow(/decompressed/)
    await expect(readIndex(gzipSync(text).subarray(0, 60))).rejects.toThrow(/decompressed/)
  })
})
