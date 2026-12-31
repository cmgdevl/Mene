import { describe, expect, it } from "vitest"
import { toEntry } from "./osv"

const everyVersion = [{ type: "SEMVER", events: [{ introduced: "0" }] }]

describe("toEntry", () => {
  it("flags only the named releases of a real package that was taken over", () => {
    const record = { id: "MAL-1", details: "This package was compromised by the Sha1-Hulud NPM worm." }
    expect(toEntry(record, { versions: ["1.6.1"], ranges: everyVersion })).toEqual({
      id: "MAL-1",
      versions: ["1.6.1"],
      ranges: [],
    })
  })

  it("keeps a taken-over package's closed ranges", () => {
    const record = { id: "MAL-2", details: "This package was compromised by the CanisterWorm campaign." }
    const closed = { type: "SEMVER", events: [{ introduced: "1.19.1" }, { last_affected: "1.19.2" }] }
    expect(toEntry(record, { versions: ["1.19.1"], ranges: [...everyVersion, closed] })?.ranges).toEqual([
      ["1.19.1", null, "1.19.2"],
    ])
  })

  it.each([
    ["a clipboard hijacker", "A remote-code-execution backdoor and crypto clipboard hijacker."],
    ["a typosquat with worm-like code", "The malware exhibits worm-like behavior by stealing GitHub credentials."],
    ["a record without details", undefined],
  ])("still flags every version of %s", (_, details) =>
    expect(toEntry({ id: "MAL-3", details }, { versions: ["1.0.0"], ranges: everyVersion })).toEqual({ id: "MAL-3" }),
  )

  it("flags every version when a taken-over package's record names none", () => {
    const record = { id: "MAL-4", details: "This package was compromised by a worm." }
    expect(toEntry(record, { ranges: everyVersion })).toEqual({ id: "MAL-4" })
  })

  it("skips a record that names no version", () => expect(toEntry({ id: "MAL-5" }, {})).toBeNull())
})
