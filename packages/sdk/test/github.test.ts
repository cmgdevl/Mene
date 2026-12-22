import { describe, expect, it } from "vitest"
import { checkOwner } from "../src/github"
import { encodeIndex, parseIndex } from "../src/index-format"

const index = parseIndex(
  encodeIndex(
    { generated: "2026-12-22T00:00:00Z", latest: "2026-12-22T00:00:00Z", advisories: 1 },
    { axios: [{ id: "MAL-1", versions: ["1.14.1"] }] },
  ),
)
const yarn = (v: string) => `# yarn lockfile v1\n\naxios@1:\n  version "${v}"\n`

/** GitHub with these repositories; a number is a status for every file in it. */
function github(repos: Record<string, Record<string, string> | number>, forks: string[] = [], list = 200) {
  const asked: string[] = []
  const get = (async (url: string) => {
    asked.push(url)
    if (url.startsWith("https://api.github.com/")) {
      const all = [...Object.keys(repos), ...forks]
      return new Response(JSON.stringify(all.map((n) => ({ full_name: `me/${n}`, fork: forks.includes(n) }))), {
        status: list,
      })
    }
    const [, repo, path] = url.match(/^https:\/\/raw\.githubusercontent\.com\/me\/([^/]+)\/HEAD\/(.+)$/)!
    const files = repos[repo!]!
    if (typeof files === "number") return new Response("", { status: files })
    return path! in files ? new Response(files[path!]) : new Response("", { status: 404 })
  }) as typeof fetch
  return { get, asked }
}

describe("checkOwner", () => {
  it("checks each project, skipping forks and repositories without one", async () => {
    const { get, asked } = github(
      {
        bad: { "package.json": "{}", "yarn.lock": yarn("1.14.1") },
        good: { "package.json": "{}", "yarn.lock": yarn("1.14.0") },
        nolock: { "package.json": "{}" },
        docs: {},
      },
      ["a-fork"],
    )
    const seen: number[] = []
    const r = await checkOwner("me", index, { get, onProgress: (d) => seen.push(d) })
    expect(r).toMatchObject({ repositories: 4, checked: 2, failed: [], truncated: false })
    expect(r.affected).toMatchObject([
      { repository: "me/bad", lockfile: "yarn.lock", matches: [{ version: "1.14.1" }] },
    ])
    expect(asked.filter((u) => u.includes("/docs/"))).toHaveLength(1)
    expect(asked.some((u) => u.includes("a-fork"))).toBe(false)
    expect(seen.at(-1)).toBe(4)
  })

  it("reports what it couldn't check instead of calling it clean", async () => {
    const { get } = github({
      limited: 429,
      broken: { "package.json": "{}", "package-lock.json": "{ nope" },
      good: { "package.json": "{}", "yarn.lock": yarn("1.14.0") },
    })
    const r = await checkOwner("me", index, { get })
    expect(r.checked).toBe(1)
    expect(r.failed.map((f) => f.repository)).toEqual(["me/broken", "me/limited"])
  })

  it("says when an account has more repositories than were looked at", async () => {
    const { get } = github(Object.fromEntries(Array.from({ length: 100 }, (_, i) => [`r${i}`, {}])))
    expect((await checkOwner("me", index, { get })).truncated).toBe(true)
  })

  it.each([
    [404, /no user or organisation/],
    [403, /limited number/],
    [500, /error \(500\)/],
  ])("explains a %i from GitHub", async (status, message) => {
    await expect(checkOwner("me", index, { get: github({}, [], status).get })).rejects.toThrow(message)
  })
})
