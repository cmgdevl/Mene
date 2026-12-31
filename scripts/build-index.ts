/**
 * Builds the malware index from OSV's npm export (https://osv.dev, OpenSSF malicious-packages).
 *
 *   npm run index                      # download the export, write index-out/
 *   npm run index -- path/to/all.zip   # use a local copy
 *
 * PREVIOUS=<index.txt.gz> compares against the published index. The build fails, leaving the last
 * good index in place, rather than publish one that lost records or that flags a popular package outright.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { gzipSync } from "node:zlib"
import { unzipSync } from "fflate"
import {
  type IndexEntry,
  type RecentAdvisory,
  type RecentFeed,
  encodeIndex,
  isWhollyMalicious,
  parseIndex,
  readIndex,
} from "../packages/sdk/src/index"
import { type OsvRecord, toEntry } from "./osv"

const EXPORT = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"
const OUT = "index-out"
const SITE = "https://getmene.vercel.app"
const RECENT = 300
const NOTABLE = 40
/**
 * Widely used packages. An index that flags every version of one of these is wrong, so it is never
 * published; a flagged release of one is a hijack worth showing first.
 */
const POPULAR = new Set(
  `react react-dom react-router next vue nuxt svelte @angular/core rxjs redux zustand jquery lodash underscore ramda
  express koa fastify @nestjs/core body-parser cors helmet axios node-fetch got undici request superagent ws socket.io
  chalk debug ansi-styles ansi-regex strip-ansi wrap-ansi supports-color color-convert color-name color colors kleur picocolors
  commander yargs minimist inquirer ora glob rimraf mkdirp fs-extra chokidar cross-env dotenv semver uuid nanoid
  typescript tslib ts-node @types/node esbuild rollup vite webpack parcel turbo nx lerna @babel/core @swc/core core-js
  eslint prettier eslint-config-prettier eslint-plugin-prettier jest mocha chai vitest cypress playwright puppeteer
  postcss autoprefixer sass tailwindcss bootstrap d3 three chart.js moment dayjs date-fns luxon async bluebird
  mongoose mongodb pg mysql2 redis ioredis prisma @prisma/client sequelize typeorm knex graphql zod joi ajv yup
  aws-sdk firebase stripe openai web3 ethers viem jsonwebtoken bcrypt passport node-ipc event-stream ua-parser-js coa rc
  is-arrayish error-ex faker @ctrl/tinycolor posthog-js posthog-node winston pino sharp electron react-native expo`.split(
    /\s+/,
  ),
)

async function source(): Promise<Uint8Array> {
  const local = process.argv[2]
  if (local) return readFileSync(local)
  const r = await fetch(EXPORT)
  if (!r.ok) throw new Error(`OSV export: HTTP ${r.status}`)
  return new Uint8Array(await r.arrayBuffer())
}

const files = unzipSync(await source(), { filter: (f) => f.name.startsWith("MAL-") })
const packages: Record<string, IndexEntry[]> = Object.create(null)
const recent: RecentAdvisory[] = []
const utf8 = new TextDecoder()
let latest = ""
let advisories = 0

for (const file of Object.keys(files).sort()) {
  const r = JSON.parse(utf8.decode(files[file])) as OsvRecord
  if (r.withdrawn) continue
  if (r.modified > latest) latest = r.modified
  advisories++
  for (const a of r.affected ?? []) {
    const name = a.package?.name
    if (a.package?.ecosystem !== "npm" || !name) continue
    const entry = toEntry(r, a)
    if (!entry) continue
    packages[name] = [...(packages[name] ?? []), entry]
    // Specific versions only: the mark of a hijack, rather than a package that was always malware.
    if (entry.versions?.length)
      recent.push({ id: r.id, package: name, versions: entry.versions, published: r.published ?? r.modified })
  }
}

const text = encodeIndex({ generated: new Date().toISOString(), latest, advisories }, packages)
const index = parseIndex(text)

const wrong = [...POPULAR].filter((n) => isWhollyMalicious(index, n))
if (wrong.length) throw new Error(`refusing to publish: every version of ${wrong.join(", ")} would be flagged`)
const previous = process.env.PREVIOUS
if (previous && existsSync(previous)) {
  const before = (await readIndex(readFileSync(previous))).advisories
  if (advisories < before * 0.98)
    throw new Error(`refusing to publish: advisories fell from ${before} to ${advisories}`)
} else if (advisories < 200_000) throw new Error(`refusing to publish: only ${advisories} advisories`)

mkdirSync(OUT, { recursive: true })
const gz = gzipSync(text, { level: 9 })
writeFileSync(`${OUT}/index.txt.gz`, gz)
recent.sort((a, b) => b.published.localeCompare(a.published))
const notable = recent.filter((r) => POPULAR.has(r.package)).slice(0, NOTABLE)
const feed: RecentFeed = { generated: index.generated, latest, advisories, notable, recent: recent.slice(0, RECENT) }
writeFileSync(`${OUT}/recent.json`, JSON.stringify(feed))

// An Atom feed of hijacked widely used packages, so people can be told about the next one.
const xml = (s: string) => s.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`)
const entries = notable.map((n) => {
  const page = `${SITE}/packages/${n.package}`
  return `  <entry>
    <id>${xml(`${page}#${n.id}`)}</id>
    <title>${xml(`${n.package} was hijacked: ${n.versions.join(", ")}`)}</title>
    <link href="${xml(page)}"/>
    <updated>${n.published}</updated>
    <summary>${xml(`Malware was reported in ${n.package} ${n.versions.join(", ")}. Check whether your project is affected.`)}</summary>
  </entry>`
})
writeFileSync(
  `${OUT}/feed.xml`,
  `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>${SITE}/feed.xml</id>
  <title>Mene: hijacked npm packages</title>
  <subtitle>Malicious releases of widely used npm packages</subtitle>
  <link href="${SITE}/"/>
  <link rel="self" href="${SITE}/feed.xml"/>
  <author><name>Mene</name></author>
  <updated>${notable[0]?.published ?? latest}</updated>
${entries.join("\n")}
</feed>
`,
)
console.log(
  `${advisories} advisories, ${Object.keys(packages).length} packages, newest ${latest}, ${(gz.length / 1e6).toFixed(1)} MB`,
)
