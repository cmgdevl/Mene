import { appendFileSync } from "node:fs"
import { advice, loadConfig, matchTable, runCheck } from "mene-check/lib"

const input = (name: string) => (process.env[`INPUT_${name.toUpperCase()}`] ?? "").trim()
const append = (file: string | undefined, line: string) => file && appendFileSync(file, `${line}\n`)
const summary = (md: string) => append(process.env.GITHUB_STEP_SUMMARY, md)
/** Escapes text for a workflow command, so a crafted lockfile can't inject one. */
const esc = (s: string) => s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A")

async function main() {
  process.env.MENE_CACHE_DIR ??= `${process.env.RUNNER_TEMP ?? "/tmp"}/mene-cache`
  const cfg = loadConfig(input("config") || undefined)
  cfg.ignore = [
    ...cfg.ignore,
    ...input("ignore")
      .split(/[\s,]+/)
      .filter(Boolean),
  ]
  if (input("index-url")) cfg.indexUrl = input("index-url")

  const r = await runCheck(cfg, { lockfile: input("lockfile") || undefined })
  for (const w of r.warnings) console.log(`::warning::${esc(w)}`)
  append(process.env.GITHUB_OUTPUT, `matches=${r.matches.length}`)
  const head = `### Mene · \`${r.lockfile}\`\n${r.scanned} packages checked against ${r.index.advisories.toLocaleString("en-US")} malware advisories (index built ${r.index.generated}).\n`
  if (!r.matches.length) {
    summary(`${head}\n✅ No known malicious packages.`)
    console.log(`Mene: no known malicious packages among ${r.scanned}`)
    return
  }
  const fix = [
    ...r.fix.commands,
    ...(r.fix.overrides ? ["# add to package.json, then reinstall:", JSON.stringify(r.fix.overrides, null, 2)] : []),
  ].join("\n")
  summary(
    `${head}\n❌ **${r.matches.length} malicious package(s)**\n\n${matchTable(r.matches)}\n${fix ? `\n\`\`\`\n${fix}\n\`\`\`\n` : ""}\nIf any of these were ever installed, treat that machine's secrets as stolen and rotate them.`,
  )
  for (const m of r.matches)
    console.log(
      `::error file=${esc(r.lockfile)}::${esc(`${m.name}@${m.version} is malicious (${m.advisories.join(", ")}): ${advice(m)}`)}`,
    )
  process.exitCode = 1
}

main().catch((err: Error) => {
  const why = err.message.split("\n")[0]!
  console.log(`::error::Mene couldn't check this project: ${esc(why)}`)
  summary(`### Mene\n⚠️ **Couldn't check this project:** ${why}`)
  process.exitCode = 2
})
