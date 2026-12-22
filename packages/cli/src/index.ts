#!/usr/bin/env node
import { WHY, advisoryUrl, isWhollyMalicious, lookup, splitSpec } from "@mene/sdk"
import { Command, CommanderError } from "commander"
import { version } from "../package.json"
import { advice, runCheck } from "./check"
import { loadConfig } from "./config"
import { type Change, searchHistory } from "./history"
import { cachePath, loadIndex } from "./store"

// Exit codes: 0 clean, 1 malicious package found, 2 couldn't tell (bad usage, no index, no lockfile).
const program = new Command()
  .name("mene")
  .description("Finds hijacked and malicious npm packages in your lockfile. Matching runs on your machine.")
  .version(version)
  .option("--config <path>", "path to mene.config.json")
  .exitOverride()

const config = () => loadConfig(program.opts().config)
const warn = (warnings: string[]) => {
  for (const w of warnings) console.error(`warning: ${w}`)
}
const day = (iso: string) => `${iso.slice(0, 16).replace("T", " ")} UTC`

program
  .command("check", { isDefault: true })
  .description("check a lockfile: package-lock.json, pnpm-lock.yaml, yarn.lock or bun.lock (exit 1 on a match)")
  .option("--lockfile <path>", "lockfile to scan (default: the one in this directory)")
  .option("--json", "machine-readable output")
  .option("--offline", "use only the saved index; make no requests")
  .option("--no-registry", "don't ask the npm registry for safe versions of flagged packages")
  .action(async (o) => {
    const r = await runCheck(config(), { lockfile: o.lockfile, offline: o.offline, noRegistry: !o.registry })
    process.exitCode = r.matches.length ? 1 : 0
    if (o.json) return console.log(JSON.stringify(r, null, 2))
    warn(r.warnings)
    console.log(
      `Mene · ${r.lockfile}: ${r.scanned} packages against ${r.index.advisories.toLocaleString("en-US")} malware advisories (${day(r.index.generated)})`,
    )
    if (!r.matches.length) return console.log("✓ no known malicious packages")
    console.log(`✗ ${r.matches.length} malicious package${r.matches.length === 1 ? "" : "s"}\n`)
    for (const m of r.matches) {
      console.log(`  ${m.name}@${m.version}  → ${advice(m)}`)
      if (m.path !== m.name) console.log(`    at ${m.path}`)
      for (const id of m.advisories) console.log(`    ${advisoryUrl(id)}`)
    }
    const { commands, overrides, removeParentsOf } = r.fix
    if (commands.length || overrides || removeParentsOf.length) console.log("\nTo fix:")
    for (const c of commands) console.log(`  ${c}`)
    if (overrides) {
      console.log("  add to package.json, then reinstall:")
      console.log(JSON.stringify(overrides, null, 2).replace(/^/gm, "    "))
    }
    for (const n of removeParentsOf) console.log(`  ${WHY[r.manager]} ${n}   # find what pulls it in, and remove that`)
    console.log("\nIf any of these were ever installed, treat that machine's secrets as stolen and rotate them.")
  })

program
  .command("history")
  .description("search the Git history of every lockfile here: did this project ever have a malicious package?")
  .option("--lockfile <path>", "search only this lockfile")
  .option("--all", "search every branch and tag, not only the current one")
  .option("--json", "machine-readable output")
  .option("--offline", "use only the saved index; make no requests")
  .action(async (o) => {
    const cfg = config()
    const { index, warnings } = await loadIndex(cfg.indexUrl, { offline: o.offline })
    const r = searchHistory(index, { lockfile: o.lockfile, all: o.all, ignore: cfg.ignore })
    // With part of the history missing, finding nothing is not an answer.
    process.exitCode = r.exposures.length ? 1 : r.complete ? 0 : 2
    if (o.json)
      return console.log(
        JSON.stringify({ ...r, warnings: [...warnings, ...r.warnings], index: index.generated }, null, 2),
      )
    warn([...warnings, ...r.warnings])
    const files = r.lockfiles.length === 1 ? r.lockfiles[0] : `${r.lockfiles.length} lockfiles`
    console.log(
      `Mene · searched ${r.revisions.toLocaleString("en-US")} versions of ${files} against ${index.advisories.toLocaleString("en-US")} malware advisories (${day(index.generated)})`,
    )
    if (!r.exposures.length) {
      if (r.complete) return console.log("✓ no known malicious package in this history")
      return console.log("? nothing found, but part of the history couldn't be checked")
    }
    console.log(`✗ ${r.exposures.length} malicious release${r.exposures.length === 1 ? "" : "s"} in this history\n`)
    const line = (c: Change) => `${c.date.slice(0, 10)}  ${c.commit.slice(0, 9)}  ${c.author}`
    for (const e of r.exposures) {
      console.log(`  ${e.name}@${e.version}  in ${e.lockfile}`)
      for (const c of e.added) console.log(`    added    ${line(c)}`)
      for (const c of e.removed) console.log(`    removed  ${line(c)}`)
      if (e.current) console.log("    still there now: run `mene check` for the fix")
      for (const id of e.advisories) console.log(`    ${advisoryUrl(id)}`)
    }
    console.log(
      "\nAnyone who installed this project between those dates may have run the malware, and so may CI.\nTreat the passwords, tokens and keys on those machines as stolen, and replace them.",
    )
  })

program
  .command("package <spec...>")
  .description("look up packages before installing them, e.g. `mene package chalk@5.6.1 left-pad`")
  .action(async (specs: string[]) => {
    const { index, warnings } = await loadIndex(config().indexUrl)
    warn(warnings)
    for (const spec of specs) {
      const [name, v] = splitSpec(spec) ?? [spec]
      const entries = Object.hasOwn(index.packages, name) ? index.packages[name]! : []
      const ids = v ? lookup(index, name, v) : entries.map((e) => e[0])
      if (!ids.length) {
        console.log(`✓ ${spec}: no known malicious ${v ? "release" : "versions"}`)
        continue
      }
      // Without a version, a package that was hijacked once but has clean releases isn't a failure.
      const bad = !!v || isWhollyMalicious(index, name)
      if (bad) process.exitCode = 1
      const which = entries.flatMap((e) => e[1] ?? [])
      console.log(
        bad
          ? `✗ ${spec}: ${isWhollyMalicious(index, name) ? "malicious, every version" : "malicious release"}`
          : `! ${spec}: has had malicious releases (${which.join(", ") || "see the advisory"}); other versions aren't flagged`,
      )
      for (const id of ids) console.log(`    ${advisoryUrl(id)}`)
    }
  })

program
  .command("update")
  .description("download the latest malware index, e.g. before working offline")
  .action(async () => {
    const { index, warnings } = await loadIndex(config().indexUrl, { refresh: true })
    warn(warnings)
    console.log(`${index.advisories.toLocaleString("en-US")} advisories, built ${day(index.generated)}`)
    console.log(cachePath())
  })

program.parseAsync().catch((err: Error) => {
  if (err instanceof CommanderError) {
    // Commander has already printed the message. Help and --version exit 0.
    process.exitCode = err.exitCode === 0 ? 0 : 2
    return
  }
  console.error(`error: ${err.message}`)
  process.exitCode = 2
})
