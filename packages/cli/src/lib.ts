// Public entry point for code that embeds `mene check` (the GitHub Action).
export { type CheckOptions, type CheckResult, advice, matchTable, runCheck } from "./check"
export { type MeneConfig, loadConfig } from "./config"
