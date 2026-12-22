import {
  INDEX_URL,
  type MalwareIndex,
  RECENT_URL,
  type RecentAdvisory,
  type RecentFeed,
  STALE_AFTER_MS,
  advisoryUrl,
  readIndex,
} from "@mene/sdk"

/** Site root ("" at a domain root, "/sub" when served from a sub-path). */
const BASE = import.meta.env.BASE_URL.replace(/\/$/, "")

// ------------------------------------------------------------------ data

const FRESH_MS = 60 * 60 * 1000
const CACHE = "mene-index-v2"
const SAVED_AT = "x-mene-saved-at"

/** Cache Storage is missing or throws in private windows and on plain http; then every visit downloads. */
async function openCache(): Promise<Cache | undefined> {
  try {
    return await caches.open(CACHE)
  } catch {
    return undefined
  }
}

let index: Promise<MalwareIndex> | undefined
/**
 * The full malware index (about 2 MB), downloaded whole so that no package name is ever sent. It is
 * kept for an hour, and an older copy is used when the download fails.
 */
export function loadIndex(): Promise<MalwareIndex> {
  index ??= fetchIndex().catch((err) => {
    index = undefined
    throw err
  })
  return index
}

async function fetchIndex(): Promise<MalwareIndex> {
  const cache = await openCache()
  const saved = await cache?.match(INDEX_URL)
  const age = saved ? Date.now() - Number(saved.headers.get(SAVED_AT)) : Number.POSITIVE_INFINITY
  if (saved && age < FRESH_MS) {
    try {
      return await readIndex(await saved.clone().arrayBuffer())
    } catch {
      // Unreadable copy: download a new one.
    }
  }
  try {
    const r = await fetch(INDEX_URL)
    if (!r.ok) throw new Error(`HTTP ${r.status}`)
    const gz = await r.arrayBuffer()
    const parsed = await readIndex(gz)
    await cache?.put(INDEX_URL, new Response(gz, { headers: { [SAVED_AT]: String(Date.now()) } })).catch(() => {})
    return parsed
  } catch (err) {
    if (saved) return readIndex(await saved.arrayBuffer())
    throw err
  }
}

export async function loadRecent(): Promise<RecentFeed> {
  const r = await fetch(RECENT_URL)
  if (!r.ok) throw new Error(`HTTP ${r.status}`)
  return r.json()
}

/** "225,983 malware advisories · updated 22 Dec 2026, 08:20", with a warning when the data is old. */
export function freshnessHtml(d: { generated: string; advisories: number }): string {
  const when = new Date(d.generated)
  const stale = Date.now() - when.getTime() > STALE_AFTER_MS
  const at = when.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })
  return `<p class="fresh ${stale ? "is-stale" : "is-live"}" role="status">${d.advisories.toLocaleString()} malware advisories · updated ${esc(at)}${stale ? ". This data is old; newer malware may be missing." : ""}</p>`
}

// ------------------------------------------------------------------ rendering helpers

export const esc = (s: unknown) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!,
  )

export function toast(msg: string, kind: "ok" | "err" = "ok") {
  let host = document.getElementById("toasts")
  if (!host) {
    host = document.createElement("div")
    host.id = "toasts"
    host.setAttribute("role", "status")
    document.body.append(host)
  }
  const t = document.createElement("div")
  t.className = `toast ${kind}`
  t.textContent = msg
  host.append(t)
  setTimeout(() => t.remove(), 3500)
}

/** Copies text and shows "Copied" on the button that asked for it. */
export async function copyText(text: string, btn?: HTMLElement) {
  try {
    await navigator.clipboard.writeText(text)
    if (btn && !btn.classList.contains("copy")) {
      const was = btn.textContent
      btn.textContent = "Copied"
      btn.classList.add("copied")
      setTimeout(() => {
        btn.textContent = was
        btn.classList.remove("copied")
      }, 1600)
    } else toast("Copied to clipboard")
  } catch {
    toast("Couldn't access the clipboard", "err")
  }
}

document.addEventListener("click", (e) => {
  const btn = (e.target as HTMLElement).closest<HTMLElement>("[data-copy]")
  if (btn) void copyText(btn.dataset.copy!, btn)
  const from = (e.target as HTMLElement).closest<HTMLElement>("[data-copy-from]")
  if (from) void copyText(document.getElementById(from.dataset.copyFrom!)?.textContent ?? "", from)
})

export function showError(el: HTMLElement, retry: () => void) {
  el.innerHTML = `<div class="empty"><p><strong>Can't load the malware data right now.</strong></p><p class="muted">It comes from GitHub. Check your connection, then try again.</p><button class="btn" data-retry>Try again</button></div>`
  el.querySelector("[data-retry]")!.addEventListener("click", () => {
    el.innerHTML = `<div class="sk-list">${'<div class="sk"></div>'.repeat(3)}</div>`
    retry()
  })
}

/** Shareable page links with query strings, e.g. /advisories/?id=MAL-2025-46974. */
export function link(page: string, params: Record<string, string> = {}): string {
  const q = new URLSearchParams(params).toString()
  return `${BASE}/${page}${page ? "/" : ""}${q ? `?${q}` : ""}`
}
/** Page parameters from the query string. */
export const params = () => new URLSearchParams(location.search)

/** /packages/axios, /packages/@scope/name */
export const packageHref = (name: string) =>
  `${BASE}/packages/${encodeURIComponent(name).replace("%40", "@").replace("%2F", "/")}`
/** The package a /packages page is about, from its path or from an older ?name= link. */
export function packageFromUrl(): string {
  const path = location.pathname.slice(BASE.length).match(/^\/packages\/(.+?)\/?$/)?.[1]
  try {
    return (params().get("name") ?? decodeURIComponent(path ?? "")).trim()
  } catch {
    return ""
  }
}

function fmtDate(iso: string | undefined) {
  if (!iso) return ""
  const d = new Date(iso)
  return Number.isNaN(d.getTime())
    ? ""
    : d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" })
}

/** A list of flagged releases: package, versions, date, and a link to the full advisory on OSV. */
export function advisoryList(rows: RecentAdvisory[]): string {
  return `<ul class="adv-list">${rows
    .map((r) => {
      const more = r.versions.length > 4 ? ` +${r.versions.length - 4} more` : ""
      return `<li><a class="adv" href="${packageHref(r.package)}">
        <div class="t"><span class="pk">${esc(r.package)}</span> <code class="bad-v">${esc(r.versions.slice(0, 4).join(", "))}${more}</code></div>
        <div class="right"><span class="wit">${esc(fmtDate(r.published))}</span></div>
      </a></li>`
    })
    .join("")}</ul>`
}

export { advisoryUrl }
