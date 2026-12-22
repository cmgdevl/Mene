import type { APIRoute } from "astro"
import { attacks } from "../data/attacks"

const pages = ["", "check/", "advisories/", "packages/", "setup/", "trust/"]

export const GET: APIRoute = ({ site }) => {
  const urls = [...pages, ...attacks.flatMap((a) => a.packages.map((p) => `packages/${p}/`))]
  const entries = urls.map((u) => `<url><loc>${new URL(u, site).href}</loc></url>`).join("\n")
  return new Response(
    `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${entries}\n</urlset>\n`,
    { headers: { "content-type": "application/xml" } },
  )
}
