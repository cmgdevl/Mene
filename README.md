<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/png/mene-lockup-on-dark-800w.png">
    <img src="brand/png/mene-lockup-on-light-800w.png" alt="Mene" width="320">
  </picture>
</h1>

**Catch hijacked npm packages before they ship.** Mene checks your lockfile against more than 225,000 npm packages known to be malicious, tells you how to fix it, and fails your build in CI.

**In your browser:** https://getmene.vercel.app/check/ (drop a lockfile, or paste a GitHub repo or a whole account; nothing is uploaded)

**In your terminal:**
```bash
npx mene-check
```

**After a hijack hits the news**, to find out whether your project *ever* had it:
```bash
npx mene-check history
```

**In GitHub Actions:**
```yaml
jobs:
  mene:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: cmgdevl/mene@v1
```

Works with npm (`package-lock.json`), pnpm (`pnpm-lock.yaml`), Yarn (`yarn.lock`, v1 and Berry) and Bun (`bun.lock`).

## Why
In September 2025 one phished maintainer led to malicious releases of `chalk`, `debug` and 16 other packages with billions of weekly downloads. In March 2026 it was `axios`. These releases are reported within a short time, but a lockfile that picked one up keeps installing it until somebody notices. Mene notices.

It looks only for packages that are malicious on purpose. For ordinary vulnerabilities, keep using `npm audit` or Dependabot.

## How it works
1. Every three hours, [a public job](.github/workflows/update-index.yml) turns the npm malware advisories from [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages), published through [OSV](https://osv.dev), into [one file of about 2 MB](https://github.com/cmgdevl/Mene/tree/data).
2. Mene downloads that file and compares it with your lockfile **on your machine**. Your package list is never sent anywhere.
3. If something is flagged, Mene asks npm which versions of that package exist, and suggests the last clean one from before the hijack.

If the file can't be downloaded, Mene uses its saved copy. With no copy it exits 2: it never reports a project as clean without having checked it.

## Command line
```
mene check [--lockfile <path>] [--json] [--offline] [--no-registry]   # the default command
mene history [--all] [--lockfile <path>] [--json] [--offline]          # search the Git history
mene scan [folder] [--history] [--json] [--offline] [--no-registry]   # check every project under a folder
mene package <name[@version]>...                                      # look up before installing
mene update                                                           # download the latest data, e.g. to work offline
```

| Exit code | Meaning |
|---|---|
| `0` | No known malicious packages |
| `1` | Malicious packages found |
| `2` | Couldn't check: no lockfile, no malware data, or bad options |

`mene history` searches every version of every lockfile in the repository, and shows when each malicious release was added and removed, and by whom. `--all` includes every branch and tag. It exits 1 if it finds anything, even something long gone, and 2 if a shallow clone hides part of the history.

`mene scan ~/code --history` does the same for every project you have, which answers "was I affected?" in one go. It also exits 2 if there was anything it couldn't read.

`--offline` makes no requests at all. `--no-registry` skips the npm lookup for safe versions.

## GitHub Action
| Input | Default | |
|---|---|---|
| `lockfile` | found automatically | Path to the lockfile, for monorepos |
| `ignore` | | Advisory ids, package names or `name@version` to accept |
| `config` | `./mene.config.json` | Path to the config file |
| `index-url` | this repository's | Where to download the malware data, if you host a copy |

It annotates the lockfile, writes the fixes to the job summary, and sets the output `matches`. Run it in its own job or before installing: most npm malware runs during install. A scheduled run catches packages that are reported after you merged them.

## Alerts
The [feed](https://getmene.vercel.app/feed.xml) announces hijacks of widely used packages. Follow it in any news reader, or in Slack with `/feed subscribe https://getmene.vercel.app/feed.xml`.

## Configuration
An optional `mene.config.json` in your project:
```json
{ "ignore": ["MAL-2025-12345", "some-package@1.2.3"] }
```
`indexUrl` in the same file, or the environment variable `MENE_INDEX_URL`, points Mene at your own copy of the data. `MENE_CACHE_DIR` moves the saved copy from `~/.cache/mene`.

## Limits
- Mene knows about malware that has been reported. It can't detect new malware.
- It reads the lockfile, so it doesn't see global installs or packages installed from a Git link.
- It can't undo an install. If it flags something you have installed, replace that machine's passwords, tokens and keys.
- `bun.lockb`, Bun's old binary format, isn't supported. `bun install --save-text-lockfile` converts it.

## Development
```
packages/sdk/   lockfile parsers, the data format, matching and fixes
packages/cli/   the mene-check package
action/         the GitHub Action (its bundle in dist/ is committed)
site/           the website (Astro, on Vercel)
scripts/        build-index.ts, which builds the malware data
examples/       lockfiles to test with; never install them
arkiv/          archive of the hackathon version
```
```bash
npm ci
npm run lint && npm run knip && npm run typecheck && npm test
npm run build         # sdk, cli and the Action bundle
npm run site:dev
npm run index         # build the malware data into index-out/ (downloads about 225 MB)
```

To release: raise the version in `packages/cli/package.json`, `action/package.json` and `packages/sdk/package.json`, merge, then run the **release** workflow from the Actions tab. It publishes to npm and moves the `v1` tag.

MIT licensed. The malware advisories come from OpenSSF malicious-packages, under Apache-2.0.
