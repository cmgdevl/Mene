import type hijacked from "./hijacked.json"

/**
 * The attacks behind the pages at /packages/<name>. Versions and dates are in hijacked.json, taken
 * from the malware index. The text states only what the linked sources say.
 */
export interface Attack {
  packages: (keyof typeof hijacked)[]
  what: string
  /** When the malicious code ran, which decides who is at risk. */
  risk: string
  /** Signs to look for on a machine. */
  signs?: string[]
  sources: [label: string, url: string][]
}

const ON_INSTALL =
  "The code ran when the package was installed, so a developer's machine or a CI runner was exposed even if the project never started."

export const attacks: Attack[] = [
  {
    packages: ["node-ipc"],
    what: "A compromised maintainer account published three versions of node-ipc with the same hidden code. It stole SSH keys, cloud credentials, .env files, Kubernetes configuration and AI tool settings, and sent them out disguised as DNS lookups.",
    risk: "The code was added to the package's main file, so it ran in any program that loaded node-ipc.",
    sources: [
      ["SafeDep analysis", "https://safedep.io/malicious-node-ipc-npm-compromise/"],
      ["GitHub advisory", "https://github.com/advisories/GHSA-pvh2-rg5g-69v7"],
      ["node-ipc issue", "https://github.com/RIAEvangelist/node-ipc/issues/15"],
    ],
  },
  {
    packages: ["axios"],
    what: "Two malicious versions of axios added a dependency called plain-crypto-js, which installed a program that lets an attacker control the machine remotely. They were taken down within hours.",
    risk: ON_INSTALL,
    signs: [
      "A plain-crypto-js folder anywhere under node_modules. The malware cleaned up its own files, so the folder is a sign even if what's inside looks harmless.",
      "plain-crypto-js in your lockfile.",
    ],
    sources: [
      [
        "Snyk analysis",
        "https://snyk.io/blog/axios-npm-package-compromised-supply-chain-attack-delivers-cross-platform/",
      ],
      [
        "Advisory from Singapore's Cyber Security Agency",
        "https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-002/",
      ],
      ["GitHub advisory", "https://github.com/advisories/GHSA-fw8c-xr5c-95f9"],
      ["axios issue", "https://github.com/axios/axios/issues/10604"],
    ],
  },
  {
    packages: ["posthog-js", "posthog-node"],
    what: "Both packages were infected by the second wave of the Shai-Hulud worm. It stole tokens and credentials, published them to GitHub, and used stolen npm access to infect more packages. It could also delete the user's home folder.",
    risk: "The worm collected credentials from any machine it ran on, and set itself up in GitHub Actions to keep its access.",
    signs: ["Repositories or GitHub Actions workflows in your account that you didn't create."],
    sources: [
      ["Wiz analysis", "https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack"],
      ["Aikido analysis", "https://www.aikido.dev/blog/shai-hulud-strikes-again-hitting-zapier-ensdomains"],
    ],
  },
  {
    packages: ["@ctrl/tinycolor"],
    what: "@ctrl/tinycolor was one of more than 40 packages infected by the first Shai-Hulud worm. It stole tokens and credentials, published them to GitHub, and used stolen npm access to infect other packages.",
    risk: "The worm collected credentials from any machine it ran on.",
    signs: ["Repositories in your GitHub account that you didn't create."],
    sources: [
      ["StepSecurity analysis", "https://www.stepsecurity.io/blog/ctrl-tinycolor-and-40-npm-packages-compromised"],
      ["Wiz analysis", "https://www.wiz.io/blog/shai-hulud-npm-supply-chain-attack"],
      ["GitHub advisory", "https://github.com/advisories/GHSA-qjqf-7j6f-82c4"],
    ],
  },
  {
    packages: [
      "chalk",
      "debug",
      "ansi-styles",
      "ansi-regex",
      "strip-ansi",
      "wrap-ansi",
      "supports-color",
      "color",
      "color-convert",
      "color-name",
      "is-arrayish",
      "error-ex",
    ],
    what: "A maintainer was tricked by a fake npm support email, and the attacker published malicious versions of their packages. The added code ran in web browsers and changed the destination of cryptocurrency payments.",
    risk: "The danger was to visitors of a website built with one of these versions, not mainly to the developer's machine. If you deployed such a build, rebuild and redeploy it.",
    sources: [
      ["Aikido analysis", "https://www.aikido.dev/blog/npm-debug-and-chalk-packages-compromised"],
      [
        "Sonatype analysis",
        "https://www.sonatype.com/blog/npm-chalk-and-debug-packages-hit-in-software-supply-chain-attack",
      ],
      ["The Register", "https://www.theregister.com/2025/09/08/dev_falls_for_phishing_email"],
    ],
  },
  {
    packages: ["nx"],
    what: "Malicious versions of Nx searched the machine for credentials and published them in a new repository under the victim's own GitHub account. They were taken down about four hours after the first one appeared.",
    risk: `${ON_INSTALL} Opening an editor with the Nx Console extension for VS Code could also trigger it.`,
    signs: [
      "A repository in your GitHub account with s1ngularity-repository in its name. Check your security log too, because GitHub may have removed it.",
      "A file at /tmp/inventory.txt.",
      "A line you didn't add in ~/.zshrc or ~/.bashrc that shuts the machine down.",
    ],
    sources: [["Nx security advisory", "https://github.com/nrwl/nx/security/advisories/GHSA-cxm3-wv7p-598c"]],
  },
  {
    packages: ["eslint-config-prettier", "eslint-plugin-prettier"],
    what: "A maintainer's npm account was taken over by phishing. The malicious versions put a harmful file called node-gyp.dll on Windows machines.",
    risk: `${ON_INSTALL} The harmful file only works on Windows.`,
    sources: [
      [
        "BleepingComputer",
        "https://www.bleepingcomputer.com/news/security/popular-npm-linter-packages-hijacked-via-phishing-to-drop-malware/",
      ],
    ],
  },
]
