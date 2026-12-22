# Examples

Lockfiles to try Mene on. They are only ever read: **don't run `npm install` or `npm ci` in these folders.**

- `chalk-attack/`: a project that picked up the hijacked `chalk@5.6.1` and `debug@4.4.2` of September 2025. Mene must exit 1.
- `clean/`: the same project on safe versions. Mene must exit 0.
