# mene-check

Finds hijacked and malicious npm packages in your lockfile, and tells you how to fix them.

```bash
npx mene-check                          # check the lockfile in this folder
npx mene-check history                  # did this project ever have a malicious package?
npx mene-check scan ~/code --history    # the same, for every project you have
npx mene-check package chalk@5.6.1      # look something up before installing it
```

It reads `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` and `bun.lock`, and compares every version with all of the npm malware advisories in [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages). The comparison runs on your machine; your package list is never sent anywhere.

| Exit code | Meaning |
|---|---|
| `0` | No known malicious packages |
| `1` | Malicious packages found, each listed with what to do |
| `2` | Couldn't check: no lockfile, no malware data, or bad options |

Check in the browser at https://getmene.vercel.app, or in CI with the GitHub Action `cmgdevl/mene@v1`. All options are in the [README](https://github.com/cmgdevl/Mene#command-line).

MIT licensed.
