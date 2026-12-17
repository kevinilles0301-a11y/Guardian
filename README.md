# Guardian

A lightweight, cross-platform malware scanner and cleaner built with Electron.

## What it actually does (and doesn't)

This is a real, working scanner/quarantine tool — but it is **not** a full antivirus
replacement. It has no real-time protection, no kernel driver, and no proprietary
threat-signature database. Those require years of dedicated security engineering
and aren't realistic for a single app. What Guardian does:

- **Scans a folder you pick** (recursively) and SHA-256-hashes every file.
- **Looks up risky file types** (.exe, .dll, .sh, .ps1, .jar, .apk, etc.) against the
  **VirusTotal** public API, which aggregates verdicts from 70+ antivirus engines.
- **Caches clean verdicts** by hash+modified-time, so re-scanning the same unchanged
  files doesn't re-query the API.
- **Quarantines** flagged files: moves them out, XOR-obfuscates the bytes so they
  can't run or be picked up by anything else, and lets you restore or permanently
  delete them later.
- **Runs scheduled background scans** on folders you choose, while the app is open.

## Setup

1. Install dependencies:
   ```
   npm install
   ```
2. Get a free VirusTotal API key: create an account at https://www.virustotal.com,
   then go to your profile → API key. The free tier allows ~4 lookups/minute and
   ~500/day — Guardian paces requests automatically so you won't hit the limit.
3. Run the app:
   ```
   npm start
   ```
4. In Guardian, go to **Settings** and paste your API key.

## Using it

- **Scan tab**: choose a folder, click Start Scan. Risky file types get checked
  against VirusTotal; everything else is hashed but not queried (to save your
  API quota). Flagged files can be quarantined with one click.
- **Quarantine tab**: see everything you've quarantined, restore it back to its
  original location, or delete it permanently (irreversible).
- **Settings tab**: your API key, and scheduled-scan folders/interval. Scheduled
  scans only run while the app is open (there's no OS-level background service).

## Building a distributable app

To package Guardian into a `.exe` (Windows), `.dmg`/`.app` (macOS), or `.AppImage`
(Linux) that you can install like a normal app:

```
npm run dist
```

Output lands in `release/`. Building a macOS `.dmg` requires running this on a Mac;
building a Windows installer is easiest on Windows (cross-building works in some
cases but isn't guaranteed).

For local testing without packaging, `npm start` just runs it directly.

## Project structure

```
src/
  main.js              — Electron main process, window + IPC wiring
  preload.js            — safe bridge exposing a minimal API to the UI
  scanner.js            — directory walk, hashing, VirusTotal lookups, caching
  vtClient.js            — rate-limited VirusTotal API client
  quarantine.js          — quarantine/restore/delete logic
  scheduler.js           — background scheduled scans
  renderer/              — the UI (plain HTML/CSS/JS, no framework)
test/
  selftest.js             — logic tests for scanner + quarantine (node test/selftest.js)
  e2e-scan.js             — end-to-end test through the real IPC bridge (needs Electron)
```

## Known limitations

- No real-time/on-access protection — scans only run when you start them (or on
  the schedule you set, while the app is open).
- Files not matching a "risky" extension are hashed but not checked — this is
  intentional, to stay within the free VirusTotal quota on big folders. You can
  extend `RISKY_EXTENSIONS` in `src/scanner.js` if you want broader coverage
  (and have an API key with more headroom).
- Hard cap of 20,000 files per scan, to keep a single scan from running forever
  on huge drives — raise `MAX_FILES_HARD_CAP` in `src/scanner.js` if needed.
