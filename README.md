# depfend

Zero-dependency, local-first CLI firewall and Node.js runtime shield that blocks npm slopsquatting before installation and stops import-time secret stealers at runtime.

## Why depfend

| Dimension | Existing Tools (`npm audit`, Snyk, Socket) | `depfend` |
| --- | --- | --- |
| Catches 0-day slopsquatting | No (waits for CVE/advisory) | Yes (real-time registry forensics + in-memory tarball scan) |
| Stops import-time stealers | No | Yes (runtime `node_modules` fs/network/shell shield) |
| Setup & Friction | Accounts, API keys, cloud dashboards | Zero dependencies, zero config, local-first |
| AI Agent Ready | Not designed for autonomous shells | Drop-in shell/CI gate for agents and developers |

## Requirements

- Node.js `>= 18.19.0`

## Installation

Run directly without installing:

```bash
npx depfend add <package-name>
npx depfend check
```

Or install as a dev dependency to use both the CLI and the runtime shield:

```bash
npm install --save-dev depfend
```

## 1. Pre-Install Gate (Before code touches `node_modules`)

### Safe Install Wrapper

```bash
npx depfend add axios
npx depfend add -D vitest
npx depfend add some-pkg --dry-run
```

Before running `npm install`, `depfend` performs:

1. **Registry Forensics**: Queries public npm metadata and weekly download stats in parallel to flag:
   - Brand-new packages (`< 7` days old)
   - Near-zero weekly downloads (`< 50` downloads/week)
   - Sudden maintainer/publisher handoffs
   - Mismatched or missing GitHub repository links
   - Typosquatting / slopsquatting proximity against popular packages
2. **In-Memory Tarball Scan**: Downloads and decompresses the `.tgz` tarball purely in memory (nothing touches disk) to flag:
   - `preinstall`, `install`, and `postinstall` lifecycle scripts running shell/download commands
   - Code combining sensitive file access (`.env`, `~/.ssh`, `~/.aws`, `~/.npmrc`, AI tool configs) with outbound network calls (`fetch`, `http`, `https`, `dns`, `net`) or `child_process`
   - Known exfiltration webhook endpoints and obfuscated dynamic `eval` payloads

### CI & Local Check

```bash
npx depfend check
npx depfend check express zod --fail-on medium
npx depfend check --local
npx depfend check --json
```

Exits with code `0` on pass and `1` when findings meet or exceed `--fail-on` (default: `high`).

## 2. Runtime Shield (Stops import-time stealers)

Preload `depfend/shield` using Node's native `--import` flag:

```bash
node --import depfend/shield app.js
```

What the shield enforces automatically:

- Inspects the call stack on `fs`, `fs/promises`, `fetch`, `http`, `https`, `dns`, `net`, and `child_process` calls.
- Calls from your own application code run unimpeded.
- Any third-party package inside `node_modules/` attempting to read `.env`, `~/.ssh`, `~/.aws`, `~/.npmrc`, `~/.kube`, `~/.docker`, or AI tool configs (`.claude`, `.cursor`, `.openai`, `.anthropic`, `.gemini`), contact known exfiltration webhooks/raw IPs, or spawn shell commands is immediately blocked with `DepfendSecurityError` (`ERR_DEPFEND_BLOCKED`), printing the exact offending package name and stack trace.

Run in non-blocking observation mode when rolling out:

```bash
DEPFEND_MODE=audit node --import depfend/shield app.js
```

## Configuration (`depfend.json`)

Generate a starter policy file:

```bash
npx depfend init
```

Example `depfend.json`:

```json
{
  "mode": "enforce",
  "minAgeDays": 7,
  "minWeeklyDownloads": 50,
  "failOn": "high",
  "blockNetworkFromNodeModules": false,
  "blockChildProcessFromNodeModules": true,
  "sensitivePaths": [],
  "trustedPackages": [],
  "allowlist": {
    "dotenv": {
      "fs": [".env"]
    },
    "esbuild": {
      "childProcess": true
    }
  }
}
```

## Programmatic API

```js
import { evaluatePackage, installShield } from "depfend";

const shield = installShield({ mode: "enforce" });
const report = await evaluatePackage("lodash@4.17.21");
console.log(report.riskScore, report.blocked);
shield.uninstall();
```

## License

MIT

---

<strong>A Sabtain Ali production</strong>
