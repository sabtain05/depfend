import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { createStarterConfig, loadConfig, mergeConfig } from "./config.js";
import { evaluatePackage } from "./index.js";
import { scanLocalPackageDir } from "./scanner.js";
import { computeMaxSeverity, computeRiskScore, formatEvaluationReport, shouldBlock } from "./reporter.js";

const VERSION = "1.0.0";

const HELP_TEXT = `depfend v${VERSION} — Zero-dependency npm slopsquatting gate and runtime secret shield

Usage:
  depfend add <pkg...> [options]     Scan packages in memory before running npm install
  depfend check [pkg...] [options]   Audit specified packages or package.json dependencies
  depfend init [--force]             Create a starter depfend.json policy file

Runtime Shield:
  node --import depfend/shield app.js

Options:
  --fail-on <level>   Severity threshold to block: critical | high | medium | low (default: high)
  --json              Output machine-readable JSON
  --dry-run           Scan only; skip npm install on "add"
  --force             Proceed with npm install even if findings exceed threshold, or overwrite depfend.json
  --local             On "check", also scan installed node_modules statically
  --config <path>     Path to custom depfend.json
  -D, --save-dev      Forwarded to npm install on "add"
  -E, --save-exact    Forwarded to npm install on "add"
  -h, --help          Show this help message
  -v, --version       Show version
`;

function parseArgs(argv) {
  const flags = {
    failOn: null,
    json: false,
    dryRun: false,
    force: false,
    local: false,
    configPath: null,
    help: false,
    version: false
  };

  const npmFlags = [];
  const positionals = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
    } else if (arg === "-v" || arg === "--version") {
      flags.version = true;
    } else if (arg === "--json") {
      flags.json = true;
    } else if (arg === "--dry-run") {
      flags.dryRun = true;
    } else if (arg === "--force") {
      flags.force = true;
    } else if (arg === "--local") {
      flags.local = true;
    } else if (arg === "--fail-on" && argv[i + 1]) {
      flags.failOn = argv[i + 1];
      i += 1;
    } else if (arg.startsWith("--fail-on=")) {
      flags.failOn = arg.slice("--fail-on=".length);
    } else if (arg === "--config" && argv[i + 1]) {
      flags.configPath = argv[i + 1];
      i += 1;
    } else if (arg.startsWith("--config=")) {
      flags.configPath = arg.slice("--config=".length);
    } else if (["-D", "--save-dev", "-E", "--save-exact", "-P", "--save-prod", "-O", "--save-optional"].includes(arg)) {
      npmFlags.push(arg);
    } else if (!arg.startsWith("-")) {
      positionals.push(arg);
    }
  }

  return {
    command: positionals[0] || null,
    targets: positionals.slice(1),
    flags,
    npmFlags
  };
}

function readPackageJsonSpecs(cwd) {
  const pkgPath = path.join(cwd, "package.json");
  if (!fs.existsSync(pkgPath)) {
    return [];
  }
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
  return Object.entries(deps)
    .filter(([, range]) => typeof range === "string" && !range.startsWith("file:") && !range.startsWith("workspace:"))
    .map(([name, range]) => `${name}@${range}`);
}

function scanInstalledNodeModules(cwd, failOn) {
  const nmDir = path.join(cwd, "node_modules");
  if (!fs.existsSync(nmDir)) {
    return [];
  }

  const packageDirs = [];
  for (const entry of fs.readdirSync(nmDir, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name.startsWith(".")) {
      continue;
    }
    if (entry.name.startsWith("@")) {
      const scopeDir = path.join(nmDir, entry.name);
      for (const scoped of fs.readdirSync(scopeDir, { withFileTypes: true })) {
        if (scoped.isDirectory()) {
          packageDirs.push({
            name: `${entry.name}/${scoped.name}`,
            dir: path.join(scopeDir, scoped.name)
          });
        }
      }
    } else {
      packageDirs.push({
        name: entry.name,
        dir: path.join(nmDir, entry.name)
      });
    }
  }

  const evaluations = [];
  for (const pkg of packageDirs) {
    let version = "local";
    try {
      const pkgJson = JSON.parse(fs.readFileSync(path.join(pkg.dir, "package.json"), "utf8"));
      if (pkgJson.version) {
        version = pkgJson.version;
      }
    } catch {
      version = "local";
    }

    const scan = scanLocalPackageDir(pkg.dir);
    const findings = scan.findings;
    evaluations.push({
      spec: `${pkg.name}@${version}`,
      name: pkg.name,
      version,
      riskScore: computeRiskScore(findings),
      maxSeverity: computeMaxSeverity(findings),
      blocked: shouldBlock(findings, failOn),
      forensics: {
        name: pkg.name,
        version,
        tarballUrl: null,
        integrity: null,
        createdAt: null,
        ageDays: null,
        weeklyDownloads: null,
        maintainers: [],
        repositoryUrl: null,
        findings: []
      },
      scan,
      findings
    });
  }

  return evaluations;
}

export async function runCli(argv = process.argv.slice(2), io = {}) {
  const cwd = io.cwd || process.cwd();
  const stdout = io.stdout || ((text) => process.stdout.write(`${text}\n`));
  const stderr = io.stderr || ((text) => process.stderr.write(`${text}\n`));
  const spawnImpl = io.spawnImpl || spawnSync;

  const { command, targets, flags, npmFlags } = parseArgs(argv);

  if (flags.version) {
    stdout(VERSION);
    return 0;
  }

  if (flags.help || !command) {
    stdout(HELP_TEXT);
    return 0;
  }

  if (command === "init") {
    const outPath = path.join(cwd, "depfend.json");
    if (fs.existsSync(outPath) && !flags.force) {
      stderr(`depfend.json already exists at ${outPath}. Pass --force to overwrite.`);
      return 1;
    }
    fs.writeFileSync(outPath, `${JSON.stringify(createStarterConfig(), null, 2)}\n`, "utf8");
    stdout(`Created ${outPath}`);
    return 0;
  }

  const loaded = loadConfig(cwd, flags.configPath);
  const config = mergeConfig({
    ...loaded,
    ...(flags.failOn ? { failOn: flags.failOn } : {})
  });

  if (command !== "add" && command !== "check") {
    stderr(`Unknown command "${command}". Run "depfend --help" for usage.`);
    return 1;
  }

  let specs = targets;
  if (command === "add" && specs.length === 0) {
    stderr('Missing package name. Usage: depfend add <pkg...>');
    return 1;
  }

  if (command === "check" && specs.length === 0 && !flags.local) {
    specs = readPackageJsonSpecs(cwd);
    if (specs.length === 0) {
      stdout("No dependencies found in package.json to check.");
      return 0;
    }
  }

  const evaluations = [];
  if (command === "check" && flags.local && specs.length === 0) {
    evaluations.push(...scanInstalledNodeModules(cwd, config.failOn));
  } else {
    for (const spec of specs) {
      try {
        const result = await evaluatePackage(spec, {
          config,
          fetchImpl: io.fetchImpl
        });
        evaluations.push(result);
      } catch (err) {
        stderr(`[depfend] Failed to inspect "${spec}": ${err.message}`);
        return 1;
      }
    }
  }

  if (flags.json) {
    stdout(JSON.stringify({ failOn: config.failOn, results: evaluations }, null, 2));
  } else {
    stdout(formatEvaluationReport(evaluations));
  }

  const anyBlocked = evaluations.some((e) => e.blocked);
  if (anyBlocked && !flags.force) {
    stderr(`[depfend] Blocked because findings met or exceeded "${config.failOn}" severity.`);
    return 1;
  }

  if (command === "add" && !flags.dryRun) {
    const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
    const installArgs = ["install", ...npmFlags, ...specs];
    const res = spawnImpl(npmCmd, installArgs, { cwd, stdio: "inherit" });
    if (res.error) {
      stderr(`[depfend] Failed to run npm install: ${res.error.message}`);
      return 1;
    }
    return res.status ?? 0;
  }

  return 0;
}
