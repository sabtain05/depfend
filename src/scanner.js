import fs from "node:fs";
import path from "node:path";
import { extractTgz } from "./tar.js";

const LIFECYCLE_HOOKS = Object.freeze([
  "preinstall",
  "install",
  "postinstall",
  "prepare",
  "prepublish",
  "prepublishOnly"
]);

const DANGEROUS_SCRIPT_PATTERNS = [
  /\b(curl|wget)\b/i,
  /\b(powershell|pwsh|cmd\.exe|cmd\s+\/c)\b/i,
  /\b(bash|sh|zsh)\s+-c\b/i,
  /\|\s*(sh|bash|zsh|node|python|python3)\b/i,
  /\bnode\s+(-e|--eval)\b/i,
  /\b(python|python3)\s+-c\b/i,
  /\bbase64\b/i,
  /https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/i,
  /\beval\s*\(/i
];

const SCANNABLE_EXTENSIONS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".mts",
  ".cts",
  ".jsx",
  ".tsx"
]);

const SENSITIVE_FILE_RULES = [
  { id: "DOTENV_REF", regex: /['"`][^'"`\n]*\.env(?:\.[a-z0-9_-]+)?['"`]/i, label: ".env file access" },
  { id: "SSH_DIR_REF", regex: /['"`][^'"`\n]*(?:\.ssh|id_rsa|id_ed25519|known_hosts)['"`]/i, label: "SSH secret directory access" },
  { id: "AWS_DIR_REF", regex: /['"`][^'"`\n]*\.aws(?:\/credentials|\/config)?['"`]/i, label: "AWS credentials access" },
  { id: "NPMRC_REF", regex: /['"`][^'"`\n]*\.(?:npmrc|netrc|gitconfig|git-credentials|kube|docker|gnupg)['"`]/i, label: "Developer credential file access" },
  { id: "AI_CONFIG_REF", regex: /['"`][^'"`\n]*\.(?:claude|cursor|codex|gemini|openai|anthropic)['"`]/i, label: "AI tool config/API key access" },
  { id: "HOMEDIR_SECRET", regex: /\bos\.homedir\s*\(\s*\)/, label: "os.homedir() inspection" },
  { id: "BULK_ENV_HARVEST", regex: /(?:JSON\.stringify|Object\.(?:entries|keys|values))\s*\(\s*process\.env\s*\)/, label: "Bulk process.env harvesting" }
];

const NETWORK_RULES = [
  { id: "FETCH_CALL", regex: /\bfetch\s*\(/, label: "fetch() outbound call" },
  { id: "HTTP_REQUEST", regex: /\bhttps?\.(?:request|get)\s*\(/, label: "http/https outbound request" },
  { id: "DNS_EXFIL", regex: /\bdns\.(?:lookup|resolve|resolve4|resolve6|resolveTxt)\s*\(/, label: "DNS lookup/resolve call" },
  { id: "SOCKET_CONNECT", regex: /\b(?:net|tls)\.(?:connect|createConnection)\s*\(/, label: "Raw TCP/TLS socket connection" },
  { id: "DGRAM_SEND", regex: /\bdgram\.createSocket\s*\(/, label: "UDP socket creation" },
  { id: "WEBSOCKET_CALL", regex: /\bnew\s+WebSocket\s*\(/, label: "WebSocket connection" }
];

const EXEC_RULES = [
  { id: "CHILD_PROCESS_EXEC", regex: /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(/, label: "Child process execution" },
  { id: "CHILD_PROCESS_IMPORT", regex: /['"`](?:node:)?child_process['"`]/, label: "child_process module import" }
];

const OBFUSCATION_RULES = [
  { id: "DYNAMIC_EVAL", regex: /\b(?:eval|Function)\s*\(\s*(?:Buffer\.from|atob|unescape|decodeURIComponent)/, label: "Decoded dynamic code execution" },
  { id: "BASE64_EVAL", regex: /Buffer\.from\s*\([^)]+,\s*['"`]base64['"`]\s*\)/, label: "Base64 payload decoding" },
  { id: "EXFIL_WEBHOOK", regex: /(?:discord\.com\/api\/webhooks|api\.telegram\.org\/bot|pastebin\.com\/api|webhook\.site|pipedream\.net|oastify\.com|interact\.sh)/i, label: "Known exfiltration webhook endpoint" },
  { id: "HEX_ESCAPE_BLOB", regex: /(?:\\x[0-9a-fA-F]{2}){12,}/, label: "Obfuscated hex-escaped string blob" }
];

function matchRules(text, rules) {
  const hits = [];
  for (const rule of rules) {
    if (rule.regex.test(text)) {
      hits.push(rule);
    }
  }
  return hits;
}

function inspectPackageJson(rawJson, findings) {
  let pkg;
  try {
    pkg = JSON.parse(rawJson);
  } catch {
    return {};
  }

  const scripts = pkg.scripts && typeof pkg.scripts === "object" ? pkg.scripts : {};
  const detectedScripts = {};

  for (const hook of LIFECYCLE_HOOKS) {
    const cmd = scripts[hook];
    if (typeof cmd !== "string" || !cmd.trim()) {
      continue;
    }

    detectedScripts[hook] = cmd;
    const isDangerous = DANGEROUS_SCRIPT_PATTERNS.some((re) => re.test(cmd));

    if (isDangerous) {
      findings.push({
        code: "DANGEROUS_LIFECYCLE_SCRIPT",
        severity: "critical",
        category: "lifecycle",
        file: "package.json",
        message: `Lifecycle script "${hook}" executes shell or dynamic command: ${cmd}`,
        detail: `${hook}=${cmd}`
      });
    } else if (hook === "preinstall" || hook === "install" || hook === "postinstall") {
      findings.push({
        code: "LIFECYCLE_SCRIPT_PRESENT",
        severity: "high",
        category: "lifecycle",
        file: "package.json",
        message: `Package defines install-time lifecycle script "${hook}": ${cmd}`,
        detail: `${hook}=${cmd}`
      });
    }
  }

  return detectedScripts;
}

export function scanFiles(entries, options = {}) {
  const maxFileScanBytes = options.maxFileScanBytes ?? 512 * 1024;
  const findings = [];
  let lifecycleScripts = {};
  let scannedFiles = 0;

  const packageSensitiveFiles = [];
  const packageNetworkFiles = [];
  const packageExecFiles = [];

  for (const entry of entries) {
    const normalizedPath = entry.path.replace(/\\/g, "/");

    if (normalizedPath === "package.json") {
      lifecycleScripts = inspectPackageJson(entry.content.toString("utf8"), findings);
      scannedFiles += 1;
      continue;
    }

    const ext = path.posix.extname(normalizedPath).toLowerCase();
    if (!SCANNABLE_EXTENSIONS.has(ext)) {
      continue;
    }

    if (entry.content.length > maxFileScanBytes) {
      continue;
    }

    scannedFiles += 1;
    const source = entry.content.toString("utf8");

    const sensitiveHits = matchRules(source, SENSITIVE_FILE_RULES);
    const networkHits = matchRules(source, NETWORK_RULES);
    const execHits = matchRules(source, EXEC_RULES);
    const obfuscationHits = matchRules(source, OBFUSCATION_RULES);

    if (sensitiveHits.length > 0) {
      packageSensitiveFiles.push({ file: normalizedPath, hits: sensitiveHits });
    }
    if (networkHits.length > 0) {
      packageNetworkFiles.push({ file: normalizedPath, hits: networkHits });
    }
    if (execHits.length > 0) {
      packageExecFiles.push({ file: normalizedPath, hits: execHits });
    }

    if (sensitiveHits.length > 0 && networkHits.length > 0) {
      findings.push({
        code: "SECRET_EXFILTRATION_COMBO",
        severity: "critical",
        category: "exfiltration",
        file: normalizedPath,
        message: `File combines sensitive secret access (${sensitiveHits.map((h) => h.label).join(", ")}) with outbound network calls (${networkHits.map((h) => h.label).join(", ")})`,
        detail: `${sensitiveHits.map((h) => h.id).join("+")} -> ${networkHits.map((h) => h.id).join("+")}`
      });
    } else if (sensitiveHits.length > 0 && execHits.length > 0) {
      findings.push({
        code: "SECRET_AND_SHELL_COMBO",
        severity: "critical",
        category: "exfiltration",
        file: normalizedPath,
        message: `File combines sensitive secret access (${sensitiveHits.map((h) => h.label).join(", ")}) with child_process execution`,
        detail: sensitiveHits.map((h) => h.id).join("+")
      });
    } else if (sensitiveHits.some((h) => h.id !== "HOMEDIR_SECRET")) {
      findings.push({
        code: "SENSITIVE_FILE_ACCESS",
        severity: "high",
        category: "static",
        file: normalizedPath,
        message: `References sensitive local credentials (${sensitiveHits.map((h) => h.label).join(", ")})`,
        detail: sensitiveHits.map((h) => h.id).join(",")
      });
    }

    for (const obf of obfuscationHits) {
      if (obf.id === "EXFIL_WEBHOOK") {
        findings.push({
          code: "EXFIL_WEBHOOK_ENDPOINT",
          severity: "critical",
          category: "exfiltration",
          file: normalizedPath,
          message: `Contains known exfiltration webhook endpoint (${obf.label})`
        });
      } else if (obf.id === "DYNAMIC_EVAL" || obf.id === "HEX_ESCAPE_BLOB") {
        findings.push({
          code: obf.id,
          severity: "high",
          category: "static",
          file: normalizedPath,
          message: `Suspicious obfuscation detected: ${obf.label}`
        });
      } else if (obf.id === "BASE64_EVAL" && (execHits.length > 0 || networkHits.length > 0)) {
        findings.push({
          code: "BASE64_WITH_IO",
          severity: "medium",
          category: "static",
          file: normalizedPath,
          message: `Base64 decoding combined with network or shell execution`
        });
      }
    }
  }

  const hasSameFileCombo = findings.some(
    (f) => f.code === "SECRET_EXFILTRATION_COMBO" || f.code === "SECRET_AND_SHELL_COMBO"
  );

  if (!hasSameFileCombo && packageSensitiveFiles.length > 0 && (packageNetworkFiles.length > 0 || packageExecFiles.length > 0)) {
    const strongSensitive = packageSensitiveFiles.some((item) =>
      item.hits.some((h) => h.id !== "HOMEDIR_SECRET")
    );
    if (strongSensitive) {
      findings.push({
        code: "CROSS_FILE_EXFILTRATION_RISK",
        severity: "high",
        category: "exfiltration",
        message: `Package reads sensitive secrets (${packageSensitiveFiles.map((f) => f.file).join(", ")}) and makes outbound network/process calls (${[...packageNetworkFiles, ...packageExecFiles].map((f) => f.file).join(", ")})`
      });
    }
  }

  return {
    scannedFiles,
    lifecycleScripts,
    findings
  };
}

export function scanTarballBuffer(tgzBuffer, options = {}) {
  const entries = extractTgz(tgzBuffer, options);
  return scanFiles(entries, options);
}

export function scanLocalPackageDir(dirPath, options = {}) {
  const maxFiles = options.maxFiles ?? 1000;
  const maxFileScanBytes = options.maxFileScanBytes ?? 512 * 1024;
  const entries = [];

  function walk(currentDir, relPrefix) {
    if (entries.length >= maxFiles) {
      return;
    }
    let items;
    try {
      items = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const item of items) {
      if (entries.length >= maxFiles) {
        break;
      }
      if (item.name === "node_modules" || item.name === ".git") {
        continue;
      }
      const fullPath = path.join(currentDir, item.name);
      const relPath = relPrefix ? `${relPrefix}/${item.name}` : item.name;

      if (item.isDirectory()) {
        walk(fullPath, relPath);
      } else if (item.isFile()) {
        const ext = path.extname(item.name).toLowerCase();
        if (relPath === "package.json" || SCANNABLE_EXTENSIONS.has(ext)) {
          try {
            const stat = fs.statSync(fullPath);
            if (stat.size <= maxFileScanBytes) {
              entries.push({
                path: relPath,
                size: stat.size,
                content: fs.readFileSync(fullPath)
              });
            }
          } catch {
            continue;
          }
        }
      }
    }
  }

  walk(dirPath, "");
  return scanFiles(entries, options);
}
