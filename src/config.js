import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const SEVERITY_RANK = Object.freeze({
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
});

export const DEFAULT_SENSITIVE_SEGMENTS = Object.freeze([
  ".ssh",
  ".aws",
  ".npmrc",
  ".netrc",
  ".gnupg",
  ".kube",
  ".docker",
  ".gitconfig",
  ".git-credentials",
  ".azure",
  ".claude",
  ".cursor",
  ".codex",
  ".gemini",
  ".openai",
  ".anthropic",
  ".pypirc",
  ".yarnrc",
  ".yarnrc.yml"
]);

export const DEFAULT_SENSITIVE_SUBPATHS = Object.freeze([
  ".config/gcloud",
  ".config/gh",
  ".config/stripe",
  ".config/vercel",
  ".config/supabase",
  ".config/op",
  ".config/anthropic",
  ".config/openai",
  ".local/share/keyrings"
]);

export const DEFAULT_SENSITIVE_FILENAMES = Object.freeze([
  "id_rsa",
  "id_ed25519",
  "id_dsa",
  "id_ecdsa",
  "known_hosts",
  "authorized_keys",
  "credentials",
  "credentials.json",
  "application_default_credentials.json",
  "service-account.json",
  "serviceAccountKey.json",
  "kubeconfig",
  "auth.json"
]);

export const DEFAULT_CONFIG = Object.freeze({
  mode: "enforce",
  minAgeDays: 7,
  minWeeklyDownloads: 50,
  failOn: "high",
  blockNetworkFromNodeModules: false,
  blockChildProcessFromNodeModules: true,
  sensitivePaths: [],
  trustedPackages: [],
  allowlist: {}
});

export function createStarterConfig() {
  return {
    mode: "enforce",
    minAgeDays: 7,
    minWeeklyDownloads: 50,
    failOn: "high",
    blockNetworkFromNodeModules: false,
    blockChildProcessFromNodeModules: true,
    sensitivePaths: [],
    trustedPackages: [],
    allowlist: {}
  };
}

export function mergeConfig(overrides = {}) {
  const merged = {
    ...createStarterConfig(),
    ...overrides
  };

  if (!["enforce", "audit"].includes(merged.mode)) {
    merged.mode = "enforce";
  }

  if (!["critical", "high", "medium", "low"].includes(merged.failOn)) {
    merged.failOn = "high";
  }

  merged.minAgeDays =
    typeof merged.minAgeDays === "number" && merged.minAgeDays >= 0
      ? merged.minAgeDays
      : DEFAULT_CONFIG.minAgeDays;

  merged.minWeeklyDownloads =
    typeof merged.minWeeklyDownloads === "number" && merged.minWeeklyDownloads >= 0
      ? merged.minWeeklyDownloads
      : DEFAULT_CONFIG.minWeeklyDownloads;

  merged.sensitivePaths = Array.isArray(merged.sensitivePaths)
    ? merged.sensitivePaths.filter((item) => typeof item === "string" && item.length > 0)
    : [];

  merged.trustedPackages = Array.isArray(merged.trustedPackages)
    ? merged.trustedPackages.filter((item) => typeof item === "string" && item.length > 0)
    : [];

  merged.allowlist =
    merged.allowlist && typeof merged.allowlist === "object" && !Array.isArray(merged.allowlist)
      ? merged.allowlist
      : {};

  return merged;
}

export function loadConfig(cwd = process.cwd(), configPath) {
  const resolvedPath = configPath
    ? path.resolve(cwd, configPath)
    : path.join(cwd, "depfend.json");

  let fileConfig = {};
  try {
    if (fs.existsSync(resolvedPath)) {
      const raw = fs.readFileSync(resolvedPath, "utf8");
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        fileConfig = parsed;
      }
    }
  } catch {
    fileConfig = {};
  }

  if (process.env.DEPFEND_MODE === "audit" || process.env.DEPFEND_MODE === "enforce") {
    fileConfig = { ...fileConfig, mode: process.env.DEPFEND_MODE };
  }

  return mergeConfig(fileConfig);
}

export function normalizePosix(inputPath) {
  return String(inputPath).replace(/\\/g, "/");
}

export function isSensitivePath(
  targetPath,
  cwd = process.cwd(),
  homeDir = os.homedir(),
  extraPatterns = []
) {
  if (!targetPath || typeof targetPath !== "string") {
    return false;
  }

  let resolved = targetPath;
  if (resolved.startsWith("file://")) {
    try {
      resolved = new URL(resolved).pathname;
      if (/^\/[A-Za-z]:\//.test(resolved)) {
        resolved = resolved.slice(1);
      }
    } catch {
      resolved = targetPath;
    }
  }

  if (resolved.startsWith("~/") || resolved === "~") {
    resolved = path.join(homeDir, resolved.slice(1));
  } else if (!path.isAbsolute(resolved)) {
    resolved = path.resolve(cwd, resolved);
  }

  const normalized = normalizePosix(resolved);
  const lower = normalized.toLowerCase();
  const baseName = path.posix.basename(lower);

  if (baseName === ".env" || baseName.startsWith(".env.")) {
    if (baseName !== ".env.example" && baseName !== ".env.sample" && baseName !== ".env.template") {
      return true;
    }
  }

  if (DEFAULT_SENSITIVE_FILENAMES.includes(baseName)) {
    return true;
  }

  if (baseName.endsWith(".pem") || baseName.endsWith(".key") || baseName.endsWith(".p12") || baseName.endsWith(".pfx")) {
    if (!lower.includes("/node_modules/")) {
      return true;
    }
  }

  const segments = lower.split("/").filter(Boolean);
  for (const seg of DEFAULT_SENSITIVE_SEGMENTS) {
    if (segments.includes(seg)) {
      return true;
    }
  }

  const normalizedHome = normalizePosix(homeDir).toLowerCase().replace(/\/+$/, "");
  for (const sub of DEFAULT_SENSITIVE_SUBPATHS) {
    if (lower.includes(`/${sub}/`) || lower.endsWith(`/${sub}`)) {
      return true;
    }
    if (normalizedHome && (lower === `${normalizedHome}/${sub}` || lower.startsWith(`${normalizedHome}/${sub}/`))) {
      return true;
    }
  }

  for (const pattern of extraPatterns) {
    const normalizedPattern = normalizePosix(pattern).toLowerCase();
    if (normalizedPattern && (lower.includes(normalizedPattern) || baseName === normalizedPattern)) {
      return true;
    }
  }

  return false;
}
