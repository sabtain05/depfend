import { mergeConfig } from "./config.js";

const DEFAULT_REGISTRY_URL = "https://registry.npmjs.org";
const DEFAULT_DOWNLOADS_URL = "https://api.npmjs.org/downloads/point/last-week";

const POPULAR_PACKAGES = Object.freeze([
  "lodash",
  "express",
  "react",
  "react-dom",
  "axios",
  "chalk",
  "commander",
  "dotenv",
  "typescript",
  "eslint",
  "prettier",
  "webpack",
  "vite",
  "next",
  "zod",
  "prisma",
  "openai",
  "anthropic",
  "langchain",
  "mongoose",
  "sequelize",
  "jsonwebtoken",
  "bcrypt",
  "bcryptjs",
  "yargs",
  "minimist",
  "semver",
  "debug",
  "uuid",
  "dayjs",
  "moment",
  "got",
  "undici",
  "fastify",
  "koa",
  "hono",
  "tailwindcss",
  "postcss",
  "esbuild",
  "rollup",
  "vitest",
  "jest",
  "mocha",
  "playwright",
  "puppeteer",
  "cheerio",
  "sharp",
  "multer",
  "cors",
  "helmet",
  "socket.io",
  "ws",
  "ioredis",
  "pg",
  "mysql2",
  "redis",
  "stripe",
  "firebase",
  "supabase",
  "nodemailer",
  "graphql",
  "apollo-server",
  "trpc",
  "drizzle-orm"
]);

export function parsePackageSpec(spec) {
  const trimmed = String(spec || "").trim();
  if (!trimmed) {
    throw new Error("Package specifier cannot be empty");
  }

  if (trimmed.startsWith("@")) {
    const slashIdx = trimmed.indexOf("/");
    if (slashIdx === -1) {
      throw new Error(`Invalid scoped package specifier: ${trimmed}`);
    }
    const atIdx = trimmed.indexOf("@", slashIdx + 1);
    if (atIdx === -1) {
      return { name: trimmed, versionRange: "latest" };
    }
    return {
      name: trimmed.slice(0, atIdx),
      versionRange: trimmed.slice(atIdx + 1) || "latest"
    };
  }

  const atIdx = trimmed.indexOf("@");
  if (atIdx === -1) {
    return { name: trimmed, versionRange: "latest" };
  }
  return {
    name: trimmed.slice(0, atIdx),
    versionRange: trimmed.slice(atIdx + 1) || "latest"
  };
}

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));

  for (let i = 0; i <= m; i += 1) {
    dp[i][0] = i;
  }
  for (let j = 0; j <= n; j += 1) {
    dp[0][j] = j;
  }

  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }

  return dp[m][n];
}

function findTyposquatMatch(pkgName) {
  const baseName = pkgName.startsWith("@") ? pkgName.split("/")[1] || pkgName : pkgName;
  const normalized = baseName.toLowerCase();

  for (const popular of POPULAR_PACKAGES) {
    if (normalized === popular) {
      return null;
    }
    const dist = levenshtein(normalized, popular);
    const maxAllowed = popular.length <= 4 ? 1 : 2;
    if (dist > 0 && dist <= maxAllowed) {
      return { target: popular, distance: dist };
    }
  }

  return null;
}

function resolveTargetVersion(metadata, versionRange) {
  const distTags = metadata["dist-tags"] || {};
  const versions = metadata.versions || {};

  if (!versionRange || versionRange === "latest") {
    return distTags.latest || Object.keys(versions).at(-1) || "0.0.0";
  }

  if (distTags[versionRange]) {
    return distTags[versionRange];
  }

  if (versions[versionRange]) {
    return versionRange;
  }

  const stripped = versionRange.replace(/^[~^=v]+/, "");
  if (versions[stripped]) {
    return stripped;
  }

  return distTags.latest || Object.keys(versions).at(-1) || stripped;
}

function extractRepositoryUrl(versionMeta, rootMeta) {
  const raw = versionMeta?.repository || rootMeta?.repository;
  if (!raw) {
    return null;
  }
  const url = typeof raw === "string" ? raw : raw.url;
  if (typeof url !== "string" || !url.trim()) {
    return null;
  }
  return url
    .trim()
    .replace(/^git\+/, "")
    .replace(/^git:\/\//, "https://")
    .replace(/^ssh:\/\/git@github\.com\//, "https://github.com/")
    .replace(/^git@github\.com:/, "https://github.com/")
    .replace(/\.git$/, "");
}

function checkRepositoryMismatch(pkgName, repoUrl) {
  if (!repoUrl) {
    return { mismatched: false, reason: null };
  }

  let parsed;
  try {
    parsed = new URL(repoUrl);
  } catch {
    return { mismatched: true, reason: `Malformed repository URL: ${repoUrl}` };
  }

  if (parsed.hostname !== "github.com" && parsed.hostname !== "www.github.com") {
    return { mismatched: false, reason: null };
  }

  const parts = parsed.pathname.split("/").filter(Boolean);
  if (parts.length < 2) {
    return { mismatched: true, reason: `Incomplete GitHub repository path: ${repoUrl}` };
  }

  const repoOwner = parts[0].toLowerCase();
  const repoName = parts[1].toLowerCase();
  const scope = pkgName.startsWith("@") ? pkgName.slice(1).split("/")[0].toLowerCase() : null;
  const unscoped = (pkgName.startsWith("@") ? pkgName.split("/")[1] : pkgName).toLowerCase();

  const cleanUnscoped = unscoped.replace(/[-_.]/g, "");
  const cleanRepo = repoName.replace(/[-_.]/g, "");
  const cleanOwner = repoOwner.replace(/[-_.]/g, "");

  if (
    cleanRepo.includes(cleanUnscoped) ||
    cleanUnscoped.includes(cleanRepo) ||
    (scope && (cleanOwner.includes(scope.replace(/[-_.]/g, "")) || cleanRepo.includes(scope.replace(/[-_.]/g, ""))))
  ) {
    return { mismatched: false, reason: null };
  }

  return {
    mismatched: true,
    reason: `GitHub repository "${repoOwner}/${repoName}" does not match package name "${pkgName}"`
  };
}

function detectMaintainerHandoff(metadata, targetVersion, nowMs) {
  const timeMap = metadata.time || {};
  const versions = metadata.versions || {};
  const versionList = Object.keys(versions).filter((v) => timeMap[v]);

  if (versionList.length < 2) {
    return null;
  }

  versionList.sort((a, b) => Date.parse(timeMap[a]) - Date.parse(timeMap[b]));
  const currentMeta = versions[targetVersion];
  const currentPublisher = currentMeta?._npmUser?.name || null;
  const publishTime = Date.parse(timeMap[targetVersion] || "");

  if (!currentPublisher || !Number.isFinite(publishTime)) {
    return null;
  }

  const priorPublishers = new Set();
  for (const ver of versionList) {
    if (ver === targetVersion) {
      break;
    }
    const pub = versions[ver]?._npmUser?.name;
    if (pub) {
      priorPublishers.add(pub);
    }
  }

  if (priorPublishers.size === 0 || priorPublishers.has(currentPublisher)) {
    return null;
  }

  const daysSincePublish = (nowMs - publishTime) / (1000 * 60 * 60 * 24);
  if (daysSincePublish <= 30) {
    return {
      currentPublisher,
      priorPublishers: [...priorPublishers],
      daysSincePublish: Math.max(0, Math.round(daysSincePublish * 10) / 10)
    };
  }

  return null;
}

export async function analyzeRegistry(spec, options = {}) {
  const config = mergeConfig(options.config);
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const registryUrl = (options.registryUrl || DEFAULT_REGISTRY_URL).replace(/\/+$/, "");
  const downloadsUrl = (options.downloadsUrl || DEFAULT_DOWNLOADS_URL).replace(/\/+$/, "");
  const timeoutMs = options.timeoutMs ?? 10000;
  const nowMs = (options.now || new Date()).getTime();

  const { name, versionRange } = parsePackageSpec(spec);
  const encodedName = encodeURIComponent(name);

  const signal = typeof AbortSignal.timeout === "function" ? AbortSignal.timeout(timeoutMs) : undefined;

  const [metaRes, dlRes] = await Promise.all([
    fetchImpl(`${registryUrl}/${encodedName}`, {
      headers: { Accept: "application/json" },
      signal
    }),
    fetchImpl(`${downloadsUrl}/${encodedName}`, {
      headers: { Accept: "application/json" },
      signal
    }).catch(() => null)
  ]);

  if (!metaRes.ok) {
    throw new Error(`Registry lookup failed for "${name}" with HTTP ${metaRes.status}`);
  }

  const metadata = await metaRes.json();
  let weeklyDownloads = null;
  if (dlRes && dlRes.ok) {
    try {
      const dlJson = await dlRes.json();
      if (typeof dlJson.downloads === "number") {
        weeklyDownloads = dlJson.downloads;
      }
    } catch {
      weeklyDownloads = null;
    }
  }

  const version = resolveTargetVersion(metadata, versionRange);
  const versionMeta = metadata.versions?.[version] || {};
  const tarballUrl = versionMeta.dist?.tarball || null;
  const integrity = versionMeta.dist?.integrity || null;
  const createdAt = metadata.time?.created || metadata.time?.[version] || null;
  const ageDays =
    createdAt && Number.isFinite(Date.parse(createdAt))
      ? Math.max(0, Math.round(((nowMs - Date.parse(createdAt)) / (1000 * 60 * 60 * 24)) * 10) / 10)
      : null;

  const maintainers = Array.isArray(metadata.maintainers)
    ? metadata.maintainers.map((m) => (typeof m === "string" ? m : m?.name)).filter(Boolean)
    : [];

  const repositoryUrl = extractRepositoryUrl(versionMeta, metadata);
  const findings = [];

  const isTrusted = config.trustedPackages.includes(name);
  if (!isTrusted) {
    const typosquat = findTyposquatMatch(name);
    if (typosquat && (ageDays === null || ageDays < 90 || (weeklyDownloads !== null && weeklyDownloads < 5000))) {
      findings.push({
        code: "TYPOSQUAT_SUSPECT",
        severity: "critical",
        category: "forensics",
        message: `Package "${name}" closely resembles popular package "${typosquat.target}" (edit distance ${typosquat.distance})`,
        detail: `target=${typosquat.target}`
      });
    }

    if (ageDays !== null && ageDays < config.minAgeDays) {
      const isUltraNew = ageDays < 1 && (weeklyDownloads === null || weeklyDownloads < config.minWeeklyDownloads);
      findings.push({
        code: "NEW_PACKAGE",
        severity: isUltraNew ? "critical" : "high",
        category: "forensics",
        message: `Brand-new package published ${ageDays} days ago (minimum safe age: ${config.minAgeDays} days)`,
        detail: `createdAt=${createdAt}`
      });
    }

    if (weeklyDownloads !== null && weeklyDownloads < config.minWeeklyDownloads) {
      const severity = ageDays !== null && ageDays < 30 ? "high" : "medium";
      findings.push({
        code: "LOW_DOWNLOADS",
        severity,
        category: "forensics",
        message: `Near-zero weekly downloads (${weeklyDownloads} in last 7 days; threshold: ${config.minWeeklyDownloads})`,
        detail: `weeklyDownloads=${weeklyDownloads}`
      });
    }

    const handoff = detectMaintainerHandoff(metadata, version, nowMs);
    if (handoff) {
      findings.push({
        code: "MAINTAINER_HANDOFF",
        severity: "high",
        category: "forensics",
        message: `Sudden publisher handoff: "${handoff.currentPublisher}" published v${version} ${handoff.daysSincePublish} days ago (previously: ${handoff.priorPublishers.join(", ")})`,
        detail: `publisher=${handoff.currentPublisher}`
      });
    }

    const repoCheck = checkRepositoryMismatch(name, repositoryUrl);
    if (repoCheck.mismatched) {
      findings.push({
        code: "MISMATCHED_REPOSITORY",
        severity: "medium",
        category: "forensics",
        message: repoCheck.reason,
        detail: repositoryUrl || undefined
      });
    } else if (!repositoryUrl && (ageDays === null || ageDays < 30)) {
      findings.push({
        code: "MISSING_REPOSITORY",
        severity: "medium",
        category: "forensics",
        message: `No source repository URL declared for recent package "${name}"`
      });
    }

    const versionCount = Object.keys(metadata.versions || {}).length;
    if (versionCount === 1 && ageDays !== null && ageDays < 14) {
      findings.push({
        code: "SINGLE_VERSION_NEW",
        severity: "medium",
        category: "forensics",
        message: `Package has only 1 published version (v${version}) and is ${ageDays} days old`
      });
    }
  }

  return {
    name,
    version,
    tarballUrl,
    integrity,
    createdAt,
    ageDays,
    weeklyDownloads,
    maintainers,
    repositoryUrl,
    findings
  };
}
