import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import dns from "node:dns";
import net from "node:net";
import os from "node:os";
import childProcess from "node:child_process";
import { isSensitivePath, loadConfig, mergeConfig, normalizePosix } from "./config.js";
import { findNodeModulesCaller } from "./stack.js";

const SUSPICIOUS_NETWORK_HOSTS = [
  /(^|\.)discord\.com$/i,
  /(^|\.)discordapp\.com$/i,
  /^api\.telegram\.org$/i,
  /(^|\.)pastebin\.com$/i,
  /(^|\.)webhook\.site$/i,
  /(^|\.)pipedream\.net$/i,
  /(^|\.)oastify\.com$/i,
  /(^|\.)interact\.sh$/i,
  /^\d{1,3}(?:\.\d{1,3}){3}$/
];

const FS_SYNC_METHODS = [
  "readFileSync",
  "openSync",
  "readdirSync",
  "statSync",
  "lstatSync",
  "accessSync",
  "copyFileSync",
  "realpathSync"
];

const FS_ASYNC_METHODS = [
  "readFile",
  "open",
  "createReadStream",
  "readdir",
  "stat",
  "lstat",
  "access",
  "copyFile",
  "realpath",
  "watch"
];

const FS_PROMISE_METHODS = [
  "readFile",
  "open",
  "readdir",
  "stat",
  "lstat",
  "access",
  "copyFile",
  "realpath"
];

const CHILD_PROCESS_METHODS = [
  "exec",
  "execSync",
  "spawn",
  "spawnSync",
  "execFile",
  "execFileSync",
  "fork"
];

const DNS_METHODS = [
  "lookup",
  "resolve",
  "resolve4",
  "resolve6",
  "resolveTxt"
];

export class DepfendSecurityError extends Error {
  constructor(packageName, action, target, offendingStack) {
    super(
      `[depfend] Blocked third-party package "${packageName}" from ${action} on "${target}". Allowlist it in depfend.json if intentional.`
    );
    this.name = "DepfendSecurityError";
    this.code = "ERR_DEPFEND_BLOCKED";
    this.packageName = packageName;
    this.action = action;
    this.target = target;
    this.offendingStack = offendingStack;
  }
}

function coercePathArg(arg) {
  if (typeof arg === "string") {
    return arg;
  }
  if (Buffer.isBuffer(arg)) {
    return arg.toString("utf8");
  }
  if (arg instanceof URL) {
    return arg.href;
  }
  return null;
}

function extractHostFromUrlOrOptions(firstArg, secondArg) {
  const candidate = firstArg;
  if (typeof candidate === "string") {
    try {
      const u = new URL(candidate);
      return { host: u.hostname, target: u.href };
    } catch {
      return { host: candidate, target: candidate };
    }
  }
  if (candidate instanceof URL) {
    return { host: candidate.hostname, target: candidate.href };
  }
  if (candidate && typeof candidate === "object") {
    if (typeof candidate.url === "string") {
      try {
        const u = new URL(candidate.url);
        return { host: u.hostname, target: u.href };
      } catch {
        return { host: candidate.url, target: candidate.url };
      }
    }
    const host = candidate.hostname || candidate.host || (secondArg && (secondArg.hostname || secondArg.host)) || "unknown";
    const port = candidate.port ? `:${candidate.port}` : "";
    const reqPath = candidate.path || "";
    return { host: String(host).split(":")[0], target: `${host}${port}${reqPath}` };
  }
  return { host: "unknown", target: "unknown" };
}

function isFsAllowed(allowlist, packageName, targetPath) {
  const rule = allowlist[packageName];
  if (!rule || !rule.fs) {
    return false;
  }
  if (rule.fs === true) {
    return true;
  }
  if (Array.isArray(rule.fs)) {
    const normalized = normalizePosix(targetPath).toLowerCase();
    return rule.fs.some((allowed) => normalized.includes(normalizePosix(allowed).toLowerCase()));
  }
  return false;
}

function isNetworkAllowed(allowlist, packageName, host) {
  const rule = allowlist[packageName];
  if (!rule || !rule.network) {
    return false;
  }
  if (rule.network === true) {
    return true;
  }
  if (Array.isArray(rule.network)) {
    const lowerHost = String(host).toLowerCase();
    return rule.network.some((allowed) => {
      const clean = String(allowed).toLowerCase();
      return lowerHost === clean || lowerHost.endsWith(`.${clean}`);
    });
  }
  return false;
}

function isChildProcessAllowed(allowlist, packageName) {
  const rule = allowlist[packageName];
  return Boolean(rule && rule.childProcess === true);
}

function isSuspiciousHost(host) {
  if (!host || host === "localhost" || host === "127.0.0.1" || host === "::1") {
    return false;
  }
  return SUSPICIOUS_NETWORK_HOSTS.some((re) => re.test(host));
}

function formatAlert(event) {
  const tag = event.mode === "audit" ? "AUDIT" : "BLOCKED";
  return [
    `\n[depfend] ${tag} unauthorized ${event.action}`,
    `  Package : ${event.packageName}`,
    `  Target  : ${event.target}`,
    `  Fix     : Add "${event.packageName}" to depfend.json allowlist if trusted`,
    `  Stack   :\n    ${event.stackTrace.split("\n").join("\n    ")}\n`
  ].join("\n");
}

let activeHandle = null;

export function installShield(options = {}) {
  if (activeHandle && activeHandle.isActive()) {
    activeHandle.uninstall();
  }

  const cwd = options.cwd || process.cwd();
  const homeDir = os.homedir();
  const baseConfig = options.config
    ? mergeConfig({ ...loadConfig(cwd, options.configPath), ...options.config })
    : loadConfig(cwd, options.configPath);

  const blockedEvents = [];
  const restorers = [];
  let active = true;
  let internalDepth = 0;

  function enforce(caller, action, target) {
    const event = {
      timestamp: new Date().toISOString(),
      mode: baseConfig.mode,
      packageName: caller.packageName,
      action,
      target,
      stackTrace: caller.stackTrace
    };

    blockedEvents.push(event);

    if (typeof options.onBlock === "function") {
      options.onBlock(event);
    }

    if (!options.silent) {
      process.stderr.write(formatAlert(event));
    }

    if (baseConfig.mode !== "audit") {
      throw new DepfendSecurityError(caller.packageName, action, target, caller.stackTrace);
    }
  }

  function patchMethod(targetObj, key, wrapperFactory) {
    const original = targetObj[key];
    if (typeof original !== "function") {
      return;
    }
    const wrapped = wrapperFactory(original);
    try {
      targetObj[key] = wrapped;
      restorers.push(() => {
        targetObj[key] = original;
      });
    } catch {
      return;
    }
  }

  function invokeWithDepth(orig, ctx, args) {
    internalDepth += 1;
    try {
      return orig.apply(ctx, args);
    } finally {
      internalDepth -= 1;
    }
  }

  function guardFsCall(methodName, args) {
    if (internalDepth > 0) {
      return;
    }
    const targetPath = coercePathArg(args[0]);
    if (!targetPath) {
      return;
    }
    const caller = findNodeModulesCaller();
    if (!caller) {
      return;
    }
    if (!isSensitivePath(targetPath, cwd, homeDir, baseConfig.sensitivePaths)) {
      return;
    }
    if (isFsAllowed(baseConfig.allowlist, caller.packageName, targetPath)) {
      return;
    }
    enforce(caller, `fs.${methodName}`, targetPath);
  }

  for (const method of [...FS_SYNC_METHODS, ...FS_ASYNC_METHODS]) {
    patchMethod(fs, method, (orig) => function guardedFs(...args) {
      guardFsCall(method, args);
      return invokeWithDepth(orig, this, args);
    });
  }

  if (fs.promises) {
    for (const method of FS_PROMISE_METHODS) {
      patchMethod(fs.promises, method, (orig) => function guardedFsPromise(...args) {
        guardFsCall(`promises.${method}`, args);
        return invokeWithDepth(orig, this, args);
      });
    }
  }

  function guardNetworkCall(action, host, target) {
    if (internalDepth > 0) {
      return;
    }
    const caller = findNodeModulesCaller();
    if (!caller) {
      return;
    }
    const shouldBlock = baseConfig.blockNetworkFromNodeModules || isSuspiciousHost(host);
    if (!shouldBlock) {
      return;
    }
    if (isNetworkAllowed(baseConfig.allowlist, caller.packageName, host)) {
      return;
    }
    enforce(caller, action, target);
  }

  if (typeof globalThis.fetch === "function") {
    patchMethod(globalThis, "fetch", (orig) => function guardedFetch(...args) {
      const { host, target } = extractHostFromUrlOrOptions(args[0]);
      guardNetworkCall("fetch", host, target);
      return invokeWithDepth(orig, this, args);
    });
  }

  for (const [modName, modObj] of [["http", http], ["https", https]]) {
    for (const method of ["request", "get"]) {
      patchMethod(modObj, method, (orig) => function guardedHttp(...args) {
        const { host, target } = extractHostFromUrlOrOptions(args[0], args[1]);
        guardNetworkCall(`${modName}.${method}`, host, target);
        return invokeWithDepth(orig, this, args);
      });
    }
  }

  for (const method of DNS_METHODS) {
    patchMethod(dns, method, (orig) => function guardedDns(...args) {
      const host = typeof args[0] === "string" ? args[0] : "unknown";
      guardNetworkCall(`dns.${method}`, host, host);
      return invokeWithDepth(orig, this, args);
    });
  }

  for (const method of ["connect", "createConnection"]) {
    patchMethod(net, method, (orig) => function guardedNet(...args) {
      const { host, target } = extractHostFromUrlOrOptions(args[0], args[1]);
      guardNetworkCall(`net.${method}`, host, target);
      return invokeWithDepth(orig, this, args);
    });
  }

  for (const method of CHILD_PROCESS_METHODS) {
    patchMethod(childProcess, method, (orig) => function guardedChildProcess(...args) {
      if (internalDepth === 0) {
        const caller = findNodeModulesCaller();
        if (caller && baseConfig.blockChildProcessFromNodeModules) {
          if (!isChildProcessAllowed(baseConfig.allowlist, caller.packageName)) {
            const cmd = typeof args[0] === "string" ? args[0] : "unknown";
            enforce(caller, `child_process.${method}`, cmd);
          }
        }
      }
      return invokeWithDepth(orig, this, args);
    });
  }

  const handle = {
    uninstall() {
      if (!active) {
        return;
      }
      active = false;
      while (restorers.length > 0) {
        const restore = restorers.pop();
        restore();
      }
      if (activeHandle === handle) {
        activeHandle = null;
      }
    },
    getBlockedEvents() {
      return [...blockedEvents];
    },
    isActive() {
      return active;
    }
  };

  activeHandle = handle;
  return handle;
}
