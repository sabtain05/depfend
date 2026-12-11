import { mergeConfig } from "./config.js";
import { analyzeRegistry } from "./forensics.js";
import { scanTarballBuffer } from "./scanner.js";
import { computeMaxSeverity, computeRiskScore, shouldBlock } from "./reporter.js";

export { DEFAULT_CONFIG, loadConfig, createStarterConfig, isSensitivePath } from "./config.js";
export { parsePackageSpec, analyzeRegistry } from "./forensics.js";
export { extractTgz } from "./tar.js";
export { scanTarballBuffer, scanFiles, scanLocalPackageDir } from "./scanner.js";
export { findNodeModulesCaller } from "./stack.js";
export { DepfendSecurityError, installShield } from "./shield.js";
export { formatEvaluationReport, computeRiskScore, computeMaxSeverity, shouldBlock } from "./reporter.js";
export { runCli } from "./cli.js";

export async function evaluatePackage(spec, options = {}) {
  const config = mergeConfig(options.config);
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 15000;

  const forensics = await analyzeRegistry(spec, {
    config,
    registryUrl: options.registryUrl,
    downloadsUrl: options.downloadsUrl,
    timeoutMs,
    fetchImpl,
    now: options.now
  });

  let scan = null;
  if (forensics.tarballUrl) {
    const signal = typeof AbortSignal.timeout === "function" ? AbortSignal.timeout(timeoutMs) : undefined;
    const tgzRes = await fetchImpl(forensics.tarballUrl, { signal });
    if (!tgzRes.ok) {
      throw new Error(`Tarball download failed for "${forensics.name}@${forensics.version}" with HTTP ${tgzRes.status}`);
    }
    const arrayBuf = await tgzRes.arrayBuffer();
    scan = scanTarballBuffer(Buffer.from(arrayBuf));
  }

  const findings = [...forensics.findings, ...(scan ? scan.findings : [])];
  const riskScore = computeRiskScore(findings);
  const maxSeverity = computeMaxSeverity(findings);
  const blocked = shouldBlock(findings, config.failOn);

  return {
    spec,
    name: forensics.name,
    version: forensics.version,
    riskScore,
    maxSeverity,
    blocked,
    forensics,
    scan,
    findings
  };
}
