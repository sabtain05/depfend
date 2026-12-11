import { SEVERITY_RANK } from "./config.js";

const WEIGHTS = Object.freeze({
  critical: 45,
  high: 25,
  medium: 12,
  low: 5
});

export function computeMaxSeverity(findings) {
  let max = "none";
  for (const finding of findings) {
    if ((SEVERITY_RANK[finding.severity] || 0) > (SEVERITY_RANK[max] || 0)) {
      max = finding.severity;
    }
  }
  return max;
}

export function computeRiskScore(findings) {
  let total = 0;
  for (const finding of findings) {
    total += WEIGHTS[finding.severity] || 0;
  }
  return Math.min(100, total);
}

export function shouldBlock(findings, failOn = "high") {
  const threshold = SEVERITY_RANK[failOn] || SEVERITY_RANK.high;
  return findings.some((f) => (SEVERITY_RANK[f.severity] || 0) >= threshold);
}

function useColors() {
  if (process.env.NO_COLOR) {
    return false;
  }
  return Boolean(process.stdout && process.stdout.isTTY);
}

function colorize(text, code, enabled) {
  if (!enabled) {
    return text;
  }
  return `\x1b[${code}m${text}\x1b[0m`;
}

function formatSeverityBadge(severity, colors) {
  const label = severity.toUpperCase().padEnd(8);
  if (severity === "critical") {
    return colorize(label, "1;31", colors);
  }
  if (severity === "high") {
    return colorize(label, "31", colors);
  }
  if (severity === "medium") {
    return colorize(label, "33", colors);
  }
  return colorize(label, "36", colors);
}

export function formatEvaluationReport(evaluations, options = {}) {
  const colors = options.colors ?? useColors();
  const lines = [];

  for (const ev of evaluations) {
    const status = ev.blocked
      ? colorize("BLOCK", "1;31", colors)
      : ev.findings.length > 0
        ? colorize("WARN", "1;33", colors)
        : colorize("PASS", "1;32", colors);

    const ageStr = ev.forensics.ageDays !== null ? `${ev.forensics.ageDays}d old` : "age unknown";
    const dlStr =
      ev.forensics.weeklyDownloads !== null
        ? `${ev.forensics.weeklyDownloads.toLocaleString("en-US")} dl/wk`
        : "dl unknown";
    const scannedStr = ev.scan ? `${ev.scan.scannedFiles} files scanned` : "tarball skipped";

    lines.push(`[${status}] ${ev.name}@${ev.version}  (risk ${ev.riskScore}/100 | ${ageStr} | ${dlStr} | ${scannedStr})`);

    for (const finding of ev.findings) {
      const badge = formatSeverityBadge(finding.severity, colors);
      const loc = finding.file ? ` (${finding.file})` : "";
      lines.push(`  ${badge} [${finding.code}] ${finding.message}${loc}`);
    }
  }

  const blockedCount = evaluations.filter((e) => e.blocked).length;
  const totalFindings = evaluations.reduce((sum, e) => sum + e.findings.length, 0);
  lines.push("");
  lines.push(
    `Scanned ${evaluations.length} package(s): ${totalFindings} finding(s), ${blockedCount} blocked.`
  );

  return lines.join("\n");
}
