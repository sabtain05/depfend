import { fileURLToPath } from "node:url";

const OWN_ROOT = (() => {
  try {
    const selfPath = fileURLToPath(new URL(".", import.meta.url)).replace(/\\/g, "/");
    return selfPath.replace(/\/+$/, "");
  } catch {
    return "";
  }
})();

function normalizeFramePath(rawPath) {
  let cleaned = rawPath.trim();
  if (cleaned.startsWith("file://")) {
    try {
      cleaned = fileURLToPath(cleaned);
    } catch {
      cleaned = cleaned.replace(/^file:\/\//, "");
    }
  }
  return cleaned.replace(/\\/g, "/");
}

function extractPackageFromNodeModules(normalizedPath) {
  const marker = "/node_modules/";
  const lastIdx = normalizedPath.lastIndexOf(marker);
  if (lastIdx === -1) {
    return null;
  }

  const after = normalizedPath.slice(lastIdx + marker.length);
  if (!after || after.startsWith(".bin/")) {
    return null;
  }

  const parts = after.split("/").filter(Boolean);
  if (parts.length === 0) {
    return null;
  }

  if (parts[0] === ".pnpm") {
    const innerIdx = after.indexOf("/node_modules/");
    if (innerIdx !== -1) {
      const innerParts = after.slice(innerIdx + "/node_modules/".length).split("/").filter(Boolean);
      if (innerParts[0]?.startsWith("@") && innerParts.length >= 2) {
        return `${innerParts[0]}/${innerParts[1]}`;
      }
      return innerParts[0] || null;
    }
    return null;
  }

  if (parts[0].startsWith("@")) {
    if (parts.length < 2) {
      return null;
    }
    return `${parts[0]}/${parts[1]}`;
  }

  return parts[0];
}

function parseFrameLocation(line) {
  const trimmed = line.trim();
  if (!trimmed.startsWith("at ")) {
    return null;
  }

  let loc = trimmed.slice(3);
  const parenStart = loc.lastIndexOf("(");
  const parenEnd = loc.lastIndexOf(")");
  if (parenStart !== -1 && parenEnd > parenStart) {
    loc = loc.slice(parenStart + 1, parenEnd);
  }

  if (loc.startsWith("node:") || loc === "<anonymous>" || loc.startsWith("eval ")) {
    return null;
  }

  const match = loc.match(/^(.*?):(\d+):(\d+)$/);
  if (match) {
    return {
      filePath: normalizeFramePath(match[1]),
      line: Number(match[2]),
      column: Number(match[3])
    };
  }

  return {
    filePath: normalizeFramePath(loc),
    line: null,
    column: null
  };
}

export function findNodeModulesCaller(stackInput) {
  const stack = typeof stackInput === "string" ? stackInput : new Error().stack || "";
  const lines = stack.split("\n").slice(1);
  const relevantLines = [];

  for (const line of lines) {
    const parsed = parseFrameLocation(line);
    if (!parsed) {
      continue;
    }

    if (OWN_ROOT && parsed.filePath.startsWith(`${OWN_ROOT}/`)) {
      continue;
    }

    relevantLines.push(line.trim());

    const packageName = extractPackageFromNodeModules(parsed.filePath);
    if (packageName && packageName !== "depfend") {
      return {
        packageName,
        filePath: parsed.filePath,
        line: parsed.line,
        column: parsed.column,
        stackTrace: relevantLines.slice(0, 8).join("\n")
      };
    }
  }

  return null;
}
