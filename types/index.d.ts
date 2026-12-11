export type Severity = "critical" | "high" | "medium" | "low";

export type ShieldMode = "enforce" | "audit";

export interface PackageAllowlistRule {
  fs?: boolean | string[];
  network?: boolean | string[];
  childProcess?: boolean;
}

export interface DepfendConfig {
  mode: ShieldMode;
  minAgeDays: number;
  minWeeklyDownloads: number;
  failOn: Severity;
  blockNetworkFromNodeModules: boolean;
  blockChildProcessFromNodeModules: boolean;
  sensitivePaths: string[];
  trustedPackages: string[];
  allowlist: Record<string, PackageAllowlistRule>;
}

export interface Finding {
  code: string;
  severity: Severity;
  category: "forensics" | "lifecycle" | "static" | "exfiltration";
  message: string;
  file?: string;
  detail?: string;
}

export interface ForensicsReport {
  name: string;
  version: string;
  tarballUrl: string | null;
  integrity: string | null;
  createdAt: string | null;
  ageDays: number | null;
  weeklyDownloads: number | null;
  maintainers: string[];
  repositoryUrl: string | null;
  findings: Finding[];
}

export interface TarEntry {
  path: string;
  size: number;
  content: Buffer;
}

export interface ScanReport {
  scannedFiles: number;
  lifecycleScripts: Record<string, string>;
  findings: Finding[];
}

export interface PackageEvaluation {
  spec: string;
  name: string;
  version: string;
  riskScore: number;
  maxSeverity: Severity | "none";
  blocked: boolean;
  forensics: ForensicsReport;
  scan: ScanReport | null;
  findings: Finding[];
}

export interface CallerInfo {
  packageName: string;
  filePath: string;
  line: number | null;
  column: number | null;
  stackTrace: string;
}

export interface BlockedEvent {
  timestamp: string;
  mode: ShieldMode;
  packageName: string;
  action: string;
  target: string;
  stackTrace: string;
}

export interface ShieldHandle {
  uninstall: () => void;
  getBlockedEvents: () => BlockedEvent[];
  isActive: () => boolean;
}

export class DepfendSecurityError extends Error {
  readonly code: "ERR_DEPFEND_BLOCKED";
  readonly packageName: string;
  readonly action: string;
  readonly target: string;
  readonly offendingStack: string;
}

export const DEFAULT_CONFIG: DepfendConfig;

export function loadConfig(cwd?: string, configPath?: string): DepfendConfig;
export function createStarterConfig(): DepfendConfig;
export function isSensitivePath(
  targetPath: string,
  cwd?: string,
  homeDir?: string,
  extraPatterns?: string[]
): boolean;
export function parsePackageSpec(spec: string): { name: string; versionRange: string };
export function analyzeRegistry(
  spec: string,
  options?: {
    config?: Partial<DepfendConfig>;
    registryUrl?: string;
    downloadsUrl?: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
    now?: Date;
  }
): Promise<ForensicsReport>;
export function extractTgz(
  tgzBuffer: Buffer,
  options?: { maxFiles?: number; maxTotalBytes?: number }
): TarEntry[];
export function scanTarballBuffer(
  tgzBuffer: Buffer,
  options?: { maxFiles?: number; maxTotalBytes?: number; maxFileScanBytes?: number }
): ScanReport;
export function scanFiles(
  entries: TarEntry[],
  options?: { maxFileScanBytes?: number }
): ScanReport;
export function scanLocalPackageDir(
  dirPath: string,
  options?: { maxFileScanBytes?: number }
): ScanReport;
export function evaluatePackage(
  spec: string,
  options?: {
    config?: Partial<DepfendConfig>;
    registryUrl?: string;
    downloadsUrl?: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
    now?: Date;
  }
): Promise<PackageEvaluation>;
export function findNodeModulesCaller(stack?: string): CallerInfo | null;
export function installShield(options?: {
  config?: Partial<DepfendConfig>;
  cwd?: string;
  configPath?: string;
  onBlock?: (event: BlockedEvent) => void;
  silent?: boolean;
}): ShieldHandle;
export function runCli(
  argv?: string[],
  io?: {
    cwd?: string;
    stdout?: (text: string) => void;
    stderr?: (text: string) => void;
    fetchImpl?: typeof fetch;
    spawnImpl?: (...args: unknown[]) => { status: number | null; error?: Error };
  }
): Promise<number>;
