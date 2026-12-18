export type PortProtocol = 'tcp' | 'udp';

export type ProtocolFilter = 'all' | 'tcp' | 'udp';

export type KillSignalMode = 'auto' | 'SIGTERM' | 'SIGKILL';

export interface PortEntry {
  /** Stable unique identifier for React rendering and selection */
  id: string;
  port: number;
  protocol: PortProtocol;
  state: string;
  /** Bound local IP addresses (e.g., ["0.0.0.0", "[::]"] or ["127.0.0.1"]) */
  addresses: string[];
  /** Human-friendly exposure classification */
  exposure: 'loopback' | 'all-interfaces' | 'lan';
  pid: number | null;
  ppid: number | null;
  user: string | null;
  processName: string | null;
  /** Friendly derived display label (e.g., "next-server (my-app)" or "postgres") */
  appLabel: string;
  command: string | null;
  cwd: string | null;
  /** Process uptime in seconds */
  uptimeSeconds: number | null;
  /** Resident set size memory in bytes */
  memoryBytes: number | null;
  cpuPercent: number | null;
  /** True if this process belongs to the running Port Monitor app itself */
  isSelf: boolean;
  /** True if the server process appears killable by the current user */
  killable: boolean;
  /** Reason a port cannot be killed from the UI, if applicable */
  unremovableReason: string | null;
}

export interface PortsSnapshot {
  entries: PortEntry[];
  collectedAt: string;
  hostname: string;
  platform: string;
  currentUser: string;
  currentPid: number;
  inspector: 'ss' | 'lsof';
  counts: {
    total: number;
    tcp: number;
    udp: number;
    killable: number;
    protected: number;
  };
}

export interface KillTargetInput {
  pid: number;
  port?: number;
}

export interface KillRequestBody {
  pid?: number;
  pids?: number[];
  ports?: number[];
  targets?: KillTargetInput[];
  protocol?: ProtocolFilter;
  mode?: KillSignalMode;
}

export interface KillAttemptResult {
  pid: number | null;
  port?: number;
  processName: string | null;
  ok: boolean;
  status:
    | 'killed'
    | 'already_exited'
    | 'permission_denied'
    | 'protected_self'
    | 'invalid_pid'
    | 'timeout'
    | 'not_found'
    | 'error';
  signalUsed: 'SIGTERM' | 'SIGKILL' | null;
  message: string;
}

export interface KillResponseBody {
  ok: boolean;
  killedCount: number;
  failedCount: number;
  results: KillAttemptResult[];
  snapshot?: PortsSnapshot;
}
