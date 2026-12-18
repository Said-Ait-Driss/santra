import 'server-only';

import { execFile } from 'node:child_process';
import { readFile, readlink } from 'node:fs/promises';
import os from 'node:os';
import { promisify } from 'node:util';

import {
  buildPortEntries,
  parseLsofOutput,
  parsePsOutput,
  parseSsOutput,
  type ProcessDetails,
  type RawSocketBinding,
} from './linux-ports';
import type {
  KillAttemptResult,
  KillRequestBody,
  KillResponseBody,
  KillSignalMode,
  PortsSnapshot,
} from './types';

const execFileAsync = promisify(execFile);

const EXEC_ENV = {
  ...process.env,
  LC_ALL: 'C',
  LANG: 'C',
};

const NEXT_RUNTIME_ANCESTOR_RE = /(?:^|\/)(?:node|nodejs|next|next-server|pnpm|npm|yarn|bun)\b/i;

async function safeExecFile(
  file: string,
  args: string[],
  timeout = 4000,
): Promise<{ stdout: string; ok: boolean }> {
  try {
    const { stdout } = await execFileAsync(file, args, {
      timeout,
      maxBuffer: 8 * 1024 * 1024,
      env: EXEC_ENV,
    });
    return { stdout, ok: true };
  } catch (err) {
    // `lsof` or `ps` may exit 1 with partial/empty stdout when no rows match.
    const maybeStdout =
      typeof err === 'object' &&
      err !== null &&
      'stdout' in err &&
      typeof (err as { stdout?: unknown }).stdout === 'string'
        ? (err as { stdout: string }).stdout
        : '';
    return { stdout: maybeStdout, ok: false };
  }
}

async function readProcCwd(pid: number): Promise<string | null> {
  try {
    return await readlink(`/proc/${pid}/cwd`);
  } catch {
    return null;
  }
}

async function readProcComm(pid: number): Promise<string | null> {
  try {
    const raw = await readFile(`/proc/${pid}/comm`, 'utf8');
    return raw.trim() || null;
  } catch {
    return null;
  }
}

async function collectRawBindings(): Promise<{
  bindings: RawSocketBinding[];
  inspector: 'ss' | 'lsof';
  lsofUsersByPid: Map<number, string>;
}> {
  if (process.platform === 'linux') {
    const [tcpRes, udpRes] = await Promise.all([
      safeExecFile('ss', ['-H', '-l', '-n', '-t', '-p']),
      safeExecFile('ss', ['-H', '-l', '-n', '-u', '-p']),
    ]);

    if (tcpRes.ok || udpRes.ok) {
      const bindings = [
        ...(tcpRes.ok ? parseSsOutput(tcpRes.stdout, 'tcp') : []),
        ...(udpRes.ok ? parseSsOutput(udpRes.stdout, 'udp') : []),
      ];
      return {
        bindings,
        inspector: 'ss',
        lsofUsersByPid: new Map(),
      };
    }
  }

  // Fallback for macOS / Linux environments without `ss`.
  const [tcpLsof, udpLsof] = await Promise.all([
    safeExecFile('lsof', ['-nP', '-iTCP', '-sTCP:LISTEN', '-F', 'pcLPn']),
    safeExecFile('lsof', ['-nP', '-iUDP', '-F', 'pcLPn']),
  ]);

  const parsedTcp = parseLsofOutput(tcpLsof.stdout, 'tcp');
  const parsedUdp = parseLsofOutput(udpLsof.stdout, 'udp');
  const usersByPid = new Map<number, string>([
    ...parsedTcp.usersByPid,
    ...parsedUdp.usersByPid,
  ]);

  return {
    bindings: [...parsedTcp.bindings, ...parsedUdp.bindings],
    inspector: 'lsof',
    lsofUsersByPid: usersByPid,
  };
}

async function enrichProcesses(
  pids: number[],
  lsofUsersByPid: Map<number, string>,
): Promise<Map<number, ProcessDetails>> {
  if (pids.length === 0) {
    return new Map();
  }

  const pidList = pids.join(',');
  const psRes = await safeExecFile('ps', [
    '-p',
    pidList,
    '-o',
    'pid=,ppid=,etimes=,rss=,pcpu=,user:64=,args=',
  ]);

  const processMap = parsePsOutput(psRes.stdout);

  await Promise.all(
    pids.map(async (pid) => {
      const existing = processMap.get(pid);
      const [cwd, comm] =
        process.platform === 'linux'
          ? await Promise.all([readProcCwd(pid), readProcComm(pid)])
          : [null, null];

      if (existing) {
        existing.cwd = cwd;
        existing.comm = comm;
        if (!existing.user && lsofUsersByPid.has(pid)) {
          existing.user = lsofUsersByPid.get(pid)!;
        }
      } else {
        processMap.set(pid, {
          pid,
          ppid: 0,
          user: lsofUsersByPid.get(pid) ?? '',
          uptimeSeconds: 0,
          memoryBytes: 0,
          cpuPercent: 0,
          command: '',
          comm,
          cwd,
        });
      }
    }),
  );

  return processMap;
}

/**
 * Walks up the Next.js / Node process ancestor chain (without crossing into user shells)
 * so this Port Monitor server cannot kill itself from the UI.
 */
export async function getSelfProtectedPids(): Promise<Set<number>> {
  const protectedPids = new Set<number>([process.pid]);
  const initialParent = process.ppid;

  const chainToInspect: number[] = [];
  if (initialParent > 1) {
    chainToInspect.push(initialParent);
  }

  // Inspect up to 4 ancestor hops using `ps` so `next dev` parent wrappers are also protected.
  let cursor = initialParent;
  for (let depth = 0; depth < 4 && cursor > 1; depth++) {
    const res = await safeExecFile('ps', [
      '-p',
      String(cursor),
      '-o',
      'pid=,ppid=,comm=,args=',
    ]);
    const line = res.stdout.trim();
    if (!line) break;

    const match = /^\s*(\d+)\s+(\d+)\s+(\S+)\s*(.*)$/.exec(line);
    if (!match) break;

    const pid = Number(match[1]);
    const ppid = Number(match[2]);
    const comm = match[3];
    const args = match[4];

    if (
      NEXT_RUNTIME_ANCESTOR_RE.test(comm) ||
      args.includes('next') ||
      comm.startsWith('next')
    ) {
      protectedPids.add(pid);
      cursor = ppid;
    } else {
      break;
    }
  }

  return protectedPids;
}

export async function listOpenPorts(): Promise<PortsSnapshot> {
  const [{ bindings, inspector, lsofUsersByPid }, selfPids] = await Promise.all([
    collectRawBindings(),
    getSelfProtectedPids(),
  ]);

  const pids = Array.from(
    new Set(
      bindings
        .map((binding) => binding.pid)
        .filter((pid): pid is number => pid !== null && pid > 0),
    ),
  );

  const processMap = await enrichProcesses(pids, lsofUsersByPid);
  const currentUser = os.userInfo().username;
  const isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : false;

  const entries = buildPortEntries({
    bindings,
    processMap,
    selfPids,
    currentUser,
    isRoot,
  });

  const tcp = entries.filter((e) => e.protocol === 'tcp').length;
  const udp = entries.filter((e) => e.protocol === 'udp').length;
  const killable = entries.filter((e) => e.killable).length;

  return {
    entries,
    collectedAt: new Date().toISOString(),
    hostname: os.hostname(),
    platform: `${os.platform()} ${os.release()}`,
    currentUser,
    currentPid: process.pid,
    inspector,
    counts: {
      total: entries.length,
      tcp,
      udp,
      killable,
      protected: entries.length - killable,
    },
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code =
      typeof err === 'object' && err !== null && 'code' in err
        ? (err as { code?: string }).code
        : undefined;
    // EPERM means process exists, we just can't signal it.
    return code === 'EPERM';
  }
}

async function waitForPidExit(pid: number, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!isPidAlive(pid)) {
      return true;
    }
    await sleep(50);
  }
  return !isPidAlive(pid);
}

async function terminateSinglePid(
  pid: number,
  port: number | undefined,
  processName: string | null,
  mode: KillSignalMode,
  selfPids: Set<number>,
): Promise<KillAttemptResult> {
  // Never allow pid <= 1; POSIX kill(0/-1) targets process groups or all processes.
  if (!Number.isInteger(pid) || pid <= 1) {
    return {
      pid,
      port,
      processName,
      ok: false,
      status: 'invalid_pid',
      signalUsed: null,
      message: `Invalid PID (${pid}).`,
    };
  }

  if (selfPids.has(pid)) {
    return {
      pid,
      port,
      processName,
      ok: false,
      status: 'protected_self',
      signalUsed: null,
      message: 'Protected: cannot terminate this Port Monitor server.',
    };
  }

  if (!isPidAlive(pid)) {
    return {
      pid,
      port,
      processName,
      ok: true,
      status: 'already_exited',
      signalUsed: null,
      message: `Process ${pid} had already exited.`,
    };
  }

  const initialSignal: 'SIGTERM' | 'SIGKILL' =
    mode === 'SIGKILL' ? 'SIGKILL' : 'SIGTERM';

  try {
    process.kill(pid, initialSignal);
  } catch (err) {
    const code =
      typeof err === 'object' && err !== null && 'code' in err
        ? (err as { code?: string }).code
        : undefined;
    if (code === 'ESRCH') {
      return {
        pid,
        port,
        processName,
        ok: true,
        status: 'already_exited',
        signalUsed: null,
        message: `Process ${pid} already exited.`,
      };
    }
    if (code === 'EPERM') {
      return {
        pid,
        port,
        processName,
        ok: false,
        status: 'permission_denied',
        signalUsed: null,
        message: `Permission denied when signaling PID ${pid}.`,
      };
    }
    return {
      pid,
      port,
      processName,
      ok: false,
      status: 'error',
      signalUsed: null,
      message: err instanceof Error ? err.message : `Failed to kill PID ${pid}.`,
    };
  }

  const exitedAfterFirst = await waitForPidExit(
    pid,
    initialSignal === 'SIGKILL' ? 600 : 700,
  );
  if (exitedAfterFirst) {
    return {
      pid,
      port,
      processName,
      ok: true,
      status: 'killed',
      signalUsed: initialSignal,
      message: `Terminated ${processName ?? `PID ${pid}`} (${initialSignal}).`,
    };
  }

  if (mode === 'auto') {
    try {
      process.kill(pid, 'SIGKILL');
    } catch (err) {
      const code =
        typeof err === 'object' && err !== null && 'code' in err
          ? (err as { code?: string }).code
          : undefined;
      if (code === 'ESRCH') {
        return {
          pid,
          port,
          processName,
          ok: true,
          status: 'killed',
          signalUsed: 'SIGTERM',
          message: `Terminated ${processName ?? `PID ${pid}`} (SIGTERM).`,
        };
      }
      return {
        pid,
        port,
        processName,
        ok: false,
        status: code === 'EPERM' ? 'permission_denied' : 'error',
        signalUsed: 'SIGTERM',
        message: `Failed to escalate to SIGKILL for PID ${pid}.`,
      };
    }

    const exitedAfterKill = await waitForPidExit(pid, 600);
    if (exitedAfterKill) {
      return {
        pid,
        port,
        processName,
        ok: true,
        status: 'killed',
        signalUsed: 'SIGKILL',
        message: `Force-killed ${processName ?? `PID ${pid}`} (escalated to SIGKILL).`,
      };
    }
  }

  return {
    pid,
    port,
    processName,
    ok: false,
    status: 'timeout',
    signalUsed: mode === 'auto' ? 'SIGKILL' : initialSignal,
    message: `Process ${pid} did not exit within timeout.`,
  };
}

export async function killProcesses(
  body: KillRequestBody,
): Promise<KillResponseBody> {
  const mode: KillSignalMode =
    body.mode === 'SIGTERM' || body.mode === 'SIGKILL' || body.mode === 'auto'
      ? body.mode
      : 'auto';

  const snapshot = await listOpenPorts();
  const selfPids = await getSelfProtectedPids();

  const targetByPid = new Map<
    number,
    { pid: number; port?: number; processName: string | null }
  >();

  if (typeof body.pid === 'number') {
    const entry = snapshot.entries.find((e) => e.pid === body.pid);
    targetByPid.set(body.pid, {
      pid: body.pid,
      port: entry?.port,
      processName: entry?.appLabel ?? entry?.processName ?? null,
    });
  }

  if (Array.isArray(body.pids)) {
    for (const pid of body.pids) {
      if (typeof pid !== 'number') continue;
      const entry = snapshot.entries.find((e) => e.pid === pid);
      targetByPid.set(pid, {
        pid,
        port: entry?.port,
        processName: entry?.appLabel ?? entry?.processName ?? null,
      });
    }
  }

  if (Array.isArray(body.targets)) {
    for (const target of body.targets) {
      if (!target || typeof target.pid !== 'number') continue;
      const entry = snapshot.entries.find(
        (e) =>
          e.pid === target.pid &&
          (target.port === undefined || e.port === target.port),
      );
      targetByPid.set(target.pid, {
        pid: target.pid,
        port: target.port ?? entry?.port,
        processName: entry?.appLabel ?? entry?.processName ?? null,
      });
    }
  }

  const unownedResults: KillAttemptResult[] = [];

  if (Array.isArray(body.ports) && body.ports.length > 0) {
    const requestedPorts = new Set(
      body.ports.filter(
        (p) => typeof p === 'number' && Number.isInteger(p) && p >= 1 && p <= 65535,
      ),
    );
    const protocolFilter = body.protocol ?? 'all';
    const matchingEntries = snapshot.entries.filter(
      (e) =>
        requestedPorts.has(e.port) &&
        (protocolFilter === 'all' || e.protocol === protocolFilter),
    );

    const matchedPorts = new Set<number>();

    for (const entry of matchingEntries) {
      matchedPorts.add(entry.port);
      if (entry.pid === null) {
        unownedResults.push({
          pid: null,
          port: entry.port,
          processName: null,
          ok: false,
          status: 'permission_denied',
          signalUsed: null,
          message: `Port ${entry.port} (${entry.protocol.toUpperCase()}) is owned by a system/root process (elevated privileges required).`,
        });
        continue;
      }
      if (!targetByPid.has(entry.pid)) {
        targetByPid.set(entry.pid, {
          pid: entry.pid,
          port: entry.port,
          processName: entry.appLabel ?? entry.processName ?? null,
        });
      }
    }

    for (const port of requestedPorts) {
      if (!matchedPorts.has(port)) {
        unownedResults.push({
          pid: null,
          port,
          processName: null,
          ok: false,
          status: 'not_found',
          signalUsed: null,
          message: `No listening process found on port ${port}.`,
        });
      }
    }
  }

  const targets = Array.from(targetByPid.values());
  const pidResults = await Promise.all(
    targets.map((target) =>
      terminateSinglePid(
        target.pid,
        target.port,
        target.processName,
        mode,
        selfPids,
      ),
    ),
  );

  const results = [...pidResults, ...unownedResults];
  const killedCount = results.filter((r) => r.ok).length;
  const failedCount = results.length - killedCount;

  // Give the kernel a brief moment to release sockets before re-inspecting.
  if (killedCount > 0) {
    await sleep(80);
  }
  const snapshotAfter = await listOpenPorts();

  return {
    ok: failedCount === 0 && results.length > 0,
    killedCount,
    failedCount,
    results,
    snapshot: snapshotAfter,
  };
}
