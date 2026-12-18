import { deriveAppLabel } from './port-query';
import type { PortEntry, PortProtocol } from './types';

export interface RawSocketBinding {
  protocol: PortProtocol;
  state: string;
  address: string;
  port: number;
  pid: number | null;
  processName: string | null;
}

export interface ProcessDetails {
  pid: number;
  ppid: number;
  user: string;
  uptimeSeconds: number;
  memoryBytes: number;
  cpuPercent: number;
  command: string;
  comm?: string | null;
  cwd?: string | null;
}

const SS_LINE_RE = /^\s*(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/;
const SS_USER_TUPLE_RE = /\("([^"]*)",pid=(\d+)(?:,fd=\d+)?\)/g;
const PS_LINE_RE =
  /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+([\d.,]+)\s+(\S+)\s*(.*)$/;

export function splitAddressPort(
  endpoint: string,
): { address: string; port: number } | null {
  const lastColon = endpoint.lastIndexOf(':');
  if (lastColon === -1) {
    return null;
  }

  const rawAddress = endpoint.slice(0, lastColon);
  const rawPort = endpoint.slice(lastColon + 1);
  if (!/^\d{1,5}$/.test(rawPort)) {
    return null;
  }

  const port = Number(rawPort);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }

  const address = rawAddress || '*';
  return { address, port };
}

/**
 * Parses `ss -H -l -n -t -p` or `ss -H -l -n -u -p` output.
 */
export function parseSsOutput(
  stdout: string,
  defaultProtocol: PortProtocol,
): RawSocketBinding[] {
  const bindings: RawSocketBinding[] = [];
  const lines = stdout.split(/\r?\n/);

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    const match = SS_LINE_RE.exec(line);
    if (!match) continue;

    let protocol = defaultProtocol;
    let state = match[1];
    let localEndpoint = match[4];
    let processCol = match[6] ?? '';

    // Handle `ss` invocations that include Netid (tcp/udp) as the first column.
    if (state === 'tcp' || state === 'udp') {
      const shifted =
        /^\s*(tcp|udp)\s+(\S+)\s+\S+\s+\S+\s+(\S+)\s+\S+(?:\s+(.*))?$/.exec(
          line,
        );
      if (!shifted) continue;
      protocol = shifted[1] as PortProtocol;
      state = shifted[2];
      localEndpoint = shifted[3];
      processCol = shifted[4] ?? '';
    }

    const parsedEndpoint = splitAddressPort(localEndpoint);
    if (!parsedEndpoint) continue;

    const seenPids = new Set<number>();
    let foundProcess = false;

    SS_USER_TUPLE_RE.lastIndex = 0;
    let tupleMatch: RegExpExecArray | null;
    while ((tupleMatch = SS_USER_TUPLE_RE.exec(processCol)) !== null) {
      foundProcess = true;
      const processName = tupleMatch[1] || null;
      const pid = Number(tupleMatch[2]);
      if (!Number.isInteger(pid) || pid <= 0 || seenPids.has(pid)) {
        continue;
      }
      seenPids.add(pid);
      bindings.push({
        protocol,
        state,
        address: parsedEndpoint.address,
        port: parsedEndpoint.port,
        pid,
        processName,
      });
    }

    if (!foundProcess) {
      bindings.push({
        protocol,
        state,
        address: parsedEndpoint.address,
        port: parsedEndpoint.port,
        pid: null,
        processName: null,
      });
    }
  }

  return bindings;
}

/**
 * Parses `ps -p <pids> -o pid=,ppid=,etimes=,rss=,pcpu=,user:64=,args=` output.
 */
export function parsePsOutput(stdout: string): Map<number, ProcessDetails> {
  const map = new Map<number, ProcessDetails>();
  const lines = stdout.split(/\r?\n/);

  for (const line of lines) {
    if (!line.trim()) continue;
    const match = PS_LINE_RE.exec(line);
    if (!match) continue;

    const pid = Number(match[1]);
    const ppid = Number(match[2]);
    const uptimeSeconds = Number(match[3]);
    const rssKiB = Number(match[4]);
    const cpuPercent = Number(match[5].replace(',', '.'));
    const user = match[6];
    const command = match[7].trim();

    if (!Number.isInteger(pid) || pid <= 0) continue;

    map.set(pid, {
      pid,
      ppid: Number.isInteger(ppid) ? ppid : 0,
      user,
      uptimeSeconds: Number.isFinite(uptimeSeconds) ? uptimeSeconds : 0,
      memoryBytes: Number.isFinite(rssKiB) ? rssKiB * 1024 : 0,
      cpuPercent: Number.isFinite(cpuPercent) ? cpuPercent : 0,
      command,
    });
  }

  return map;
}

/**
 * Parses `lsof -nP -iTCP -sTCP:LISTEN -F pcLPn` / `lsof -nP -iUDP -F pcLPn` output.
 */
export function parseLsofOutput(
  stdout: string,
  defaultProtocol: PortProtocol,
): {
  bindings: RawSocketBinding[];
  usersByPid: Map<number, string>;
} {
  const bindings: RawSocketBinding[] = [];
  const usersByPid = new Map<number, string>();
  const seenSocketKeys = new Set<string>();

  let currentPid: number | null = null;
  let currentCommand: string | null = null;
  let currentProtocol: PortProtocol = defaultProtocol;

  for (const line of stdout.split(/\r?\n/)) {
    if (!line) continue;
    const tag = line[0];
    const value = line.slice(1);

    if (tag === 'p') {
      const pid = Number(value);
      currentPid = Number.isInteger(pid) && pid > 0 ? pid : null;
      currentCommand = null;
    } else if (tag === 'c') {
      currentCommand = value || null;
    } else if (tag === 'L' && currentPid !== null && value) {
      usersByPid.set(currentPid, value);
    } else if (tag === 'P') {
      const lower = value.toLowerCase();
      if (lower === 'tcp' || lower === 'udp') {
        currentProtocol = lower;
      }
    } else if (tag === 'n' && currentPid !== null) {
      // Ignore connected peer endpoints like "10.0.0.2:443->1.2.3.4:51234"
      if (value.includes('->')) continue;
      const endpoint = value.replace(/\s+\(LISTEN\)$/i, '').trim();
      const parsed = splitAddressPort(endpoint);
      if (!parsed) continue;

      const dedupKey = `${currentProtocol}:${parsed.port}:${parsed.address}:${currentPid}`;
      if (seenSocketKeys.has(dedupKey)) continue;
      seenSocketKeys.add(dedupKey);

      bindings.push({
        protocol: currentProtocol,
        state: currentProtocol === 'tcp' ? 'LISTEN' : 'UNCONN',
        address: parsed.address,
        port: parsed.port,
        pid: currentPid,
        processName: currentCommand,
      });
    }
  }

  return { bindings, usersByPid };
}

function normalizeBareAddress(address: string): string {
  const withoutBrackets = address.replace(/^\[|\]$/g, '');
  const withoutScope = withoutBrackets.split('%')[0] ?? withoutBrackets;
  return withoutScope.toLowerCase();
}

export function classifyExposure(
  addresses: string[],
): 'loopback' | 'all-interfaces' | 'lan' {
  const normalized = addresses.map(normalizeBareAddress);
  if (
    normalized.some(
      (addr) => addr === '0.0.0.0' || addr === '*' || addr === '::',
    )
  ) {
    return 'all-interfaces';
  }
  if (
    normalized.length > 0 &&
    normalized.every(
      (addr) =>
        addr.startsWith('127.') ||
        addr === '::1' ||
        addr === '::ffff:127.0.0.1',
    )
  ) {
    return 'loopback';
  }
  return 'lan';
}

function getUnownedAddressGroupKey(address: string): string {
  const norm = normalizeBareAddress(address);
  if (norm === '0.0.0.0' || norm === '*' || norm === '::') {
    return 'wildcard';
  }
  return address;
}

export interface BuildEntriesOptions {
  bindings: RawSocketBinding[];
  processMap: Map<number, ProcessDetails>;
  selfPids: Set<number>;
  currentUser: string;
  isRoot: boolean;
}

export function buildPortEntries({
  bindings,
  processMap,
  selfPids,
  currentUser,
  isRoot,
}: BuildEntriesOptions): PortEntry[] {
  const grouped = new Map<
    string,
    {
      protocol: PortProtocol;
      port: number;
      state: string;
      addresses: Set<string>;
      pid: number | null;
      processName: string | null;
    }
  >();

  for (const binding of bindings) {
    const ownerKey =
      binding.pid !== null
        ? `pid:${binding.pid}`
        : `unowned:${getUnownedAddressGroupKey(binding.address)}`;
    const groupKey = `${binding.protocol}:${binding.port}:${ownerKey}`;

    const existing = grouped.get(groupKey);
    if (existing) {
      existing.addresses.add(binding.address);
      if (!existing.processName && binding.processName) {
        existing.processName = binding.processName;
      }
    } else {
      grouped.set(groupKey, {
        protocol: binding.protocol,
        port: binding.port,
        state: binding.state,
        addresses: new Set([binding.address]),
        pid: binding.pid,
        processName: binding.processName,
      });
    }
  }

  const entries: PortEntry[] = [];

  for (const [id, item] of grouped.entries()) {
    const proc = item.pid !== null ? processMap.get(item.pid) : undefined;
    const addresses = Array.from(item.addresses).sort();
    const processName = proc?.comm?.trim() || item.processName || null;
    const command = proc?.command || null;
    const cwd = proc?.cwd ?? null;
    const user = proc?.user ?? null;

    const isSelf = item.pid !== null && selfPids.has(item.pid);

    let killable = true;
    let unremovableReason: string | null = null;

    if (item.pid === null) {
      killable = false;
      unremovableReason =
        'System or another user owns this socket (PID hidden without root privileges).';
    } else if (isSelf) {
      killable = false;
      unremovableReason =
        'Protected: belongs to this Port Monitor application.';
    } else if (!isRoot && user && currentUser && user !== currentUser) {
      killable = false;
      unremovableReason = `Owned by "${user}" — elevated privileges required.`;
    }

    entries.push({
      id,
      port: item.port,
      protocol: item.protocol,
      state: item.state,
      addresses,
      exposure: classifyExposure(addresses),
      pid: item.pid,
      ppid: proc?.ppid ?? null,
      user,
      processName,
      appLabel: deriveAppLabel(processName, command, cwd),
      command,
      cwd,
      uptimeSeconds: proc?.uptimeSeconds ?? null,
      memoryBytes: proc?.memoryBytes ?? null,
      cpuPercent: proc?.cpuPercent ?? null,
      isSelf,
      killable,
      unremovableReason,
    });
  }

  entries.sort((a, b) => {
    if (a.port !== b.port) return a.port - b.port;
    if (a.protocol !== b.protocol) return a.protocol === 'tcp' ? -1 : 1;
    return (a.pid ?? Number.MAX_SAFE_INTEGER) - (b.pid ?? Number.MAX_SAFE_INTEGER);
  });

  return entries;
}
