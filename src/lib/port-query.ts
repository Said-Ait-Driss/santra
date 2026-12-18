import type { PortEntry } from './types';

export interface PortPreset {
  id: string;
  label: string;
  description: string;
  query: string;
}

export const PORT_PRESETS: PortPreset[] = [
  {
    id: 'all',
    label: 'All Ports',
    description: 'Show every active listening port',
    query: '',
  },
  {
    id: 'dev',
    label: 'Dev Servers',
    description: 'Common frontend & backend dev ports',
    query: '3000-3010, 4000, 4200, 4321, 5000, 5173-5175, 8000-8088, 9000',
  },
  {
    id: 'db',
    label: 'Databases',
    description: 'Postgres, MySQL, Redis, MongoDB',
    query: '5432, 3306, 6379, 27017, 9200',
  },
  {
    id: 'web',
    label: 'Web & Proxy',
    description: 'HTTP, HTTPS, reverse proxies',
    query: '80, 443, 8080, 8443',
  },
];

export interface ParsedPortQuery {
  /** True when every non-empty comma token is a valid port number or port range */
  isPortExpression: boolean;
  ports: Set<number>;
  ranges: Array<[number, number]>;
  textTerms: string[];
}

const SINGLE_PORT_RE = /^\d{1,5}$/;
const PORT_RANGE_RE = /^(\d{1,5})\s*-\s*(\d{1,5})$/;
const COLON_PORT_RE = /^:(\d{1,5})$/;

function isValidPort(port: number): boolean {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

/**
 * Parses a user search query. Supports pure port expressions like
 * `3000`, `:3000`, `3000, 5173`, `3000-3010`, or mixed text queries like `next` or `postgres`.
 */
export function parsePortQuery(rawQuery: string): ParsedPortQuery {
  const trimmed = rawQuery.trim();
  if (!trimmed) {
    return {
      isPortExpression: false,
      ports: new Set(),
      ranges: [],
      textTerms: [],
    };
  }

  const tokens = trimmed
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean);

  const ports = new Set<number>();
  const ranges: Array<[number, number]> = [];
  let allTokensArePorts = tokens.length > 0;

  for (const token of tokens) {
    const colonMatch = COLON_PORT_RE.exec(token);
    if (colonMatch) {
      const port = Number(colonMatch[1]);
      if (isValidPort(port)) {
        ports.add(port);
        continue;
      }
    }

    if (SINGLE_PORT_RE.test(token)) {
      const port = Number(token);
      if (isValidPort(port)) {
        ports.add(port);
        continue;
      }
    }

    const rangeMatch = PORT_RANGE_RE.exec(token);
    if (rangeMatch) {
      const start = Number(rangeMatch[1]);
      const end = Number(rangeMatch[2]);
      if (isValidPort(start) && isValidPort(end)) {
        ranges.push(start <= end ? [start, end] : [end, start]);
        continue;
      }
    }

    allTokensArePorts = false;
    break;
  }

  if (allTokensArePorts) {
    return {
      isPortExpression: true,
      ports,
      ranges,
      textTerms: [],
    };
  }

  const textTerms = trimmed
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);

  return {
    isPortExpression: false,
    ports: new Set(),
    ranges: [],
    textTerms,
  };
}

/**
 * Checks whether a PortEntry matches the parsed query.
 */
export function matchesPortEntry(
  entry: PortEntry,
  parsed: ParsedPortQuery,
): boolean {
  if (parsed.isPortExpression) {
    if (parsed.ports.has(entry.port)) {
      return true;
    }
    return parsed.ranges.some(
      ([start, end]) => entry.port >= start && entry.port <= end,
    );
  }

  if (parsed.textTerms.length === 0) {
    return true;
  }

  const searchable = [
    String(entry.port),
    `:${entry.port}`,
    entry.protocol,
    entry.pid !== null ? String(entry.pid) : '',
    entry.appLabel,
    entry.processName ?? '',
    entry.command ?? '',
    entry.user ?? '',
    entry.cwd ?? '',
    ...entry.addresses,
  ]
    .join(' ')
    .toLowerCase();

  return parsed.textTerms.every((term) => searchable.includes(term));
}

/**
 * Parses an explicit port list string (for the Quick Kill Port action),
 * e.g. "3000", ":3000", "3000, 5173", "3000-3005".
 * Returns sorted unique ports or an error message if invalid.
 */
export function parseExplicitPorts(
  input: string,
): { ports: number[]; error?: string } {
  const trimmed = input.trim();
  if (!trimmed) {
    return { ports: [], error: 'Enter a port number or range (e.g. 3000 or 3000, 5173).' };
  }

  const parsed = parsePortQuery(trimmed);
  if (!parsed.isPortExpression) {
    return {
      ports: [],
      error: 'Use valid port numbers (1–65535), comma lists, or ranges like 3000-3005.',
    };
  }

  const result = new Set<number>(parsed.ports);
  for (const [start, end] of parsed.ranges) {
    if (end - start > 1000) {
      return {
        ports: [],
        error: 'Port range cannot exceed 1,000 ports in a single kill action.',
      };
    }
    for (let p = start; p <= end; p++) {
      result.add(p);
    }
  }

  return { ports: Array.from(result).sort((a, b) => a - b) };
}

/**
 * Derives a readable app label from process name, full command line, and working directory.
 */
export function deriveAppLabel(
  processName: string | null,
  command: string | null,
  cwd: string | null,
): string {
  const baseName = processName?.trim() || 'System Service';
  const cwdFolder = cwd ? cwd.split('/').filter(Boolean).pop() ?? null : null;

  if (!command) {
    return cwdFolder ? `${baseName} (${cwdFolder})` : baseName;
  }

  const lowerCmd = command.toLowerCase();

  // Recognize common dev runtimes & frameworks so stacked node/python processes are distinguishable.
  if (lowerCmd.includes('next-server') || /\bnext\s+(dev|start)\b/.test(lowerCmd)) {
    return cwdFolder ? `Next.js · ${cwdFolder}` : 'Next.js';
  }
  if (/\bvite\b/.test(lowerCmd)) {
    return cwdFolder ? `Vite · ${cwdFolder}` : 'Vite';
  }
  if (/\buvicorn\b/.test(lowerCmd)) {
    return cwdFolder ? `Uvicorn · ${cwdFolder}` : 'Uvicorn';
  }
  if (/\bgunicorn\b/.test(lowerCmd)) {
    return cwdFolder ? `Gunicorn · ${cwdFolder}` : 'Gunicorn';
  }

  if (
    baseName === 'node' ||
    baseName === 'bun' ||
    baseName === 'deno' ||
    baseName === 'python' ||
    baseName === 'python3' ||
    baseName === 'ruby'
  ) {
    const tokens = command.trim().split(/\s+/);
    const scriptArg = tokens.slice(1).find((arg) => !arg.startsWith('-'));
    if (scriptArg) {
      const scriptFile = scriptArg.split('/').filter(Boolean).pop();
      if (scriptFile && scriptFile !== baseName) {
        return cwdFolder
          ? `${baseName} · ${scriptFile} (${cwdFolder})`
          : `${baseName} · ${scriptFile}`;
      }
    }
    if (cwdFolder) {
      return `${baseName} (${cwdFolder})`;
    }
  }

  return baseName;
}

export function formatBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes < 1024) return `${bytes} B`;
  const mb = bytes / (1024 * 1024);
  if (mb < 1024) return `${mb.toFixed(mb >= 100 ? 0 : 1)} MB`;
  return `${(mb / 1024).toFixed(2)} GB`;
}

export function formatDuration(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds) || seconds < 0) return '—';
  if (seconds < 60) return `${Math.floor(seconds)}s`;
  const mins = Math.floor(seconds / 60);
  if (mins < 60) return `${mins}m ${Math.floor(seconds % 60)}s`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ${mins % 60}m`;
  const days = Math.floor(hours / 24);
  return `${days}d ${hours % 24}h`;
}
