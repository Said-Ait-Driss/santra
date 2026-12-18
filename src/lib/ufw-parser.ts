import type {
  AddUfwRuleInput,
  UfwAppProfile,
  UfwLogLevel,
  UfwPolicy,
  UfwRuleAction,
  UfwRuleDirection,
  UfwRuleEntry,
} from './ufw-types';

const IPV4_OCTET_RE = /^(?:0|[1-9]\d{0,2})$/;
const SERVICE_NAME_RE = /^[a-zA-Z][a-zA-Z0-9-]{0,31}$/;
const INTERFACE_NAME_RE = /^[a-zA-Z0-9_.+,=%@-]{1,15}$/;
const APP_PROFILE_NAME_RE = /^[a-zA-Z0-9_ .+@/-]{1,64}$/;
const STATUS_ACTION_RE = /\b(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT|FWD)\b/;
const STATUS_ATTRIBS_RE =
  /\s+\(((?:log(?:-all)?|out)(?:,\s*(?:log(?:-all)?|out))*)\)\s*$/;

export interface ParsedUfwConf {
  enabled: boolean | null;
  logLevel: UfwLogLevel | 'unknown' | null;
}

export interface ParsedDefaultUfw {
  ipv6: boolean | null;
  incoming: UfwPolicy | null;
  outgoing: UfwPolicy | null;
  routed: UfwPolicy | null;
  application: string | null;
}

export interface ParsedVerboseStatus {
  active: boolean;
  loggingEnabled: boolean | null;
  logLevel: UfwLogLevel | 'unknown' | null;
  defaults: {
    incoming: UfwPolicy | null;
    outgoing: UfwPolicy | null;
    routed: UfwPolicy | null;
    routedForwardingDisabled: boolean;
  };
  newProfiles: string | null;
  rules: UfwRuleEntry[];
}

export interface ParsedNumberedStatus {
  active: boolean;
  rules: UfwRuleEntry[];
}

function unquoteIniValue(raw: string): string {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function mapDefaultPolicyToken(raw: string): UfwPolicy | null {
  const upper = unquoteIniValue(raw).toUpperCase();
  if (upper === 'ACCEPT' || upper === 'ALLOW') return 'allow';
  if (upper === 'DROP' || upper === 'DENY') return 'deny';
  if (upper === 'REJECT') return 'reject';
  return null;
}

function parseLogLevelToken(raw: string): UfwLogLevel | 'unknown' | null {
  const lower = unquoteIniValue(raw).toLowerCase();
  if (
    lower === 'off' ||
    lower === 'low' ||
    lower === 'medium' ||
    lower === 'high' ||
    lower === 'full'
  ) {
    return lower;
  }
  return lower ? 'unknown' : null;
}

export function parseUfwVersion(stdout: string): string | null {
  const match = /\bufw\s+([0-9]+(?:\.[0-9]+){1,3}[^\s]*)/i.exec(stdout);
  return match ? match[1] : null;
}

export function parseUfwConf(content: string): ParsedUfwConf {
  let enabled: boolean | null = null;
  let logLevel: UfwLogLevel | 'unknown' | null = null;

  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;

    const key = trimmed.slice(0, eqIdx).trim().toUpperCase();
    const value = unquoteIniValue(trimmed.slice(eqIdx + 1));

    if (key === 'ENABLED') {
      const lower = value.toLowerCase();
      if (lower === 'yes') enabled = true;
      else if (lower === 'no') enabled = false;
    } else if (key === 'LOGLEVEL') {
      logLevel = parseLogLevelToken(value);
    }
  }

  return { enabled, logLevel };
}

export function parseDefaultUfw(content: string): ParsedDefaultUfw {
  let ipv6: boolean | null = null;
  let incoming: UfwPolicy | null = null;
  let outgoing: UfwPolicy | null = null;
  let routed: UfwPolicy | null = null;
  let application: string | null = null;

  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;

    const key = trimmed.slice(0, eqIdx).trim().toUpperCase();
    const value = unquoteIniValue(trimmed.slice(eqIdx + 1));

    if (key === 'IPV6') {
      const lower = value.toLowerCase();
      if (lower === 'yes') ipv6 = true;
      else if (lower === 'no') ipv6 = false;
    } else if (key === 'DEFAULT_INPUT_POLICY') {
      incoming = mapDefaultPolicyToken(value);
    } else if (key === 'DEFAULT_OUTPUT_POLICY') {
      outgoing = mapDefaultPolicyToken(value);
    } else if (key === 'DEFAULT_FORWARD_POLICY') {
      routed = mapDefaultPolicyToken(value);
    } else if (key === 'DEFAULT_APPLICATION_POLICY') {
      application = value.toLowerCase() || null;
    }
  }

  return { ipv6, incoming, outgoing, routed, application };
}

export function parseAppProfileContent(
  content: string,
  sourceFile: string,
): UfwAppProfile[] {
  const profiles: UfwAppProfile[] = [];
  let current: UfwAppProfile | null = null;

  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) {
      continue;
    }

    const sectionMatch = /^\[(.+)\]$/.exec(trimmed);
    if (sectionMatch) {
      if (current) {
        profiles.push(current);
      }
      current = {
        name: sectionMatch[1].trim(),
        title: '',
        description: '',
        ports: '',
        sourceFile,
      };
      continue;
    }

    if (!current) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;

    const key = trimmed.slice(0, eqIdx).trim().toLowerCase();
    const val = trimmed.slice(eqIdx + 1).trim();

    if (key === 'title') current.title = val;
    else if (key === 'description') current.description = val;
    else if (key === 'ports') current.ports = val;
  }

  if (current) {
    profiles.push(current);
  }

  return profiles.filter((p) => p.name.length > 0 && p.ports.length > 0);
}

function splitRuleComment(line: string): {
  body: string;
  comment: string | null;
} {
  const commentIdx = line.indexOf(' # ');
  if (commentIdx === -1) {
    return { body: line.trimEnd(), comment: null };
  }
  return {
    body: line.slice(0, commentIdx).trimEnd(),
    comment: line.slice(commentIdx + 3).trim() || null,
  };
}

function extractInterfaceFromField(field: string): string | null {
  const match = /\bon\s+([^\s(]+)\s*$/i.exec(field);
  return match ? match[1] : null;
}

function extractAppProfileFromTo(
  toField: string,
  verboseLine: boolean,
): string | null {
  if (verboseLine) {
    // e.g. `80,443/tcp (Nginx Full)` or `80,443/tcp (Nginx Full (v6))`
    const match = /\(([^()]+(?:\s*\(v6\))?)\)\s*$/.exec(toField);
    if (!match) return null;
    const inner = match[1].replace(/\s*\(v6\)\s*$/i, '').trim();
    return inner && inner.toLowerCase() !== 'v6' ? inner : null;
  }

  const cleaned = toField
    .replace(/\bon\s+[^\s]+$/i, '')
    .replace(/\s*\(v6\)\s*/gi, ' ')
    .trim();
  if (!cleaned || cleaned === 'Anywhere' || /^\d/.test(cleaned)) {
    return null;
  }
  // If `toField` has an IP prefix + port (e.g., `192.168.1.5 80/tcp`), it's not a profile name.
  if (/\d+\/(?:tcp|udp)/i.test(cleaned) || cleaned.includes('/')) {
    return null;
  }
  return cleaned;
}

function isIpv6Text(text: string): boolean {
  if (text.includes('(v6)')) return true;
  return /(?:^|[\s:])[0-9a-fA-F]*:[0-9a-fA-F:]+/.test(text);
}

function parseStatusRuleBody(
  rawLine: string,
  bodyWithoutIndex: string,
  number: number | null,
  verboseLine: boolean,
): UfwRuleEntry | null {
  const { body, comment } = splitRuleComment(bodyWithoutIndex);
  const actionMatch = STATUS_ACTION_RE.exec(body);
  if (!actionMatch) {
    return null;
  }

  const action = actionMatch[1].toLowerCase() as UfwRuleAction;
  const direction = actionMatch[2].toLowerCase() as UfwRuleDirection;

  const to = body.slice(0, actionMatch.index).trim();
  let fromPart = body.slice(actionMatch.index + actionMatch[0].length).trim();

  let logMode: 'log' | 'log-all' | null = null;
  const attribMatch = STATUS_ATTRIBS_RE.exec(fromPart);
  if (attribMatch) {
    const attrs = attribMatch[1].split(',').map((item) => item.trim().toLowerCase());
    if (attrs.includes('log-all')) logMode = 'log-all';
    else if (attrs.includes('log')) logMode = 'log';
    fromPart = fromPart.slice(0, attribMatch.index).trim();
  }

  const from = fromPart || 'Anywhere';
  const v6 = isIpv6Text(to) || isIpv6Text(from);

  const toIface = extractInterfaceFromField(to);
  const fromIface = extractInterfaceFromField(from);
  const interfaceIn = direction === 'fwd' ? fromIface : toIface;
  const interfaceOut = direction === 'fwd' ? toIface : fromIface;

  return {
    id:
      number !== null
        ? `rule:${number}:${action}:${direction}:${to}:${from}`
        : `verbose:${action}:${direction}:${to}:${from}:${comment ?? ''}`,
    number,
    to,
    action,
    direction,
    from,
    v6,
    logMode,
    comment,
    appProfile: extractAppProfileFromTo(to, verboseLine),
    interfaceIn,
    interfaceOut,
    command: null,
    ruleArgs: null,
    raw: rawLine,
  };
}

export function parseUfwStatusNumbered(stdout: string): ParsedNumberedStatus {
  const lines = stdout.split(/\r?\n/);
  let active = false;
  const rules: UfwRuleEntry[] = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    if (/^Status:\s*active\b/i.test(trimmed)) {
      active = true;
      continue;
    }
    if (/^Status:\s*inactive\b/i.test(trimmed)) {
      active = false;
      continue;
    }

    const numMatch = /^\[\s*(\d+)\]\s+(.+)$/.exec(trimmed);
    if (!numMatch) continue;

    const ruleNumber = Number(numMatch[1]);
    if (!Number.isInteger(ruleNumber) || ruleNumber < 1) continue;

    const parsed = parseStatusRuleBody(trimmed, numMatch[2], ruleNumber, false);
    if (parsed) {
      rules.push(parsed);
    }
  }

  return { active, rules };
}

export function parseUfwStatusVerbose(stdout: string): ParsedVerboseStatus {
  const lines = stdout.split(/\r?\n/);
  let active = false;
  let loggingEnabled: boolean | null = null;
  let logLevel: UfwLogLevel | 'unknown' | null = null;
  let incoming: UfwPolicy | null = null;
  let outgoing: UfwPolicy | null = null;
  let routed: UfwPolicy | null = null;
  let routedForwardingDisabled = false;
  let newProfiles: string | null = null;
  let inRulesSection = false;
  const rules: UfwRuleEntry[] = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    if (/^Status:\s*active\b/i.test(trimmed)) {
      active = true;
      continue;
    }
    if (/^Status:\s*inactive\b/i.test(trimmed)) {
      active = false;
      continue;
    }

    const loggingMatch = /^Logging:\s*(.+)$/i.exec(trimmed);
    if (loggingMatch && !inRulesSection) {
      const val = loggingMatch[1].trim().toLowerCase();
      if (val === 'off') {
        loggingEnabled = false;
        logLevel = 'off';
      } else {
        loggingEnabled = true;
        const levelMatch = /^on\s*\(([^)]+)\)/i.exec(val);
        logLevel = levelMatch ? parseLogLevelToken(levelMatch[1]) : 'unknown';
      }
      continue;
    }

    const defaultMatch = /^Default:\s*(.+)$/i.exec(trimmed);
    if (defaultMatch && !inRulesSection) {
      const text = defaultMatch[1];
      const inMatch = /\b(allow|deny|reject)\s*\(incoming\)/i.exec(text);
      const outMatch = /\b(allow|deny|reject)\s*\(outgoing\)/i.exec(text);
      const fwdMatch = /\b(allow|deny|reject|disabled)\s*\(routed\)/i.exec(text);
      if (inMatch) incoming = inMatch[1].toLowerCase() as UfwPolicy;
      if (outMatch) outgoing = outMatch[1].toLowerCase() as UfwPolicy;
      if (fwdMatch) {
        const fwdVal = fwdMatch[1].toLowerCase();
        if (fwdVal === 'disabled') {
          routedForwardingDisabled = true;
        } else {
          routed = fwdVal as UfwPolicy;
        }
      }
      continue;
    }

    const newProfilesMatch = /^New profiles:\s*(.+)$/i.exec(trimmed);
    if (newProfilesMatch && !inRulesSection) {
      newProfiles = newProfilesMatch[1].trim().toLowerCase();
      continue;
    }

    if (/^--\s+--\s+--/.test(trimmed)) {
      inRulesSection = true;
      continue;
    }

    if (/^To\s+Action\s+From$/i.test(trimmed)) {
      continue;
    }

    if (inRulesSection) {
      const parsed = parseStatusRuleBody(trimmed, trimmed, null, true);
      if (parsed) {
        rules.push(parsed);
      }
    }
  }

  return {
    active,
    loggingEnabled,
    logLevel,
    defaults: {
      incoming,
      outgoing,
      routed,
      routedForwardingDisabled,
      },
    newProfiles,
    rules,
  };
}

/**
 * Tokenizes a `ufw show added` rule line (supporting single/double-quoted tokens
 * such as `'Nginx Full'` and `comment 'SSH rate limit'`).
 */
export function tokenizeUfwCommand(command: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let quote: "'" | '"' | null = null;
  let hasToken = false;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
      continue;
    }

    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(current);
        current = '';
        hasToken = false;
      }
      continue;
    }

    current += ch;
    hasToken = true;
  }

  if (hasToken) {
    tokens.push(current);
  }

  return tokens;
}

function summarizeAddedArgs(
  args: string[],
  rawLine: string,
  index: number,
): UfwRuleEntry | null {
  if (args.length < 2) return null;

  let cursor = 0;
  let isRoute = false;
  if (args[cursor] === 'route') {
    isRoute = true;
    cursor++;
  }

  const actionRaw = args[cursor]?.toLowerCase();
  if (
    actionRaw !== 'allow' &&
    actionRaw !== 'deny' &&
    actionRaw !== 'reject' &&
    actionRaw !== 'limit'
  ) {
    return null;
  }
  const action = actionRaw as UfwRuleAction;
  cursor++;

  let direction: UfwRuleDirection = isRoute ? 'fwd' : 'in';
  let interfaceIn: string | null = null;
  let interfaceOut: string | null = null;
  let logMode: 'log' | 'log-all' | null = null;
  let comment: string | null = null;
  let fromAddr = 'Anywhere';
  let fromPort = '';
  let toAddr = 'Anywhere';
  let toPort = '';
  let proto = '';
  let appProfile: string | null = null;

  const rest = args.slice(cursor);

  // Extract trailing `comment <value>`
  const commentIdx = rest.indexOf('comment');
  if (commentIdx !== -1 && commentIdx + 1 < rest.length) {
    comment = rest[commentIdx + 1];
    rest.splice(commentIdx, 2);
  }

  // Short form: e.g. ['22/tcp'], ['out', '22/tcp'], ['log', 'Nginx Full']
  let idx = 0;
  if (rest[idx] === 'in' && rest[idx + 1] === 'on' && rest[idx + 2]) {
    interfaceIn = rest[idx + 2];
    idx += 3;
  } else if (rest[idx] === 'out' && rest[idx + 1] === 'on' && rest[idx + 2]) {
    if (!isRoute) direction = 'out';
    interfaceOut = rest[idx + 2];
    idx += 3;
  } else if (rest[idx] === 'in' || rest[idx] === 'out') {
    if (!isRoute && rest[idx] === 'out') direction = 'out';
    idx += 1;
  }

  if (
    isRoute &&
    rest[idx] === 'out' &&
    rest[idx + 1] === 'on' &&
    rest[idx + 2]
  ) {
    interfaceOut = rest[idx + 2];
    idx += 3;
  } else if (
    isRoute &&
    rest[idx] === 'in' &&
    rest[idx + 1] === 'on' &&
    rest[idx + 2]
  ) {
    interfaceIn = rest[idx + 2];
    idx += 3;
  }

  if (rest[idx] === 'log' || rest[idx] === 'log-all') {
    logMode = rest[idx] as 'log' | 'log-all';
    idx += 1;
  }

  const remaining = rest.slice(idx);
  if (remaining.length === 1) {
    const token = remaining[0];
    if (/^\d+(?:[,:]\d+)*(?:\/(?:tcp|udp))?$/i.test(token)) {
      toPort = token;
    } else {
      toPort = token;
      appProfile = token;
    }
  } else {
    let loc: 'from' | 'to' | '' = '';
    for (let i = 0; i < remaining.length; i += 2) {
      const key = remaining[i];
      const val = remaining[i + 1];
      if (!val) break;

      if (key === 'from') {
        loc = 'from';
        fromAddr = val === 'any' ? 'Anywhere' : val;
      } else if (key === 'to') {
        loc = 'to';
        toAddr = val === 'any' ? 'Anywhere' : val;
      } else if (key === 'port') {
        if (loc === 'from') fromPort = val;
        else toPort = val;
      } else if (key === 'app') {
        if (loc === 'from') fromPort = val;
        else {
          toPort = val;
          appProfile = val;
        }
      } else if (key === 'proto') {
        proto = val;
      } else if (key === 'in' && val === 'on' && remaining[i + 2]) {
        interfaceIn = remaining[i + 2];
        i++;
      } else if (key === 'out' && val === 'on' && remaining[i + 2]) {
        interfaceOut = remaining[i + 2];
        i++;
      }
    }
  }

  const buildEndpoint = (
    addr: string,
    port: string,
    iface: string | null,
  ): string => {
    const parts: string[] = [];
    if (addr !== 'Anywhere') {
      parts.push(addr);
    }
    if (port) {
      const portStr =
        proto && !port.includes('/') && !appProfile ? `${port}/${proto}` : port;
      parts.push(portStr);
    } else if (addr === 'Anywhere') {
      parts.push(proto ? `Anywhere/${proto}` : 'Anywhere');
    } else if (proto) {
      parts.push(`(${proto})`);
    }
    if (iface) {
      parts.push(`on ${iface}`);
    }
    return parts.join(' ');
  };

  const toIface = direction === 'fwd' ? interfaceOut : interfaceIn;
  const fromIface = direction === 'fwd' ? interfaceIn : interfaceOut;

  const to = buildEndpoint(toAddr, toPort, toIface);
  const from = buildEndpoint(fromAddr, fromPort, fromIface);
  const v6 = isIpv6Text(fromAddr) || isIpv6Text(toAddr);

  return {
    id: `added:${index}:${args.join(' ')}`,
    number: null,
    to,
    action,
    direction,
    from,
    v6,
    logMode,
    comment,
    appProfile,
    interfaceIn,
    interfaceOut,
    command: rawLine,
    ruleArgs: args,
    raw: rawLine,
  };
}

export function parseUfwShowAdded(stdout: string): UfwRuleEntry[] {
  const entries: UfwRuleEntry[] = [];
  const lines = stdout.split(/\r?\n/);

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('ufw ')) continue;

    const withoutPrefix = trimmed.slice(4).trim();
    const args = tokenizeUfwCommand(withoutPrefix);
    const entry = summarizeAddedArgs(args, trimmed, entries.length + 1);
    if (entry) {
      entries.push(entry);
    }
  }

  return entries;
}

export function isValidIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!IPV4_OCTET_RE.test(part)) return false;
    const num = Number(part);
    return num >= 0 && num <= 255;
  });
}

export function isValidIpv6(ip: string): boolean {
  if (!ip || ip.includes(':::')) return false;
  const doubleColonParts = ip.split('::');
  if (doubleColonParts.length > 2) return false;

  const validateHexGroup = (group: string) => /^[0-9a-fA-F]{1,4}$/.test(group);

  if (doubleColonParts.length === 1) {
    const groups = ip.split(':');
    if (groups.length === 8) {
      return groups.every(validateHexGroup);
    }
    if (groups.length === 7 && isValidIpv4(groups[6])) {
      return groups.slice(0, 6).every(validateHexGroup);
    }
    return false;
  }

  const [leftRaw, rightRaw] = doubleColonParts;
  const left = leftRaw ? leftRaw.split(':') : [];
  const right = rightRaw ? rightRaw.split(':') : [];

  let ipv4Tail = false;
  if (right.length > 0 && right[right.length - 1].includes('.')) {
    if (!isValidIpv4(right[right.length - 1])) return false;
    right.pop();
    ipv4Tail = true;
  }

  const maxGroups = ipv4Tail ? 5 : 7;
  if (left.length + right.length > maxGroups) return false;

  return left.every(validateHexGroup) && right.every(validateHexGroup);
}

export function parseIpOrCidr(
  raw: string,
): { ok: true; value: string; version: 4 | 6 | 'any' } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.toLowerCase() === 'any') {
    return { ok: true, value: 'any', version: 'any' };
  }

  const slashIdx = trimmed.indexOf('/');
  const ipPart = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx);
  const prefixPart = slashIdx === -1 ? null : trimmed.slice(slashIdx + 1);

  if (isValidIpv4(ipPart)) {
    if (prefixPart !== null) {
      if (!/^\d{1,2}$/.test(prefixPart)) {
        return { ok: false, error: `Invalid IPv4 CIDR prefix in "${trimmed}".` };
      }
      const prefix = Number(prefixPart);
      if (prefix < 0 || prefix > 32) {
        return { ok: false, error: `IPv4 CIDR prefix must be 0–32 in "${trimmed}".` };
      }
    }
    return { ok: true, value: trimmed, version: 4 };
  }

  if (isValidIpv6(ipPart)) {
    if (prefixPart !== null) {
      if (!/^\d{1,3}$/.test(prefixPart)) {
        return { ok: false, error: `Invalid IPv6 CIDR prefix in "${trimmed}".` };
      }
      const prefix = Number(prefixPart);
      if (prefix < 0 || prefix > 128) {
        return { ok: false, error: `IPv6 CIDR prefix must be 0–128 in "${trimmed}".` };
      }
    }
    return { ok: true, value: trimmed.toLowerCase(), version: 6 };
  }

  return {
    ok: false,
    error: `Invalid IPv4/IPv6 address or CIDR "${trimmed}".`,
  };
}

export function validateUfwPortSpec(
  raw: string,
): {
  ok: true;
  portSpec: string;
  isMulti: boolean;
  isAny: boolean;
} | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.toLowerCase() === 'any') {
    return { ok: true, portSpec: 'any', isMulti: false, isAny: true };
  }

  // Single service name like "ssh" or "http"
  if (SERVICE_NAME_RE.test(trimmed)) {
    return { ok: true, portSpec: trimmed.toLowerCase(), isMulti: false, isAny: false };
  }

  const segments = trimmed
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (segments.length === 0 || /^[,:-]|[,:-]$/.test(trimmed)) {
    return {
      ok: false,
      error: 'Enter a port (e.g. 22), list (80,443), or range (3000:3010).',
    };
  }

  const normalizedSegments: string[] = [];
  let hasRange = false;

  for (const segment of segments) {
    const rangeMatch = /^(\d{1,5})\s*[-:]\s*(\d{1,5})$/.exec(segment);
    if (rangeMatch) {
      const start = Number(rangeMatch[1]);
      const end = Number(rangeMatch[2]);
      if (
        !Number.isInteger(start) ||
        !Number.isInteger(end) ||
        start < 1 ||
        end > 65535 ||
        start >= end
      ) {
        return {
          ok: false,
          error: `Invalid port range "${segment}" (start must be < end within 1–65535).`,
        };
      }
      hasRange = true;
      normalizedSegments.push(`${start}:${end}`);
      continue;
    }

    if (/^\d{1,5}$/.test(segment)) {
      const port = Number(segment);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return {
          ok: false,
          error: `Port "${segment}" must be between 1 and 65535.`,
        };
      }
      normalizedSegments.push(String(port));
      continue;
    }

    return {
      ok: false,
      error: `Invalid port specification "${segment}".`,
    };
  }

  const portSpec = normalizedSegments.join(',');
  const multiTokens =
    (portSpec.match(/,/g)?.length ?? 0) + (portSpec.match(/:/g)?.length ?? 0);
  if (multiTokens > 14) {
    return {
      ok: false,
      error: 'UFW / iptables limits multiport rules to at most 15 port entries.',
    };
  }

  return {
    ok: true,
    portSpec,
    isMulti: segments.length > 1 || hasRange,
    isAny: false,
  };
}

export function formatCliToken(token: string): string {
  if (/^[a-zA-Z0-9_./:,=-]+$/.test(token)) {
    return token;
  }
  return `'${token.replace(/'/g, "'\\''")}'`;
}

export function validateAndBuildUfwRuleArgs(
  input: AddUfwRuleInput,
): { ok: true; args: string[]; preview: string } | { ok: false; error: string } {
  const action = input.action;
  if (
    action !== 'allow' &&
    action !== 'deny' &&
    action !== 'reject' &&
    action !== 'limit'
  ) {
    return { ok: false, error: 'Invalid rule action.' };
  }

  const direction = input.direction ?? 'in';
  if (direction !== 'in' && direction !== 'out' && direction !== 'route') {
    return { ok: false, error: 'Invalid rule direction.' };
  }

  const protocol = input.protocol ?? 'any';
  if (protocol !== 'any' && protocol !== 'tcp' && protocol !== 'udp') {
    return { ok: false, error: 'Protocol must be any, tcp, or udp.' };
  }

  const logMode = input.logMode ?? 'none';
  if (logMode !== 'none' && logMode !== 'log' && logMode !== 'log-all') {
    return { ok: false, error: 'Invalid logging mode.' };
  }

  const insertMode = input.insertMode ?? 'append';
  const positionArgs: string[] = [];
  if (insertMode === 'prepend') {
    positionArgs.push('prepend');
  } else if (insertMode === 'insert') {
    const pos = input.insertPosition;
    if (!Number.isInteger(pos) || pos === undefined || pos < 1 || pos > 10000) {
      return {
        ok: false,
        error: 'Insert position must be an integer >= 1.',
      };
    }
    positionArgs.push('insert', String(pos));
  }

  const comment = input.comment?.trim() ?? '';
  if (comment) {
    if (comment.length > 128) {
      return { ok: false, error: 'Comment must be 128 characters or fewer.' };
    }
    if (/[\r\n\0']/.test(comment)) {
      return {
        ok: false,
        error: "Comment cannot contain single quotes (') or line breaks.",
      };
    }
  }

  const interfaceIn = input.interfaceIn?.trim() ?? '';
  const interfaceOut = input.interfaceOut?.trim() ?? '';
  if (
    interfaceIn &&
    (interfaceIn === '.' ||
      interfaceIn === '..' ||
      !INTERFACE_NAME_RE.test(interfaceIn))
  ) {
    return { ok: false, error: `Invalid incoming interface "${interfaceIn}".` };
  }
  if (
    interfaceOut &&
    (interfaceOut === '.' ||
      interfaceOut === '..' ||
      !INTERFACE_NAME_RE.test(interfaceOut))
  ) {
    return { ok: false, error: `Invalid outgoing interface "${interfaceOut}".` };
  }

  const args: string[] = [];
  if (direction === 'route') {
    args.push('route');
  }
  args.push(...positionArgs, action);

  if (input.mode === 'app') {
    const appProfile = input.appProfile?.trim() ?? '';
    if (!appProfile || !APP_PROFILE_NAME_RE.test(appProfile) || appProfile.startsWith('-')) {
      return { ok: false, error: 'Select a valid UFW application profile.' };
    }

    const fromParsed = parseIpOrCidr(input.fromAddress ?? 'any');
    if (!fromParsed.ok) return fromParsed;
    const toParsed = parseIpOrCidr(input.toAddress ?? 'any');
    if (!toParsed.ok) return toParsed;

    if (
      fromParsed.version !== 'any' &&
      toParsed.version !== 'any' &&
      fromParsed.version !== toParsed.version
    ) {
      return {
        ok: false,
        error: 'Mixed IPv4 and IPv6 addresses in "from" and "to" are not supported.',
      };
    }

    const hasCustomTargeting =
      fromParsed.value !== 'any' ||
      toParsed.value !== 'any' ||
      Boolean(interfaceIn) ||
      Boolean(interfaceOut);

    if (direction === 'route') {
      if (interfaceIn) args.push('in', 'on', interfaceIn);
      if (interfaceOut) args.push('out', 'on', interfaceOut);
      if (logMode !== 'none') args.push(logMode);
      if (fromParsed.value !== 'any') args.push('from', fromParsed.value);
      args.push('to', toParsed.value, 'app', appProfile);
    } else if (!hasCustomTargeting) {
      if (direction === 'out') args.push('out');
      if (logMode !== 'none') args.push(logMode);
      args.push(appProfile);
    } else {
      if (direction === 'in' && interfaceIn) args.push('in', 'on', interfaceIn);
      else if (direction === 'out' && interfaceOut) args.push('out', 'on', interfaceOut);
      else if (direction === 'out') args.push('out');
      if (logMode !== 'none') args.push(logMode);
      if (fromParsed.value !== 'any') args.push('from', fromParsed.value);
      args.push('to', toParsed.value, 'app', appProfile);
    }

    if (comment) {
      args.push('comment', comment);
    }

    return {
      ok: true,
      args,
      preview: `sudo ufw ${args.map(formatCliToken).join(' ')}`,
    };
  }

  if (input.mode === 'port') {
    const portParsed = validateUfwPortSpec(input.port ?? '');
    if (!portParsed.ok || portParsed.isAny) {
      return {
        ok: false,
        error: portParsed.ok
          ? 'Specify a port number, comma list, or port range.'
          : portParsed.error,
      };
    }

    if (portParsed.isMulti && protocol === 'any') {
      return {
        ok: false,
        error: 'Port lists (80,443) and ranges (3000:3010) require protocol TCP or UDP.',
      };
    }

    if (direction === 'route') {
      if (logMode !== 'none') args.push(logMode);
      args.push('to', 'any', 'port', portParsed.portSpec);
      if (protocol !== 'any') args.push('proto', protocol);
    } else {
      if (direction === 'out') args.push('out');
      if (logMode !== 'none') args.push(logMode);
      const token =
        protocol === 'any' ? portParsed.portSpec : `${portParsed.portSpec}/${protocol}`;
      args.push(token);
    }

    if (comment) {
      args.push('comment', comment);
    }

    return {
      ok: true,
      args,
      preview: `sudo ufw ${args.map(formatCliToken).join(' ')}`,
    };
  }

  // `mode === 'custom'`
  const fromAddr = parseIpOrCidr(input.fromAddress ?? 'any');
  if (!fromAddr.ok) return fromAddr;
  const toAddr = parseIpOrCidr(input.toAddress ?? 'any');
  if (!toAddr.ok) return toAddr;

  if (
    fromAddr.version !== 'any' &&
    toAddr.version !== 'any' &&
    fromAddr.version !== toAddr.version
  ) {
    return {
      ok: false,
      error: 'Mixed IPv4 and IPv6 addresses in "from" and "to" are not supported.',
    };
  }

  const fromPort = validateUfwPortSpec(input.fromPort ?? 'any');
  if (!fromPort.ok) return fromPort;
  const toPort = validateUfwPortSpec(input.toPort ?? 'any');
  if (!toPort.ok) return toPort;

  if ((fromPort.isMulti || toPort.isMulti) && protocol === 'any') {
    return {
      ok: false,
      error: 'Port lists and ranges require protocol TCP or UDP.',
    };
  }

  const hasAnyTargeting =
    fromAddr.value !== 'any' ||
    toAddr.value !== 'any' ||
    !fromPort.isAny ||
    !toPort.isAny ||
    Boolean(interfaceIn) ||
    Boolean(interfaceOut) ||
    protocol !== 'any';

  if (!hasAnyTargeting) {
    return {
      ok: false,
      error: 'Specify at least a port, IP/CIDR, interface, or protocol.',
    };
  }

  if (direction === 'route') {
    if (interfaceIn) args.push('in', 'on', interfaceIn);
    if (interfaceOut) args.push('out', 'on', interfaceOut);
  } else if (direction === 'in') {
    if (interfaceIn) args.push('in', 'on', interfaceIn);
  } else if (direction === 'out') {
    if (interfaceOut) args.push('out', 'on', interfaceOut);
    else args.push('out');
  }

  if (logMode !== 'none') {
    args.push(logMode);
  }

  if (fromAddr.value !== 'any' || !fromPort.isAny) {
    args.push('from', fromAddr.value);
    if (!fromPort.isAny) {
      args.push('port', fromPort.portSpec);
    }
  }

  args.push('to', toAddr.value);
  if (!toPort.isAny) {
    args.push('port', toPort.portSpec);
  }

  if (protocol !== 'any') {
    args.push('proto', protocol);
  }

  if (comment) {
    args.push('comment', comment);
  }

  return {
    ok: true,
    args,
    preview: `sudo ufw ${args.map(formatCliToken).join(' ')}`,
  };
}

export function matchesUfwRule(
  rule: UfwRuleEntry,
  query: string,
  actionFilter: 'all' | 'allow' | 'deny' | 'reject' | 'limit',
  directionFilter: 'all' | 'in' | 'out' | 'fwd',
  ipFilter: 'all' | 'v4' | 'v6',
): boolean {
  if (actionFilter !== 'all' && rule.action !== actionFilter) return false;
  if (directionFilter !== 'all' && rule.direction !== directionFilter) return false;
  if (ipFilter === 'v4' && rule.v6) return false;
  if (ipFilter === 'v6' && !rule.v6) return false;

  const trimmed = query.trim().toLowerCase();
  if (!trimmed) return true;

  const terms = trimmed.split(/\s+/).filter(Boolean);
  const searchable = [
    rule.number !== null ? String(rule.number) : '',
    rule.to,
    rule.action,
    rule.direction,
    rule.from,
    rule.v6 ? 'ipv6 v6' : 'ipv4 v4',
    rule.logMode ?? '',
    rule.comment ?? '',
    rule.appProfile ?? '',
    rule.interfaceIn ?? '',
    rule.interfaceOut ?? '',
    rule.command ?? '',
  ]
    .join(' ')
    .toLowerCase();

  return terms.every((term) => searchable.includes(term));
}
