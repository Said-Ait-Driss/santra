import 'server-only';

import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { access, readdir, readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

import {
  formatCliToken,
  parseAppProfileContent,
  parseDefaultUfw,
  parseUfwConf,
  parseUfwShowAdded,
  parseUfwStatusNumbered,
  parseUfwStatusVerbose,
  parseUfwVersion,
  tokenizeUfwCommand,
  validateAndBuildUfwRuleArgs,
} from './ufw-parser';
import type {
  AddUfwRuleInput,
  DeleteUfwRulesInput,
  UfwAppProfile,
  UfwConfigPatchInput,
  UfwDeleteAttemptResult,
  UfwLogLevel,
  UfwMutationResponse,
  UfwPolicy,
  UfwPrivilegeMode,
  UfwRuleEntry,
  UfwSnapshot,
} from './ufw-types';

const execFileAsync = promisify(execFile);

export const UFW_SUDO_COOKIE_NAME = 'sentra_ufw_sudo';
const SESSION_TTL_MS = 15 * 60 * 1000;

const EXEC_ENV = {
  ...process.env,
  LC_ALL: 'C',
  LANG: 'C',
};

const VALID_LOG_LEVELS = new Set<UfwLogLevel>([
  'off',
  'low',
  'medium',
  'high',
  'full',
]);
const VALID_POLICIES = new Set<UfwPolicy>(['allow', 'deny', 'reject']);
const VALID_RULE_HEADS = new Set([
  'allow',
  'deny',
  'reject',
  'limit',
  'route',
]);

interface SudoSessionEntry {
  password: string;
  expiresAt: number;
}

const globalForUfw = globalThis as typeof globalThis & {
  __sentraUfwSudoSessions?: Map<string, SudoSessionEntry>;
};

function getSessionStore(): Map<string, SudoSessionEntry> {
  if (!globalForUfw.__sentraUfwSudoSessions) {
    globalForUfw.__sentraUfwSudoSessions = new Map();
  }
  const store = globalForUfw.__sentraUfwSudoSessions;
  const now = Date.now();
  for (const [key, entry] of store.entries()) {
    if (entry.expiresAt <= now) {
      store.delete(key);
    }
  }
  return store;
}

function getActiveSession(sessionId?: string | null): SudoSessionEntry | null {
  if (!sessionId) return null;
  const store = getSessionStore();
  const entry = store.get(sessionId);
  if (!entry) return null;
  if (entry.expiresAt <= Date.now()) {
    store.delete(sessionId);
    return null;
  }
  entry.expiresAt = Date.now() + SESSION_TTL_MS;
  return entry;
}

export function lockUfwSession(sessionId?: string | null): void {
  if (!sessionId) return;
  getSessionStore().delete(sessionId);
}

async function isExecutable(filePath: string): Promise<boolean> {
  try {
    await access(filePath, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

async function findExecutable(candidates: string[], fallbackWhichName?: string): Promise<string | null> {
  for (const candidate of candidates) {
    if (await isExecutable(candidate)) {
      return candidate;
    }
  }
  if (fallbackWhichName) {
    try {
      const { stdout } = await execFileAsync('which', [fallbackWhichName], {
        timeout: 2000,
        env: EXEC_ENV,
      });
      const resolved = stdout.trim();
      if (resolved && (await isExecutable(resolved))) {
        return resolved;
      }
    } catch {
      return null;
    }
  }
  return null;
}

async function findUfwPath(): Promise<string | null> {
  return findExecutable(['/usr/sbin/ufw', '/sbin/ufw', '/usr/bin/ufw'], 'ufw');
}

async function findSudoPath(): Promise<string | null> {
  return findExecutable(['/usr/bin/sudo', '/bin/sudo'], 'sudo');
}

interface ExecResult {
  ok: boolean;
  stdout: string;
  stderr: string;
  code: number | null;
  authFailed?: boolean;
}

async function execDirect(
  file: string,
  args: string[],
  timeout = 8000,
): Promise<ExecResult> {
  try {
    const { stdout, stderr } = await execFileAsync(file, args, {
      timeout,
      maxBuffer: 4 * 1024 * 1024,
      env: EXEC_ENV,
    });
    return { ok: true, stdout, stderr, code: 0 };
  } catch (err) {
    const e = err as {
      stdout?: unknown;
      stderr?: unknown;
      code?: unknown;
    };
    const stdout = typeof e.stdout === 'string' ? e.stdout : '';
    const stderr = typeof e.stderr === 'string' ? e.stderr : '';
    const code = typeof e.code === 'number' ? e.code : null;
    return { ok: false, stdout, stderr, code };
  }
}

function execWithSudoPassword(
  sudoPath: string,
  sudoArgs: string[],
  password: string,
  timeout = 8000,
): Promise<ExecResult> {
  return new Promise((resolve) => {
    const child = spawn(sudoPath, sudoArgs, {
      env: EXEC_ENV,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill('SIGKILL');
        resolve({
          ok: false,
          stdout,
          stderr: stderr || 'Command timed out.',
          code: null,
        });
      }
    }, timeout);

    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });

    child.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve({
          ok: false,
          stdout,
          stderr: err.message,
          code: null,
        });
      }
    });

    child.on('close', (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        const lowerErr = stderr.toLowerCase();
        const authFailed =
          code !== 0 &&
          (lowerErr.includes('incorrect password') ||
            lowerErr.includes('sorry, try again') ||
            lowerErr.includes('authentication failure') ||
            lowerErr.includes('not in the sudoers'));
        resolve({
          ok: code === 0,
          stdout,
          stderr,
          code,
          authFailed,
        });
      }
    });

    child.stdin.write(`${password}\n`);
    child.stdin.end();
  });
}

export async function unlockUfwSession(password: string): Promise<{
  ok: boolean;
  sessionId?: string;
  expiresAt?: string;
  error?: string;
}> {
  if (!password || typeof password !== 'string' || password.length > 256) {
    return { ok: false, error: 'Enter a valid sudo password.' };
  }
  if (/[\r\n\0]/.test(password)) {
    return { ok: false, error: 'Password contains unsupported characters.' };
  }

  const [ufwPath, sudoPath] = await Promise.all([findUfwPath(), findSudoPath()]);
  if (!ufwPath) {
    return { ok: false, error: 'UFW binary was not found on this host.' };
  }
  if (!sudoPath) {
    return { ok: false, error: '`sudo` binary was not found on this host.' };
  }

  const res = await execWithSudoPassword(
    sudoPath,
    ['-S', '-k', '-p', '', ufwPath, '--version'],
    password,
    5000,
  );

  if (!res.ok) {
    return {
      ok: false,
      error: res.stderr.trim() || 'Incorrect sudo password or insufficient permissions.',
    };
  }

  const sessionId = crypto.randomBytes(32).toString('hex');
  const expiresAtMs = Date.now() + SESSION_TTL_MS;
  getSessionStore().set(sessionId, {
    password,
    expiresAt: expiresAtMs,
  });

  return {
    ok: true,
    sessionId,
    expiresAt: new Date(expiresAtMs).toISOString(),
  };
}

async function resolveExecutionStrategy(sessionId?: string | null): Promise<{
  ufwPath: string | null;
  sudoPath: string | null;
  mode: UfwPrivilegeMode;
  session: SudoSessionEntry | null;
  initialNumberedProbe?: ExecResult;
}> {
  const ufwPath = await findUfwPath();
  if (!ufwPath) {
    return {
      ufwPath: null,
      sudoPath: null,
      mode: 'unavailable',
      session: null,
    };
  }

  const isRoot = typeof process.getuid === 'function' && process.getuid() === 0;
  if (isRoot) {
    return {
      ufwPath,
      sudoPath: null,
      mode: 'root',
      session: null,
    };
  }

  const sudoPath = await findSudoPath();
  if (!sudoPath) {
    return {
      ufwPath,
      sudoPath: null,
      mode: 'unprivileged',
      session: null,
    };
  }

  const session = getActiveSession(sessionId);
  if (session) {
    return {
      ufwPath,
      sudoPath,
      mode: 'sudo-session',
      session,
    };
  }

  const probe = await execDirect(sudoPath, ['-n', ufwPath, 'status', 'numbered'], 4000);
  if (probe.ok) {
    return {
      ufwPath,
      sudoPath,
      mode: 'sudo-nopasswd',
      session: null,
      initialNumberedProbe: probe,
    };
  }

  return {
    ufwPath,
    sudoPath,
    mode: 'unprivileged',
    session: null,
  };
}

async function runPrivilegedUfw(
  args: string[],
  strategy: {
    ufwPath: string;
    sudoPath: string | null;
    mode: UfwPrivilegeMode;
    session: SudoSessionEntry | null;
  },
  sessionId?: string | null,
): Promise<ExecResult> {
  if (strategy.mode === 'root') {
    return execDirect(strategy.ufwPath, args);
  }
  if (strategy.mode === 'sudo-nopasswd' && strategy.sudoPath) {
    return execDirect(strategy.sudoPath, ['-n', strategy.ufwPath, ...args]);
  }
  if (strategy.mode === 'sudo-session' && strategy.sudoPath && strategy.session) {
    const res = await execWithSudoPassword(
      strategy.sudoPath,
      ['-S', '-p', '', strategy.ufwPath, ...args],
      strategy.session.password,
    );
    if (res.authFailed) {
      lockUfwSession(sessionId);
    }
    return res;
  }

  return {
    ok: false,
    stdout: '',
    stderr: 'Elevated privileges required to run UFW.',
    code: 1,
  };
}

async function safeReadText(filePath: string): Promise<string | null> {
  try {
    return await readFile(filePath, 'utf8');
  } catch {
    return null;
  }
}

async function readSystemAppProfiles(): Promise<UfwAppProfile[]> {
  const dir = '/etc/ufw/applications.d';
  try {
    const entries = await readdir(dir, { withFileTypes: true });
    const files = entries
      .filter((entry) => {
        if (!entry.isFile()) return false;
        const name = entry.name;
        if (name.startsWith('.')) return false;
        if (
          name.endsWith('.dpkg-new') ||
          name.endsWith('.dpkg-old') ||
          name.endsWith('.dpkg-dist') ||
          name.endsWith('.rpmnew') ||
          name.endsWith('.rpmsave') ||
          name.endsWith('~')
        ) {
          return false;
        }
        return true;
      })
      .map((entry) => entry.name)
      .sort();

    const parsedChunks = await Promise.all(
      files.map(async (fileName) => {
        const content = await safeReadText(path.join(dir, fileName));
        return content ? parseAppProfileContent(content, fileName) : [];
      }),
    );

    return parsedChunks
      .flat()
      .sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    return [];
  }
}

function attachAddedCommandsToNumberedRules(
  numberedRules: UfwRuleEntry[],
  addedRules: UfwRuleEntry[],
  verboseRules: UfwRuleEntry[],
): UfwRuleEntry[] {
  return numberedRules.map((rule, idx) => {
    const verboseCounterpart = verboseRules[idx];
    const enrichedAppProfile =
      rule.appProfile ?? verboseCounterpart?.appProfile ?? null;

    // Best-effort match with `ufw show added` for displaying the CLI command.
    const normalizedTo = rule.to.replace(/\s*\(v6\)\s*/gi, '').trim();
    const normalizedFrom = rule.from.replace(/\s*\(v6\)\s*/gi, '').trim();

    const matchingAdded = addedRules.find((added) => {
      if (added.action !== rule.action || added.direction !== rule.direction) {
        return false;
      }
      if ((added.comment ?? null) !== (rule.comment ?? null)) {
        return false;
      }
      if (enrichedAppProfile && added.appProfile === enrichedAppProfile) {
        return true;
      }
      const addedTo = added.to.replace(/\s*\(v6\)\s*/gi, '').trim();
      const addedFrom = added.from.replace(/\s*\(v6\)\s*/gi, '').trim();
      return addedTo === normalizedTo && addedFrom === normalizedFrom;
    });

    return {
      ...rule,
      appProfile: enrichedAppProfile,
      command: matchingAdded?.command ?? null,
      ruleArgs: matchingAdded?.ruleArgs ?? null,
    };
  });
}

function computeRuleCounts(rules: UfwRuleEntry[]): UfwSnapshot['counts'] {
  let allow = 0;
  let deny = 0;
  let reject = 0;
  let limit = 0;
  let v4 = 0;
  let v6 = 0;

  for (const r of rules) {
    if (r.action === 'allow') allow++;
    else if (r.action === 'deny') deny++;
    else if (r.action === 'reject') reject++;
    else if (r.action === 'limit') limit++;

    if (r.v6) v6++;
    else v4++;
  }

  return {
    total: rules.length,
    allow,
    deny,
    reject,
    limit,
    v4,
    v6,
  };
}

export async function getUfwSnapshot(
  sessionId?: string | null,
): Promise<UfwSnapshot> {
  const [strategy, ufwConfRaw, defaultUfwRaw, appProfiles] = await Promise.all([
    resolveExecutionStrategy(sessionId),
    safeReadText('/etc/ufw/ufw.conf'),
    safeReadText('/etc/default/ufw'),
    readSystemAppProfiles(),
  ]);

  const ufwConf = ufwConfRaw
    ? parseUfwConf(ufwConfRaw)
    : { enabled: null, logLevel: null };
  const defaultUfw = defaultUfwRaw
    ? parseDefaultUfw(defaultUfwRaw)
    : {
        ipv6: null,
        incoming: null,
        outgoing: null,
        routed: null,
        application: null,
      };

  const hostname = os.hostname();
  const currentUser = os.userInfo().username;
  const collectedAt = new Date().toISOString();

  let ufwVersion: string | null = null;
  if (strategy.ufwPath) {
    const verRes = await execDirect(strategy.ufwPath, ['--version'], 3000);
    if (verRes.ok || verRes.stdout) {
      ufwVersion = parseUfwVersion(verRes.stdout);
    }
  }

  if (
    strategy.mode === 'unavailable' ||
    strategy.mode === 'unprivileged' ||
    !strategy.ufwPath
  ) {
    return {
      installed: Boolean(strategy.ufwPath),
      ufwPath: strategy.ufwPath,
      ufwVersion,
      privilegeMode: strategy.mode,
      privilegeMessage:
        strategy.mode === 'unavailable'
          ? 'UFW (`ufw`) was not found on this machine.'
          : 'Root or sudo privileges are required to inspect live UFW rules and apply changes.',
      sessionExpiresAt: null,
      active: null,
      configuredEnabled: ufwConf.enabled,
      ipv6Enabled: defaultUfw.ipv6,
      logging: {
        enabled:
          ufwConf.logLevel === null ? null : ufwConf.logLevel !== 'off',
        level: ufwConf.logLevel ?? 'unknown',
      },
      defaults: {
        incoming: defaultUfw.incoming,
        outgoing: defaultUfw.outgoing,
        routed: defaultUfw.routed,
        routedForwardingDisabled: false,
        application: defaultUfw.application,
      },
      rules: [],
      rulesSource: 'none',
      appProfiles,
      rawStatusVerbose: null,
      rawStatusNumbered: null,
      rawShowAdded: null,
      collectedAt,
      hostname,
      currentUser,
      counts: computeRuleCounts([]),
    };
  }

  const execCtx = {
    ufwPath: strategy.ufwPath,
    sudoPath: strategy.sudoPath,
    mode: strategy.mode,
    session: strategy.session,
  };

  const [numberedRes, verboseRes, addedRes] = await Promise.all([
    strategy.initialNumberedProbe
      ? Promise.resolve(strategy.initialNumberedProbe)
      : runPrivilegedUfw(['status', 'numbered'], execCtx, sessionId),
    runPrivilegedUfw(['status', 'verbose'], execCtx, sessionId),
    runPrivilegedUfw(['show', 'added'], execCtx, sessionId),
  ]);

  if (numberedRes.authFailed || verboseRes.authFailed || addedRes.authFailed) {
    return {
      installed: true,
      ufwPath: strategy.ufwPath,
      ufwVersion,
      privilegeMode: 'unprivileged',
      privilegeMessage:
        'Sudo session expired or authentication failed. Please unlock again.',
      sessionExpiresAt: null,
      active: null,
      configuredEnabled: ufwConf.enabled,
      ipv6Enabled: defaultUfw.ipv6,
      logging: {
        enabled:
          ufwConf.logLevel === null ? null : ufwConf.logLevel !== 'off',
        level: ufwConf.logLevel ?? 'unknown',
      },
      defaults: {
        incoming: defaultUfw.incoming,
        outgoing: defaultUfw.outgoing,
        routed: defaultUfw.routed,
        routedForwardingDisabled: false,
        application: defaultUfw.application,
      },
      rules: [],
      rulesSource: 'none',
      appProfiles,
      rawStatusVerbose: null,
      rawStatusNumbered: null,
      rawShowAdded: null,
      collectedAt,
      hostname,
      currentUser,
      counts: computeRuleCounts([]),
    };
  }

  const parsedNumbered = parseUfwStatusNumbered(numberedRes.stdout);
  const parsedVerbose = parseUfwStatusVerbose(verboseRes.stdout);
  const parsedAdded = parseUfwShowAdded(addedRes.stdout);

  const active = parsedNumbered.active || parsedVerbose.active;
  const rules = active
    ? attachAddedCommandsToNumberedRules(
        parsedNumbered.rules,
        parsedAdded,
        parsedVerbose.rules,
      )
    : parsedAdded;

  const rulesSource: UfwSnapshot['rulesSource'] = active
    ? 'status-numbered'
    : 'show-added';

  return {
    installed: true,
    ufwPath: strategy.ufwPath,
    ufwVersion,
    privilegeMode: strategy.mode,
    privilegeMessage: null,
    sessionExpiresAt: strategy.session
      ? new Date(strategy.session.expiresAt).toISOString()
      : null,
    active,
    configuredEnabled: ufwConf.enabled,
    ipv6Enabled: defaultUfw.ipv6,
    logging: {
      enabled:
        parsedVerbose.loggingEnabled ??
        (ufwConf.logLevel === null ? null : ufwConf.logLevel !== 'off'),
      level: parsedVerbose.logLevel ?? ufwConf.logLevel ?? 'unknown',
    },
    defaults: {
      incoming: parsedVerbose.defaults.incoming ?? defaultUfw.incoming,
      outgoing: parsedVerbose.defaults.outgoing ?? defaultUfw.outgoing,
      routed: parsedVerbose.defaults.routed ?? defaultUfw.routed,
      routedForwardingDisabled:
        parsedVerbose.defaults.routedForwardingDisabled,
      application: parsedVerbose.newProfiles ?? defaultUfw.application,
    },
    rules,
    rulesSource,
    appProfiles,
    rawStatusVerbose: verboseRes.stdout.trim() || null,
    rawStatusNumbered: numberedRes.stdout.trim() || null,
    rawShowAdded: addedRes.stdout.trim() || null,
    collectedAt,
    hostname,
    currentUser,
    counts: computeRuleCounts(rules),
  };
}

export async function addUfwRule(
  input: AddUfwRuleInput,
  sessionId?: string | null,
): Promise<UfwMutationResponse> {
  const built = validateAndBuildUfwRuleArgs(input);
  if (!built.ok) {
    return { ok: false, message: built.error, error: built.error };
  }

  const strategy = await resolveExecutionStrategy(sessionId);
  if (
    strategy.mode === 'unavailable' ||
    strategy.mode === 'unprivileged' ||
    !strategy.ufwPath
  ) {
    return {
      ok: false,
      message: 'Elevated privileges are required to modify UFW rules.',
      error: 'Elevated privileges are required to modify UFW rules.',
      snapshot: await getUfwSnapshot(sessionId),
    };
  }

  const res = await runPrivilegedUfw(
    built.args,
    {
      ufwPath: strategy.ufwPath,
      sudoPath: strategy.sudoPath,
      mode: strategy.mode,
      session: strategy.session,
    },
    sessionId,
  );

  const snapshot = await getUfwSnapshot(sessionId);
  if (!res.ok) {
    const errMsg =
      res.stderr.trim() || res.stdout.trim() || 'Failed to add UFW rule.';
    return {
      ok: false,
      message: errMsg,
      error: errMsg,
      cliCommand: built.preview,
      snapshot,
    };
  }

  return {
    ok: true,
    message: res.stdout.trim() || 'Firewall rule added.',
    cliCommand: built.preview,
    snapshot,
  };
}

export async function deleteUfwRules(
  input: DeleteUfwRulesInput,
  sessionId?: string | null,
): Promise<UfwMutationResponse> {
  const strategy = await resolveExecutionStrategy(sessionId);
  if (
    strategy.mode === 'unavailable' ||
    strategy.mode === 'unprivileged' ||
    !strategy.ufwPath
  ) {
    return {
      ok: false,
      message: 'Elevated privileges are required to delete UFW rules.',
      error: 'Elevated privileges are required to delete UFW rules.',
      snapshot: await getUfwSnapshot(sessionId),
    };
  }

  const execCtx = {
    ufwPath: strategy.ufwPath,
    sudoPath: strategy.sudoPath,
    mode: strategy.mode,
    session: strategy.session,
  };

  const results: UfwDeleteAttemptResult[] = [];

  if (Array.isArray(input.numbers) && input.numbers.length > 0) {
    // Delete highest rule numbers first so earlier indices never shift!
    const uniqueDescending = Array.from(
      new Set(
        input.numbers.filter(
          (n) => typeof n === 'number' && Number.isInteger(n) && n >= 1,
        ),
      ),
    ).sort((a, b) => b - a);

    if (uniqueDescending.length === 0) {
      return {
        ok: false,
        message: 'No valid rule numbers provided.',
        error: 'No valid rule numbers provided.',
      };
    }

    for (const num of uniqueDescending) {
      const res = await runPrivilegedUfw(
        ['--force', 'delete', String(num)],
        execCtx,
        sessionId,
      );
      results.push({
        target: `#${num}`,
        ok: res.ok,
        message:
          res.stdout.trim() ||
          res.stderr.trim() ||
          (res.ok ? `Deleted rule #${num}` : `Failed to delete rule #${num}`),
      });
    }
  } else if (Array.isArray(input.commands) && input.commands.length > 0) {
    for (const rawCmd of input.commands) {
      if (typeof rawCmd !== 'string' || !rawCmd.trim()) continue;
      const trimmed = rawCmd.trim().replace(/^ufw\s+/i, '');
      const tokens = tokenizeUfwCommand(trimmed);
      if (
        tokens.length < 2 ||
        !VALID_RULE_HEADS.has(tokens[0].toLowerCase()) ||
        tokens.some(
          (t, idx) =>
            /[\r\n\0]/.test(t) ||
            (t.startsWith('-') && tokens[idx - 1] !== 'comment'),
        )
      ) {
        results.push({
          target: rawCmd,
          ok: false,
          message: `Invalid UFW rule syntax "${rawCmd}".`,
        });
        continue;
      }

      const res = await runPrivilegedUfw(
        ['--force', 'delete', ...tokens],
        execCtx,
        sessionId,
      );
      results.push({
        target: `ufw ${trimmed}`,
        ok: res.ok,
        message:
          res.stdout.trim() ||
          res.stderr.trim() ||
          (res.ok ? `Deleted rule (${trimmed})` : `Failed to delete rule`),
      });
    }
  } else {
    return {
      ok: false,
      message: 'Provide rule `numbers` or `commands` to delete.',
      error: 'Provide rule `numbers` or `commands` to delete.',
    };
  }

  const snapshot = await getUfwSnapshot(sessionId);
  const succeeded = results.filter((r) => r.ok).length;
  const failed = results.length - succeeded;

  return {
    ok: failed === 0 && succeeded > 0,
    message:
      failed === 0
        ? `Deleted ${succeeded} rule${succeeded === 1 ? '' : 's'}.`
        : `Deleted ${succeeded} rule${succeeded === 1 ? '' : 's'}, ${failed} failed.`,
    error: failed > 0 ? results.find((r) => !r.ok)?.message : undefined,
    results,
    snapshot,
  };
}

export async function updateUfwSettings(
  patch: UfwConfigPatchInput,
  sessionId?: string | null,
): Promise<UfwMutationResponse> {
  const strategy = await resolveExecutionStrategy(sessionId);
  if (
    strategy.mode === 'unavailable' ||
    strategy.mode === 'unprivileged' ||
    !strategy.ufwPath
  ) {
    return {
      ok: false,
      message: 'Elevated privileges are required to modify UFW configuration.',
      error: 'Elevated privileges are required to modify UFW configuration.',
      snapshot: await getUfwSnapshot(sessionId),
    };
  }

  const execCtx = {
    ufwPath: strategy.ufwPath,
    sudoPath: strategy.sudoPath,
    mode: strategy.mode,
    session: strategy.session,
  };

  const commandQueue: string[][] = [];

  if (patch.action === 'reset') {
    commandQueue.push(['--force', 'reset']);
  } else if (patch.action === 'reload') {
    commandQueue.push(['reload']);
  }

  if (typeof patch.enabled === 'boolean') {
    commandQueue.push(patch.enabled ? ['--force', 'enable'] : ['disable']);
  }

  if (patch.logging !== undefined) {
    if (!VALID_LOG_LEVELS.has(patch.logging)) {
      return {
        ok: false,
        message: `Unsupported logging level "${patch.logging}".`,
        error: `Unsupported logging level "${patch.logging}".`,
      };
    }
    commandQueue.push(['logging', patch.logging]);
  }

  if (patch.defaults) {
    for (const dir of ['incoming', 'outgoing', 'routed'] as const) {
      const policy = patch.defaults[dir];
      if (policy === undefined) continue;
      if (!VALID_POLICIES.has(policy)) {
        return {
          ok: false,
          message: `Unsupported default policy "${policy}".`,
          error: `Unsupported default policy "${policy}".`,
        };
      }
      commandQueue.push(['default', policy, dir]);
    }
  }

  if (commandQueue.length === 0) {
    return {
      ok: false,
      message: 'No firewall changes requested.',
      error: 'No firewall changes requested.',
    };
  }

  const messages: string[] = [];
  let lastCmd = '';
  for (const args of commandQueue) {
    lastCmd = `sudo ufw ${args.map(formatCliToken).join(' ')}`;
    const res = await runPrivilegedUfw(args, execCtx, sessionId);
    if (!res.ok) {
      const errMsg =
        res.stderr.trim() ||
        res.stdout.trim() ||
        `Command failed: ufw ${args.join(' ')}`;
      return {
        ok: false,
        message: errMsg,
        error: errMsg,
        cliCommand: lastCmd,
        snapshot: await getUfwSnapshot(sessionId),
      };
    }
    if (res.stdout.trim()) {
      messages.push(res.stdout.trim());
    }
  }

  const snapshot = await getUfwSnapshot(sessionId);
  return {
    ok: true,
    message: messages.join(' · ') || 'Firewall configuration updated.',
    cliCommand: lastCmd,
    snapshot,
  };
}
