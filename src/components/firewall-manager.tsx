'use client';

import {
  Fragment,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from 'react';

import type { PortsSnapshot } from '@/lib/types';
import {
  formatCliToken,
  matchesUfwRule,
  validateAndBuildUfwRuleArgs,
} from '@/lib/ufw-parser';
import type {
  AddUfwRuleInput,
  UfwConfigPatchInput,
  UfwInsertMode,
  UfwLogLevel,
  UfwMutationResponse,
  UfwPolicy,
  UfwPolicyDirection,
  UfwRuleAction,
  UfwRuleBuilderMode,
  UfwRuleDirectionInput,
  UfwRuleEntry,
  UfwRuleLogMode,
  UfwSnapshot,
} from '@/lib/ufw-types';

import {
  ActivityIcon,
  AlertTriangleIcon,
  ChevronDownIcon,
  FlameIcon,
  LayersIcon,
  LockIcon,
  PlusIcon,
  PowerOffIcon,
  RefreshIcon,
  SearchIcon,
  SentraShieldIcon,
  SlidersIcon,
  TerminalIcon,
  TrashIcon,
  UnlockIcon,
  XIcon,
} from './icons';

interface ToastItem {
  id: string;
  tone: 'success' | 'error' | 'warning';
  title: string;
  detail: string;
}

interface ConfirmState {
  title: string;
  description: string;
  confirmLabel: string;
  tone: 'danger' | 'warning';
  patch: UfwConfigPatchInput;
}

interface FirewallManagerProps {
  initialSnapshot: UfwSnapshot;
}

const RULE_TEMPLATES: Array<{
  id: string;
  label: string;
  description: string;
  input: AddUfwRuleInput;
}> = [
  {
    id: 'ssh-limit',
    label: 'SSH (22 · Limit)',
    description: 'Rate-limited SSH access on 22/tcp',
    input: {
      mode: 'port',
      action: 'limit',
      direction: 'in',
      port: '22',
      protocol: 'tcp',
      comment: 'SSH rate limit',
    },
  },
  {
    id: 'http',
    label: 'HTTP (80)',
    description: 'Allow incoming HTTP traffic',
    input: {
      mode: 'port',
      action: 'allow',
      direction: 'in',
      port: '80',
      protocol: 'tcp',
      comment: 'HTTP',
    },
  },
  {
    id: 'https',
    label: 'HTTPS (443)',
    description: 'Allow incoming HTTPS traffic',
    input: {
      mode: 'port',
      action: 'allow',
      direction: 'in',
      port: '443',
      protocol: 'tcp',
      comment: 'HTTPS',
    },
  },
  {
    id: 'web-both',
    label: 'Web (80,443)',
    description: 'Allow HTTP & HTTPS on TCP',
    input: {
      mode: 'port',
      action: 'allow',
      direction: 'in',
      port: '80,443',
      protocol: 'tcp',
      comment: 'HTTP and HTTPS',
    },
  },
  {
    id: 'lan-db',
    label: 'Postgres LAN',
    description: 'Allow 5432/tcp from 192.168.0.0/16',
    input: {
      mode: 'custom',
      action: 'allow',
      direction: 'in',
      fromAddress: '192.168.0.0/16',
      toAddress: 'any',
      toPort: '5432',
      protocol: 'tcp',
      comment: 'Postgres LAN',
    },
  },
];

const ACTION_BADGE_STYLES: Record<UfwRuleAction, string> = {
  allow:
    'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:ring-emerald-500/30',
  deny: 'bg-rose-50 text-rose-700 ring-1 ring-rose-200 dark:bg-rose-500/15 dark:text-rose-300 dark:ring-rose-500/30',
  reject:
    'bg-amber-50 text-amber-700 ring-1 ring-amber-200 dark:bg-amber-500/15 dark:text-amber-300 dark:ring-amber-500/30',
  limit:
    'bg-cyan-50 text-cyan-700 ring-1 ring-cyan-200 dark:bg-cyan-500/15 dark:text-cyan-300 dark:ring-cyan-500/30',
};

const POLICY_OPTIONS: UfwPolicy[] = ['deny', 'allow', 'reject'];
const LOG_LEVEL_OPTIONS: UfwLogLevel[] = ['off', 'low', 'medium', 'high', 'full'];

export default function FirewallManager({
  initialSnapshot,
}: FirewallManagerProps) {
  const [snapshot, setSnapshot] = useState<UfwSnapshot>(initialSnapshot);
  const [activeTab, setActiveTab] = useState<'rules' | 'apps' | 'raw'>('rules');
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [isMutating, setIsMutating] = useState(false);
  const [deletingIds, setDeletingIds] = useState<Set<string>>(() => new Set());
  const [fetchError, setFetchError] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  // Filter & selection state
  const [query, setQuery] = useState('');
  const [actionFilter, setActionFilter] = useState<'all' | UfwRuleAction>('all');
  const [directionFilter, setDirectionFilter] = useState<
    'all' | 'in' | 'out' | 'fwd'
  >('all');
  const [ipFilter, setIpFilter] = useState<'all' | 'v4' | 'v6'>('all');
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());

  // Rule builder state
  const [builderOpen, setBuilderOpen] = useState(true);
  const [builderMode, setBuilderMode] = useState<UfwRuleBuilderMode>('port');
  const [ruleAction, setRuleAction] = useState<UfwRuleAction>('allow');
  const [ruleDirection, setRuleDirection] =
    useState<UfwRuleDirectionInput>('in');
  const [insertMode, setInsertMode] = useState<UfwInsertMode>('append');
  const [insertPosition, setInsertPosition] = useState('1');
  const [logMode, setLogMode] = useState<UfwRuleLogMode>('none');
  const [protocol, setProtocol] = useState<'any' | 'tcp' | 'udp'>('tcp');
  const [portInput, setPortInput] = useState('');
  const [fromAddress, setFromAddress] = useState('any');
  const [fromPort, setFromPort] = useState('any');
  const [toAddress, setToAddress] = useState('any');
  const [toPort, setToPort] = useState('');
  const [interfaceIn, setInterfaceIn] = useState('');
  const [interfaceOut, setInterfaceOut] = useState('');
  const [appProfile, setAppProfile] = useState(
    initialSnapshot.appProfiles[0]?.name ?? '',
  );
  const [comment, setComment] = useState('');
  const [isAddingRule, setIsAddingRule] = useState(false);

  // PortGuard live port picker drawer
  const [showPortPicker, setShowPortPicker] = useState(false);
  const [portsSnapshot, setPortsSnapshot] = useState<PortsSnapshot | null>(
    null,
  );
  const [loadingPorts, setLoadingPorts] = useState(false);

  // Auth / Confirm dialogs (reset via useLayoutEffect when <Activity> hides route)
  const [showUnlockModal, setShowUnlockModal] = useState(false);
  const [sudoPassword, setSudoPassword] = useState('');
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [isUnlocking, setIsUnlocking] = useState(false);
  const [confirmState, setConfirmState] = useState<ConfirmState | null>(null);

  const isMountedRef = useRef(true);
  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  useLayoutEffect(() => {
    return () => {
      setShowUnlockModal(false);
      setSudoPassword('');
      setConfirmState(null);
    };
  }, []);

  const canMutate =
    snapshot.privilegeMode === 'root' ||
    snapshot.privilegeMode === 'sudo-nopasswd' ||
    snapshot.privilegeMode === 'sudo-session';

  const pushToast = useCallback(
    (tone: ToastItem['tone'], title: string, detail: string) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      setToasts((prev) => [...prev.slice(-3), { id, tone, title, detail }]);
      setTimeout(() => {
        if (isMountedRef.current) {
          setToasts((prev) => prev.filter((item) => item.id !== id));
        }
      }, 5000);
    },
    [],
  );

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const copyText = useCallback(
    async (text: string, label: string) => {
      try {
        await navigator.clipboard.writeText(text);
        pushToast('success', `Copied ${label}`, text);
      } catch {
        pushToast('error', 'Clipboard unavailable', text);
      }
    },
    [pushToast],
  );

  const syncSelectionWithRules = useCallback((rules: UfwRuleEntry[]) => {
    setSelectedIds((prev) => {
      if (prev.size === 0) return prev;
      const valid = new Set(rules.map((r) => r.id));
      const next = new Set<string>();
      for (const id of prev) {
        if (valid.has(id)) next.add(id);
      }
      return next;
    });
  }, []);

  const refreshFirewall = useCallback(
    async (silent = false) => {
      if (!silent) setIsRefreshing(true);
      try {
        const res = await fetch('/api/firewall', { cache: 'no-store' });
        const data = (await res.json()) as UfwSnapshot & { error?: string };
        if (!res.ok) {
          throw new Error(data.error || 'Failed to inspect UFW status.');
        }
        if (!isMountedRef.current) return;
        setSnapshot(data);
        setFetchError(null);
        syncSelectionWithRules(data.rules);
        if (!appProfile && data.appProfiles.length > 0) {
          setAppProfile(data.appProfiles[0].name);
        }
      } catch (err) {
        if (!isMountedRef.current) return;
        setFetchError(
          err instanceof Error ? err.message : 'Unable to fetch UFW status.',
        );
      } finally {
        if (isMountedRef.current && !silent) {
          setIsRefreshing(false);
        }
      }
    },
    [appProfile, syncSelectionWithRules],
  );

  const loadListeningPorts = useCallback(async () => {
    setLoadingPorts(true);
    try {
      const res = await fetch('/api/ports', { cache: 'no-store' });
      const data = (await res.json()) as PortsSnapshot & { error?: string };
      if (!res.ok) {
        throw new Error(data.error || 'Failed to fetch listening ports.');
      }
      if (!isMountedRef.current) return;
      setPortsSnapshot(data);
    } catch (err) {
      if (!isMountedRef.current) return;
      pushToast(
        'error',
        'Could not load PortGuard sockets',
        err instanceof Error ? err.message : 'Unknown error.',
      );
    } finally {
      if (isMountedRef.current) {
        setLoadingPorts(false);
      }
    }
  }, [pushToast]);

  const togglePortPicker = () => {
    const next = !showPortPicker;
    setShowPortPicker(next);
    if (next) {
      void loadListeningPorts();
    }
  };

  const currentRuleInput: AddUfwRuleInput = useMemo(() => {
    const parsedPos = Number(insertPosition);
    return {
      mode: builderMode,
      action: ruleAction,
      direction: ruleDirection,
      insertMode,
      insertPosition:
        insertMode === 'insert' && Number.isInteger(parsedPos)
          ? parsedPos
          : undefined,
      logMode,
      protocol,
      port: portInput,
      fromAddress,
      fromPort,
      toAddress,
      toPort,
      interfaceIn,
      interfaceOut,
      appProfile,
      comment,
    };
  }, [
    appProfile,
    builderMode,
    comment,
    fromAddress,
    fromPort,
    insertMode,
    insertPosition,
    interfaceIn,
    interfaceOut,
    logMode,
    portInput,
    protocol,
    ruleAction,
    ruleDirection,
    toAddress,
    toPort,
  ]);

  const rulePreviewResult = useMemo(
    () => validateAndBuildUfwRuleArgs(currentRuleInput),
    [currentRuleInput],
  );

  const filteredRules = useMemo(
    () =>
      snapshot.rules.filter((rule) =>
        matchesUfwRule(rule, query, actionFilter, directionFilter, ipFilter),
      ),
    [actionFilter, directionFilter, ipFilter, query, snapshot.rules],
  );

  const selectedVisibleRules = useMemo(
    () => filteredRules.filter((rule) => selectedIds.has(rule.id)),
    [filteredRules, selectedIds],
  );

  const hasSshAllowRule = useMemo(
    () =>
      snapshot.rules.some(
        (rule) =>
          (rule.action === 'allow' || rule.action === 'limit') &&
          (/\b22(?:\/tcp)?\b/.test(rule.to) ||
            /\bssh\b/i.test(rule.to) ||
            /\bopenssh\b/i.test(rule.appProfile ?? '')),
      ),
    [snapshot.rules],
  );

  const handleUnlockSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!sudoPassword.trim()) {
      setUnlockError('Enter your sudo password.');
      return;
    }

    setUnlockError(null);
    setIsUnlocking(true);
    try {
      const res = await fetch('/api/firewall/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: sudoPassword }),
      });
      const data = (await res.json()) as {
        ok: boolean;
        error?: string;
        message?: string;
        snapshot?: UfwSnapshot;
      };
      if (!res.ok || !data.ok) {
        throw new Error(data.error || 'Incorrect sudo password.');
      }
      if (!isMountedRef.current) return;
      if (data.snapshot) {
        setSnapshot(data.snapshot);
        syncSelectionWithRules(data.snapshot.rules);
      }
      setSudoPassword('');
      setShowUnlockModal(false);
      pushToast(
        'success',
        'Sudo session unlocked',
        'Live UFW inspection and rule mutations enabled for 15 minutes.',
      );
    } catch (err) {
      if (!isMountedRef.current) return;
      setUnlockError(
        err instanceof Error ? err.message : 'Sudo authentication failed.',
      );
    } finally {
      if (isMountedRef.current) {
        setIsUnlocking(false);
      }
    }
  };

  const handleLockSession = async () => {
    setIsMutating(true);
    try {
      const res = await fetch('/api/firewall/auth', { method: 'DELETE' });
      const data = (await res.json()) as { snapshot?: UfwSnapshot };
      if (!isMountedRef.current) return;
      if (data.snapshot) {
        setSnapshot(data.snapshot);
        setSelectedIds(new Set());
      }
      pushToast('warning', 'Sudo session locked', 'Cleared in-memory credentials.');
    } finally {
      if (isMountedRef.current) {
        setIsMutating(false);
      }
    }
  };

  const applyConfigPatch = async (
    patch: UfwConfigPatchInput,
    successTitle: string,
  ) => {
    setIsMutating(true);
    try {
      const res = await fetch('/api/firewall', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      const data = (await res.json()) as UfwMutationResponse;
      if (data.snapshot && isMountedRef.current) {
        setSnapshot(data.snapshot);
        syncSelectionWithRules(data.snapshot.rules);
      }
      if (!res.ok || !data.ok) {
        throw new Error(data.error || data.message || 'UFW update failed.');
      }
      if (!isMountedRef.current) return;
      pushToast('success', successTitle, data.message);
    } catch (err) {
      if (!isMountedRef.current) return;
      pushToast(
        'error',
        'Firewall update failed',
        err instanceof Error ? err.message : 'Unexpected error.',
      );
    } finally {
      if (isMountedRef.current) {
        setIsMutating(false);
      }
    }
  };

  const submitRule = async (input: AddUfwRuleInput, label?: string) => {
    if (!canMutate) {
      setShowUnlockModal(true);
      return false;
    }

    setIsAddingRule(true);
    try {
      const res = await fetch('/api/firewall/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      });
      const data = (await res.json()) as UfwMutationResponse;
      if (data.snapshot && isMountedRef.current) {
        setSnapshot(data.snapshot);
        syncSelectionWithRules(data.snapshot.rules);
      }
      if (!res.ok || !data.ok) {
        throw new Error(data.error || data.message || 'Failed to add rule.');
      }
      if (!isMountedRef.current) return true;
      pushToast(
        'success',
        label ? `Added ${label}` : 'Firewall rule added',
        data.cliCommand ? `${data.message} (${data.cliCommand})` : data.message,
      );
      return true;
    } catch (err) {
      if (!isMountedRef.current) return false;
      pushToast(
        'error',
        'Could not add rule',
        err instanceof Error ? err.message : 'Unexpected error.',
      );
      return false;
    } finally {
      if (isMountedRef.current) {
        setIsAddingRule(false);
      }
    }
  };

  const handleBuilderSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!rulePreviewResult.ok) {
      pushToast('error', 'Invalid rule input', rulePreviewResult.error);
      return;
    }
    const ok = await submitRule(currentRuleInput);
    if (ok && isMountedRef.current) {
      setComment('');
      if (builderMode === 'port') setPortInput('');
      if (builderMode === 'custom') setToPort('');
    }
  };

  const executeDeleteRules = async (rules: UfwRuleEntry[]) => {
    if (rules.length === 0) return;
    if (!canMutate) {
      setShowUnlockModal(true);
      return;
    }

    const ids = rules.map((r) => r.id);
    setDeletingIds((prev) => {
      const next = new Set(prev);
      for (const id of ids) next.add(id);
      return next;
    });

    try {
      const numbered = rules
        .map((r) => r.number)
        .filter((n): n is number => n !== null && n >= 1);

      const payload =
        numbered.length === rules.length
          ? { numbers: numbered }
          : {
              commands: rules
                .map((r) => r.command ?? r.raw)
                .filter((cmd) => Boolean(cmd)),
            };

      const res = await fetch('/api/firewall/rules', {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as UfwMutationResponse;

      if (data.snapshot && isMountedRef.current) {
        setSnapshot(data.snapshot);
        syncSelectionWithRules(data.snapshot.rules);
      }

      if (!res.ok || !data.ok) {
        throw new Error(data.error || data.message || 'Delete failed.');
      }

      if (!isMountedRef.current) return;
      setSelectedIds((prev) => {
        const next = new Set(prev);
        for (const id of ids) next.delete(id);
        return next;
      });
      pushToast('success', 'Rule(s) deleted', data.message);
    } catch (err) {
      if (!isMountedRef.current) return;
      pushToast(
        'error',
        'Delete failed',
        err instanceof Error ? err.message : 'Unexpected error.',
      );
    } finally {
      if (isMountedRef.current) {
        setDeletingIds((prev) => {
          const next = new Set(prev);
          for (const id of ids) next.delete(id);
          return next;
        });
      }
    }
  };

  const applyTemplateToBuilder = (input: AddUfwRuleInput) => {
    setBuilderOpen(true);
    setBuilderMode(input.mode);
    setRuleAction(input.action);
    setRuleDirection(input.direction ?? 'in');
    setProtocol(input.protocol ?? 'any');
    setLogMode(input.logMode ?? 'none');
    setInsertMode(input.insertMode ?? 'append');
    setPortInput(input.port ?? '');
    setFromAddress(input.fromAddress ?? 'any');
    setFromPort(input.fromPort ?? 'any');
    setToAddress(input.toAddress ?? 'any');
    setToPort(input.toPort ?? '');
    setInterfaceIn(input.interfaceIn ?? '');
    setInterfaceOut(input.interfaceOut ?? '');
    setComment(input.comment ?? '');
    if (input.appProfile) setAppProfile(input.appProfile);
  };

  const handleToggleFirewall = () => {
    if (!canMutate) {
      setShowUnlockModal(true);
      return;
    }

    if (snapshot.active) {
      setConfirmState({
        title: 'Disable UFW Firewall?',
        description:
          'Disabling UFW stops packet filtering immediately and sets ENABLED=no on boot. Your existing rules will remain saved.',
        confirmLabel: 'Disable Firewall',
        tone: 'warning',
        patch: { enabled: false },
      });
      return;
    }

    if (!hasSshAllowRule) {
      setConfirmState({
        title: 'Enable UFW Without an SSH Rule?',
        description:
          'No allow/limit rule for port 22 (SSH) was detected. If you are connected remotely over SSH and default incoming policy is DENY, enabling UFW could disconnect your session.',
        confirmLabel: 'Enable Firewall',
        tone: 'warning',
        patch: { enabled: true },
      });
      return;
    }

    void applyConfigPatch({ enabled: true }, 'Firewall enabled');
  };

  const handleRequestReset = () => {
    if (!canMutate) {
      setShowUnlockModal(true);
      return;
    }
    setConfirmState({
      title: 'Reset All UFW Rules?',
      description:
        'This disables UFW and removes all custom user rules, resetting policies back to installed defaults (`ufw --force reset`).',
      confirmLabel: 'Reset Firewall',
      tone: 'danger',
      patch: { action: 'reset' },
    });
  };

  const handlePolicyChange = (
    dir: UfwPolicyDirection,
    policy: UfwPolicy,
  ) => {
    if (!canMutate) {
      setShowUnlockModal(true);
      return;
    }
    void applyConfigPatch(
      { defaults: { [dir]: policy } },
      `Default ${dir} policy set to ${policy}`,
    );
  };

  const handleLogLevelChange = (level: UfwLogLevel) => {
    if (!canMutate) {
      setShowUnlockModal(true);
      return;
    }
    void applyConfigPatch(
      { logging: level },
      `UFW logging set to ${level}`,
    );
  };

  const toggleSelectAllVisible = () => {
    if (filteredRules.length === 0) return;
    const allSelected = filteredRules.every((r) => selectedIds.has(r.id));
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allSelected) {
        for (const r of filteredRules) next.delete(r.id);
      } else {
        for (const r of filteredRules) next.add(r.id);
      }
      return next;
    });
  };

  const toggleSelectOne = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleExpanded = (id: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const allVisibleSelected =
    filteredRules.length > 0 &&
    filteredRules.every((r) => selectedIds.has(r.id));

  const hasActiveFilter =
    query.trim().length > 0 ||
    actionFilter !== 'all' ||
    directionFilter !== 'all' ||
    ipFilter !== 'all';

  const sudoersSnippet = `echo "${snapshot.currentUser} ALL=(root) NOPASSWD: ${snapshot.ufwPath ?? '/usr/sbin/ufw'}" | sudo tee /etc/sudoers.d/sentra-ufw && sudo chmod 0440 /etc/sudoers.d/sentra-ufw`;

  const effectiveActive = snapshot.active ?? snapshot.configuredEnabled;

  return (
    <div className="bg-slate-50 text-slate-900 dark:bg-zinc-950 dark:text-zinc-100">
      <div className="mx-auto flex w-full max-w-7xl flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
        {/* Header Bar */}
        <header className="flex flex-col gap-4 rounded-2xl border border-slate-200/80 bg-white/90 p-5 shadow-xs backdrop-blur-sm dark:border-zinc-800 dark:bg-zinc-900/80 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-amber-600 text-white shadow-sm dark:bg-amber-500/15 dark:text-amber-400 dark:ring-1 dark:ring-amber-500/30">
              <FlameIcon className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-xl font-semibold tracking-tight text-slate-950 dark:text-zinc-50">
                  Firewall Manager
                </h1>

                {snapshot.installed ? (
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ${
                      effectiveActive
                        ? 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-500/25'
                        : 'bg-slate-100 text-slate-600 ring-1 ring-slate-200 dark:bg-zinc-800 dark:text-zinc-300 dark:ring-zinc-700'
                    }`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        effectiveActive ? 'bg-emerald-500' : 'bg-slate-400'
                      }`}
                    />
                    {snapshot.active === null
                      ? effectiveActive
                        ? 'Boot Enabled (Unverified)'
                        : 'Boot Disabled'
                      : snapshot.active
                        ? 'UFW Active'
                        : 'UFW Inactive'}
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 rounded-full bg-rose-50 px-2.5 py-0.5 text-xs font-medium text-rose-700 ring-1 ring-rose-200 dark:bg-rose-500/10 dark:text-rose-300">
                    UFW Not Installed
                  </span>
                )}

                {snapshot.privilegeMode === 'root' && (
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2.5 py-0.5 text-xs font-medium text-emerald-700 ring-1 ring-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-500/25">
                    <SentraShieldIcon className="h-3 w-3" />
                    root
                  </span>
                )}
                {snapshot.privilegeMode === 'sudo-nopasswd' && (
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2.5 py-0.5 text-xs font-medium text-emerald-700 ring-1 ring-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-500/25">
                    <SentraShieldIcon className="h-3 w-3" />
                    sudo (NOPASSWD)
                  </span>
                )}
                {snapshot.privilegeMode === 'sudo-session' && (
                  <span className="inline-flex items-center gap-1.5 rounded-full bg-cyan-50 px-2.5 py-0.5 text-xs font-medium text-cyan-700 ring-1 ring-cyan-200 dark:bg-cyan-500/15 dark:text-cyan-300 dark:ring-cyan-500/30">
                    <UnlockIcon className="h-3 w-3" />
                    Unlocked
                  </span>
                )}
                {snapshot.privilegeMode === 'unprivileged' && (
                  <span className="inline-flex items-center gap-1 rounded-full bg-amber-50 px-2.5 py-0.5 text-xs font-medium text-amber-700 ring-1 ring-amber-200 dark:bg-amber-500/15 dark:text-amber-300 dark:ring-amber-500/30">
                    <LockIcon className="h-3 w-3" />
                    Privileges Required
                  </span>
                )}
              </div>

              <p className="mt-1 text-xs text-slate-500 dark:text-zinc-400">
                <span className="font-mono">{snapshot.hostname}</span>
                {' · '}
                user <span className="font-mono">{snapshot.currentUser}</span>
                {snapshot.ufwVersion && (
                  <>
                    {' · '}
                    <span className="font-mono">ufw {snapshot.ufwVersion}</span>
                  </>
                )}
                {snapshot.ipv6Enabled !== null && (
                  <>
                    {' · '}
                    <span>
                      IPv6 {snapshot.ipv6Enabled ? 'enabled' : 'disabled'}
                    </span>
                  </>
                )}
                {' · '}
                <span suppressHydrationWarning>
                  updated{' '}
                  {new Date(snapshot.collectedAt).toLocaleTimeString([], {
                    hour: '2-digit',
                    minute: '2-digit',
                    second: '2-digit',
                  })}
                </span>
              </p>
            </div>
          </div>

          {/* Right Controls */}
          <div className="flex flex-wrap items-center gap-2">
            {snapshot.privilegeMode === 'unprivileged' && snapshot.installed && (
              <button
                type="button"
                onClick={() => setShowUnlockModal(true)}
                className="inline-flex items-center gap-1.5 rounded-xl bg-amber-600 px-3 py-2 text-xs font-semibold text-white shadow-xs transition hover:bg-amber-700 dark:bg-amber-600 dark:hover:bg-amber-500"
              >
                <UnlockIcon className="h-3.5 w-3.5" />
                Unlock with Sudo
              </button>
            )}

            {snapshot.privilegeMode === 'sudo-session' && (
              <button
                type="button"
                onClick={() => void handleLockSession()}
                disabled={isMutating}
                className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-200 bg-cyan-50 px-3 py-2 text-xs font-medium text-cyan-800 transition hover:bg-cyan-100 disabled:opacity-60 dark:border-cyan-500/30 dark:bg-cyan-500/15 dark:text-cyan-200"
              >
                <LockIcon className="h-3.5 w-3.5" />
                Lock Sudo
              </button>
            )}

            {snapshot.installed && (
              <>
                <button
                  type="button"
                  onClick={handleToggleFirewall}
                  disabled={!canMutate || isMutating}
                  className={`inline-flex items-center gap-1.5 rounded-xl px-3 py-2 text-xs font-semibold shadow-xs transition disabled:cursor-not-allowed disabled:opacity-50 ${
                    snapshot.active
                      ? 'border border-rose-200 bg-rose-50 text-rose-700 hover:bg-rose-100 dark:border-rose-500/35 dark:bg-rose-500/15 dark:text-rose-300 dark:hover:bg-rose-500/25'
                      : 'bg-emerald-600 text-white hover:bg-emerald-700'
                  }`}
                >
                  <PowerOffIcon className="h-3.5 w-3.5" />
                  {snapshot.active ? 'Disable UFW' : 'Enable UFW'}
                </button>

                <button
                  type="button"
                  onClick={() =>
                    void applyConfigPatch(
                      { action: 'reload' },
                      'UFW firewall reloaded',
                    )
                  }
                  disabled={!canMutate || isMutating || !snapshot.active}
                  title="Reload active firewall rules"
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 shadow-xs transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-100 dark:hover:bg-zinc-700"
                >
                  Reload
                </button>

                <button
                  type="button"
                  onClick={handleRequestReset}
                  disabled={!canMutate || isMutating}
                  title="Disable and reset all rules to defaults"
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-rose-600 shadow-xs transition hover:bg-rose-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-zinc-700 dark:bg-zinc-800 dark:text-rose-400 dark:hover:bg-rose-950/40"
                >
                  Reset
                </button>
              </>
            )}

            <button
              type="button"
              onClick={() => void refreshFirewall(false)}
              disabled={isRefreshing}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 shadow-xs transition hover:bg-slate-50 disabled:opacity-60 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-100 dark:hover:bg-zinc-700"
            >
              <RefreshIcon
                className={`h-3.5 w-3.5 ${isRefreshing ? 'animate-spin' : ''}`}
              />
              Refresh
            </button>
          </div>
        </header>

        {/* Unprivileged Guidance Banner */}
        {snapshot.privilegeMode === 'unprivileged' && snapshot.installed && (
          <section className="flex flex-col gap-3 rounded-2xl border border-amber-300/80 bg-amber-50/70 p-4 dark:border-amber-500/30 dark:bg-amber-950/20">
            <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
              <div className="flex items-start gap-3">
                <AlertTriangleIcon className="mt-0.5 h-5 w-5 shrink-0 text-amber-600 dark:text-amber-400" />
                <div>
                  <h2 className="text-sm font-semibold text-amber-950 dark:text-amber-200">
                    Elevated privileges required for live UFW rule inspection &amp; edits
                  </h2>
                  <p className="mt-0.5 text-xs text-amber-800/90 dark:text-amber-300/90">
                    System defaults and {snapshot.appProfiles.length} app
                    profile(s) were loaded from{' '}
                    <code className="font-mono">/etc/ufw</code>. Unlock this
                    session with your sudo password, or allow passwordless{' '}
                    <code className="font-mono">ufw</code> execution via{' '}
                    <code className="font-mono">sudoers.d</code>.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowUnlockModal(true)}
                className="inline-flex shrink-0 items-center justify-center gap-1.5 rounded-xl bg-amber-600 px-3.5 py-2 text-xs font-semibold text-white shadow-xs transition hover:bg-amber-700"
              >
                <UnlockIcon className="h-3.5 w-3.5" />
                Unlock Session
              </button>
            </div>

            <div className="flex flex-col gap-1.5 rounded-xl border border-amber-200/80 bg-white/80 p-3 dark:border-amber-500/20 dark:bg-zinc-900/70 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0">
                <span className="text-[11px] font-medium uppercase tracking-wide text-slate-500 dark:text-zinc-400">
                  Optional Zero-Prompt Sudoers Setup
                </span>
                <p className="mt-0.5 truncate font-mono text-xs text-slate-800 dark:text-zinc-200">
                  {sudoersSnippet}
                </p>
              </div>
              <button
                type="button"
                onClick={() => void copyText(sudoersSnippet, 'sudoers command')}
                className="shrink-0 self-start rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200 sm:self-center"
              >
                Copy Command
              </button>
            </div>
          </section>
        )}

        {/* KPI & Policy Strip */}
        <section className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-200/80 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900/70">
            <p className="text-xs font-medium text-slate-500 dark:text-zinc-400">
              {snapshot.rulesSource === 'show-added'
                ? 'Configured Rules (Inactive)'
                : 'Active Firewall Rules'}
            </p>
            <div className="mt-1.5 flex items-baseline justify-between gap-2">
              <span className="font-mono text-2xl font-semibold">
                {canMutate ? snapshot.counts.total : '—'}
              </span>
              <span className="font-mono text-[11px] text-slate-500 dark:text-zinc-400">
                {canMutate
                  ? `${snapshot.counts.allow} allow · ${snapshot.counts.deny + snapshot.counts.reject} block`
                  : 'Locked'}
              </span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200/80 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900/70">
            <div className="flex items-center justify-between gap-2">
              <p className="text-xs font-medium text-slate-500 dark:text-zinc-400">
                Default Incoming
              </p>
              <SlidersIcon className="h-3.5 w-3.5 text-slate-400 dark:text-zinc-500" />
            </div>
            <div className="mt-2 flex items-center justify-between gap-2">
              <select
                aria-label="Default incoming policy"
                value={snapshot.defaults.incoming ?? 'deny'}
                disabled={!canMutate || isMutating || !snapshot.installed}
                onChange={(e) =>
                  handlePolicyChange('incoming', e.target.value as UfwPolicy)
                }
                className="w-full rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono text-xs font-semibold uppercase text-slate-900 outline-none focus:border-cyan-500 disabled:opacity-60 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
              >
                {POLICY_OPTIONS.map((p) => (
                  <option key={p} value={p} className="dark:bg-zinc-900">
                    {p.toUpperCase()}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200/80 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900/70">
            <div className="flex items-center justify-between gap-2">
              <p className="text-xs font-medium text-slate-500 dark:text-zinc-400">
                Default Outgoing
              </p>
              <SlidersIcon className="h-3.5 w-3.5 text-slate-400 dark:text-zinc-500" />
            </div>
            <div className="mt-2 flex items-center justify-between gap-2">
              <select
                aria-label="Default outgoing policy"
                value={snapshot.defaults.outgoing ?? 'allow'}
                disabled={!canMutate || isMutating || !snapshot.installed}
                onChange={(e) =>
                  handlePolicyChange('outgoing', e.target.value as UfwPolicy)
                }
                className="w-full rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono text-xs font-semibold uppercase text-slate-900 outline-none focus:border-cyan-500 disabled:opacity-60 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
              >
                {POLICY_OPTIONS.map((p) => (
                  <option key={p} value={p} className="dark:bg-zinc-900">
                    {p.toUpperCase()}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200/80 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900/70">
            <div className="flex items-center justify-between gap-2">
              <p className="text-xs font-medium text-slate-500 dark:text-zinc-400">
                Routed &amp; Logging
              </p>
              {snapshot.defaults.routedForwardingDisabled && (
                <span
                  title="Kernel IP forwarding is off; routed policy is inactive"
                  className="text-[10px] font-medium text-slate-400 dark:text-zinc-500"
                >
                  fwd off
                </span>
              )}
            </div>
            <div className="mt-2 grid grid-cols-2 gap-1.5">
              <select
                aria-label="Default routed policy"
                value={snapshot.defaults.routed ?? 'deny'}
                disabled={!canMutate || isMutating || !snapshot.installed}
                onChange={(e) =>
                  handlePolicyChange('routed', e.target.value as UfwPolicy)
                }
                className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-xs font-semibold uppercase text-slate-900 outline-none focus:border-cyan-500 disabled:opacity-60 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
              >
                {POLICY_OPTIONS.map((p) => (
                  <option key={p} value={p} className="dark:bg-zinc-900">
                    {p.toUpperCase()}
                  </option>
                ))}
              </select>

              <select
                aria-label="UFW logging level"
                value={
                  snapshot.logging.level === 'unknown'
                    ? 'low'
                    : snapshot.logging.level
                }
                disabled={!canMutate || isMutating || !snapshot.installed}
                onChange={(e) =>
                  handleLogLevelChange(e.target.value as UfwLogLevel)
                }
                className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-xs font-semibold text-slate-900 outline-none focus:border-cyan-500 disabled:opacity-60 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
              >
                {LOG_LEVEL_OPTIONS.map((lvl) => (
                  <option key={lvl} value={lvl} className="dark:bg-zinc-900">
                    log:{lvl}
                  </option>
                ))}
              </select>
            </div>
          </div>
        </section>

        {/* Sub-view Switcher */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div
            className="inline-flex rounded-xl border border-slate-200 bg-white p-1 text-xs shadow-xs dark:border-zinc-800 dark:bg-zinc-900"
            role="tablist"
            aria-label="Firewall Manager sections"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'rules'}
              onClick={() => setActiveTab('rules')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-medium transition ${
                activeTab === 'rules'
                  ? 'bg-slate-900 text-white dark:bg-zinc-800 dark:text-zinc-50'
                  : 'text-slate-600 hover:text-slate-900 dark:text-zinc-400 dark:hover:text-zinc-100'
              }`}
            >
              <FlameIcon className="h-3.5 w-3.5" />
              Rules &amp; Builder ({snapshot.rules.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'apps'}
              onClick={() => setActiveTab('apps')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-medium transition ${
                activeTab === 'apps'
                  ? 'bg-slate-900 text-white dark:bg-zinc-800 dark:text-zinc-50'
                  : 'text-slate-600 hover:text-slate-900 dark:text-zinc-400 dark:hover:text-zinc-100'
              }`}
            >
              <LayersIcon className="h-3.5 w-3.5" />
              App Profiles ({snapshot.appProfiles.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'raw'}
              onClick={() => setActiveTab('raw')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-medium transition ${
                activeTab === 'raw'
                  ? 'bg-slate-900 text-white dark:bg-zinc-800 dark:text-zinc-50'
                  : 'text-slate-600 hover:text-slate-900 dark:text-zinc-400 dark:hover:text-zinc-100'
              }`}
            >
              <TerminalIcon className="h-3.5 w-3.5" />
              CLI Output
            </button>
          </div>

          {snapshot.counts.v6 > 0 && (
            <span className="font-mono text-xs text-slate-500 dark:text-zinc-400">
              {snapshot.counts.v4} IPv4 · {snapshot.counts.v6} IPv6 rules
            </span>
          )}
        </div>

        {fetchError && (
          <div className="rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-800 dark:border-rose-500/30 dark:bg-rose-950/30 dark:text-rose-200">
            {fetchError}
          </div>
        )}

        {activeTab === 'rules' && (
          <>
            {/* Add Rule Builder Card */}
            <section className="rounded-2xl border border-slate-200/80 bg-white p-4 shadow-xs dark:border-zinc-800 dark:bg-zinc-900/80">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={() => setBuilderOpen((prev) => !prev)}
                  className="inline-flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-zinc-100"
                >
                  <PlusIcon className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
                  Add Firewall Rule
                  <ChevronDownIcon
                    className={`h-4 w-4 text-slate-400 transition-transform ${
                      builderOpen ? 'rotate-180' : ''
                    }`}
                  />
                </button>

                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="mr-1 text-xs font-medium text-slate-400 dark:text-zinc-500">
                    Templates:
                  </span>
                  {RULE_TEMPLATES.map((tpl) => (
                    <button
                      key={tpl.id}
                      type="button"
                      title={tpl.description}
                      onClick={() => applyTemplateToBuilder(tpl.input)}
                      className="rounded-lg bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-700 transition hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-300 dark:hover:bg-zinc-700"
                    >
                      {tpl.label}
                    </button>
                  ))}
                  <button
                    type="button"
                    onClick={togglePortPicker}
                    aria-expanded={showPortPicker}
                    className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                      showPortPicker
                        ? 'bg-cyan-600 text-white dark:bg-cyan-500/20 dark:text-cyan-300 dark:ring-1 dark:ring-cyan-500/40'
                        : 'border border-cyan-200 bg-cyan-50 text-cyan-800 hover:bg-cyan-100 dark:border-cyan-500/30 dark:bg-cyan-500/10 dark:text-cyan-300'
                    }`}
                  >
                    <ActivityIcon className="h-3.5 w-3.5" />
                    From PortGuard
                  </button>
                </div>
              </div>

              {/* PortGuard Live Listening Ports Picker */}
              {showPortPicker && (
                <div className="mt-3 rounded-xl border border-cyan-200/80 bg-cyan-50/40 p-3 dark:border-cyan-500/25 dark:bg-cyan-950/15">
                  <div className="mb-2 flex items-center justify-between gap-2">
                    <p className="text-xs font-semibold text-cyan-900 dark:text-cyan-200">
                      Active Listening Ports (from PortGuard) — click to prefill or create rule
                    </p>
                    <button
                      type="button"
                      onClick={() => void loadListeningPorts()}
                      disabled={loadingPorts}
                      className="text-xs font-medium text-cyan-700 hover:underline dark:text-cyan-300"
                    >
                      {loadingPorts ? 'Loading…' : 'Reload Ports'}
                    </button>
                  </div>

                  {loadingPorts && !portsSnapshot ? (
                    <p className="text-xs text-slate-500 dark:text-zinc-400">
                      Inspecting local sockets…
                    </p>
                  ) : portsSnapshot && portsSnapshot.entries.length > 0 ? (
                    <div className="grid max-h-52 gap-2 overflow-y-auto sm:grid-cols-2 lg:grid-cols-3">
                      {portsSnapshot.entries.map((entry) => (
                        <div
                          key={entry.id}
                          className="flex items-center justify-between gap-2 rounded-lg border border-slate-200/90 bg-white px-2.5 py-2 text-xs dark:border-zinc-800 dark:bg-zinc-900"
                        >
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <span className="font-mono font-semibold text-slate-900 dark:text-zinc-100">
                                {entry.port}/{entry.protocol}
                              </span>
                              <span
                                className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                                  entry.exposure === 'loopback'
                                    ? 'bg-slate-100 text-slate-600 dark:bg-zinc-800 dark:text-zinc-400'
                                    : 'bg-amber-50 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300'
                                }`}
                              >
                                {entry.exposure === 'loopback'
                                  ? 'loopback'
                                  : entry.exposure === 'all-interfaces'
                                    ? '0.0.0.0 / ::'
                                    : 'LAN'}
                              </span>
                            </div>
                            <p className="truncate text-[11px] text-slate-500 dark:text-zinc-400">
                              {entry.appLabel}
                            </p>
                          </div>

                          <div className="flex shrink-0 items-center gap-1">
                            <button
                              type="button"
                              onClick={() =>
                                applyTemplateToBuilder({
                                  mode: 'port',
                                  action: 'allow',
                                  direction: 'in',
                                  port: String(entry.port),
                                  protocol: entry.protocol,
                                  comment: entry.appLabel.slice(0, 60),
                                })
                              }
                              className="rounded bg-emerald-50 px-2 py-1 text-[11px] font-semibold text-emerald-700 hover:bg-emerald-100 dark:bg-emerald-500/15 dark:text-emerald-300"
                            >
                              Allow
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                applyTemplateToBuilder({
                                  mode: 'port',
                                  action: 'deny',
                                  direction: 'in',
                                  port: String(entry.port),
                                  protocol: entry.protocol,
                                  comment: entry.appLabel.slice(0, 60),
                                })
                              }
                              className="rounded bg-rose-50 px-2 py-1 text-[11px] font-semibold text-rose-700 hover:bg-rose-100 dark:bg-rose-500/15 dark:text-rose-300"
                            >
                              Deny
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-slate-500 dark:text-zinc-400">
                      No listening sockets returned.
                    </p>
                  )}
                </div>
              )}

              {builderOpen && (
                <form
                  onSubmit={handleBuilderSubmit}
                  className="mt-4 flex flex-col gap-3 border-t border-slate-100 pt-4 dark:border-zinc-800"
                >
                  {/* Row 1: Builder Mode + Action + Direction */}
                  <div className="flex flex-wrap items-center gap-3">
                    <div
                      className="inline-flex rounded-xl border border-slate-200 bg-slate-50 p-1 text-xs dark:border-zinc-800 dark:bg-zinc-950"
                      role="group"
                      aria-label="Rule builder mode"
                    >
                      {(
                        [
                          { id: 'port', label: 'Port / Range' },
                          { id: 'custom', label: 'Custom / IP & Interface' },
                          { id: 'app', label: 'App Profile' },
                        ] as const
                      ).map((m) => (
                        <button
                          key={m.id}
                          type="button"
                          onClick={() => setBuilderMode(m.id)}
                          aria-pressed={builderMode === m.id}
                          className={`rounded-lg px-2.5 py-1 font-medium transition ${
                            builderMode === m.id
                              ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-50'
                              : 'text-slate-500 hover:text-slate-800 dark:text-zinc-400 dark:hover:text-zinc-200'
                          }`}
                        >
                          {m.label}
                        </button>
                      ))}
                    </div>

                    <div
                      className="inline-flex rounded-xl border border-slate-200 bg-slate-50 p-1 text-xs dark:border-zinc-800 dark:bg-zinc-950"
                      role="group"
                      aria-label="Rule action"
                    >
                      {(['allow', 'deny', 'reject', 'limit'] as const).map(
                        (act) => (
                          <button
                            key={act}
                            type="button"
                            onClick={() => setRuleAction(act)}
                            aria-pressed={ruleAction === act}
                            className={`rounded-lg px-2.5 py-1 font-semibold uppercase transition ${
                              ruleAction === act
                                ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-50'
                                : 'text-slate-500 hover:text-slate-800 dark:text-zinc-400 dark:hover:text-zinc-200'
                            }`}
                          >
                            {act}
                          </button>
                        ),
                      )}
                    </div>

                    <div
                      className="inline-flex rounded-xl border border-slate-200 bg-slate-50 p-1 text-xs dark:border-zinc-800 dark:bg-zinc-950"
                      role="group"
                      aria-label="Rule direction"
                    >
                      {(
                        [
                          { id: 'in', label: 'Incoming' },
                          { id: 'out', label: 'Outgoing' },
                          { id: 'route', label: 'Route' },
                        ] as const
                      ).map((dir) => (
                        <button
                          key={dir.id}
                          type="button"
                          onClick={() => setRuleDirection(dir.id)}
                          aria-pressed={ruleDirection === dir.id}
                          className={`rounded-lg px-2.5 py-1 font-medium transition ${
                            ruleDirection === dir.id
                              ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-50'
                              : 'text-slate-500 hover:text-slate-800 dark:text-zinc-400 dark:hover:text-zinc-200'
                          }`}
                        >
                          {dir.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* Row 2: Mode-specific fields */}
                  {builderMode === 'port' && (
                    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          Port, List, or Range
                        </span>
                        <input
                          type="text"
                          value={portInput}
                          onChange={(e) => setPortInput(e.target.value)}
                          placeholder="e.g. 22, 80,443, or 3000:3010"
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 placeholder:font-sans placeholder:text-xs placeholder:text-slate-400 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        />
                      </label>

                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          Protocol
                        </span>
                        <select
                          value={protocol}
                          onChange={(e) =>
                            setProtocol(
                              e.target.value as 'any' | 'tcp' | 'udp',
                            )
                          }
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        >
                          <option value="tcp" className="dark:bg-zinc-900">
                            TCP
                          </option>
                          <option value="udp" className="dark:bg-zinc-900">
                            UDP
                          </option>
                          <option value="any" className="dark:bg-zinc-900">
                            Any (TCP + UDP)
                          </option>
                        </select>
                      </label>

                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          Logging
                        </span>
                        <select
                          value={logMode}
                          onChange={(e) =>
                            setLogMode(e.target.value as UfwRuleLogMode)
                          }
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        >
                          <option value="none" className="dark:bg-zinc-900">
                            No per-rule log
                          </option>
                          <option value="log" className="dark:bg-zinc-900">
                            log (new connections)
                          </option>
                          <option value="log-all" className="dark:bg-zinc-900">
                            log-all (all packets)
                          </option>
                        </select>
                      </label>

                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          Comment (Optional)
                        </span>
                        <input
                          type="text"
                          value={comment}
                          onChange={(e) => setComment(e.target.value)}
                          placeholder="e.g. App API access"
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 placeholder:text-xs placeholder:text-slate-400 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        />
                      </label>
                    </div>
                  )}

                  {builderMode === 'custom' && (
                    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          From IP / CIDR
                        </span>
                        <input
                          type="text"
                          value={fromAddress}
                          onChange={(e) => setFromAddress(e.target.value)}
                          placeholder="any or 192.168.1.0/24"
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        />
                      </label>

                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          From Port
                        </span>
                        <input
                          type="text"
                          value={fromPort}
                          onChange={(e) => setFromPort(e.target.value)}
                          placeholder="any"
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        />
                      </label>

                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          To IP / CIDR
                        </span>
                        <input
                          type="text"
                          value={toAddress}
                          onChange={(e) => setToAddress(e.target.value)}
                          placeholder="any or 10.0.0.5"
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        />
                      </label>

                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          To Port
                        </span>
                        <input
                          type="text"
                          value={toPort}
                          onChange={(e) => setToPort(e.target.value)}
                          placeholder="any or 5432 / 8000:8010"
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        />
                      </label>

                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          Protocol
                        </span>
                        <select
                          value={protocol}
                          onChange={(e) =>
                            setProtocol(
                              e.target.value as 'any' | 'tcp' | 'udp',
                            )
                          }
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        >
                          <option value="any" className="dark:bg-zinc-900">
                            Any
                          </option>
                          <option value="tcp" className="dark:bg-zinc-900">
                            TCP
                          </option>
                          <option value="udp" className="dark:bg-zinc-900">
                            UDP
                          </option>
                        </select>
                      </label>

                      {(ruleDirection === 'in' || ruleDirection === 'route') && (
                        <label className="flex flex-col gap-1 text-xs">
                          <span className="font-medium text-slate-600 dark:text-zinc-400">
                            Incoming Interface
                          </span>
                          <input
                            type="text"
                            value={interfaceIn}
                            onChange={(e) => setInterfaceIn(e.target.value)}
                            placeholder="Optional (e.g. eth0, wlan0)"
                            className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                          />
                        </label>
                      )}

                      {(ruleDirection === 'out' || ruleDirection === 'route') && (
                        <label className="flex flex-col gap-1 text-xs">
                          <span className="font-medium text-slate-600 dark:text-zinc-400">
                            Outgoing Interface
                          </span>
                          <input
                            type="text"
                            value={interfaceOut}
                            onChange={(e) => setInterfaceOut(e.target.value)}
                            placeholder="Optional (e.g. eth1)"
                            className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                          />
                        </label>
                      )}

                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          Logging
                        </span>
                        <select
                          value={logMode}
                          onChange={(e) =>
                            setLogMode(e.target.value as UfwRuleLogMode)
                          }
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        >
                          <option value="none" className="dark:bg-zinc-900">
                            No per-rule log
                          </option>
                          <option value="log" className="dark:bg-zinc-900">
                            log
                          </option>
                          <option value="log-all" className="dark:bg-zinc-900">
                            log-all
                          </option>
                        </select>
                      </label>

                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          Comment (Optional)
                        </span>
                        <input
                          type="text"
                          value={comment}
                          onChange={(e) => setComment(e.target.value)}
                          placeholder="e.g. Office subnet"
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        />
                      </label>
                    </div>
                  )}

                  {builderMode === 'app' && (
                    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          UFW App Profile
                        </span>
                        <select
                          value={appProfile}
                          onChange={(e) => setAppProfile(e.target.value)}
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        >
                          {snapshot.appProfiles.length === 0 ? (
                            <option value="">No app profiles found</option>
                          ) : (
                            snapshot.appProfiles.map((p) => (
                              <option
                                key={p.name}
                                value={p.name}
                                className="dark:bg-zinc-900"
                              >
                                {p.name} ({p.ports})
                              </option>
                            ))
                          )}
                        </select>
                      </label>

                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          From IP / CIDR
                        </span>
                        <input
                          type="text"
                          value={fromAddress}
                          onChange={(e) => setFromAddress(e.target.value)}
                          placeholder="any or 192.168.1.0/24"
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        />
                      </label>

                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          Logging
                        </span>
                        <select
                          value={logMode}
                          onChange={(e) =>
                            setLogMode(e.target.value as UfwRuleLogMode)
                          }
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        >
                          <option value="none" className="dark:bg-zinc-900">
                            No per-rule log
                          </option>
                          <option value="log" className="dark:bg-zinc-900">
                            log
                          </option>
                          <option value="log-all" className="dark:bg-zinc-900">
                            log-all
                          </option>
                        </select>
                      </label>

                      <label className="flex flex-col gap-1 text-xs">
                        <span className="font-medium text-slate-600 dark:text-zinc-400">
                          Comment (Optional)
                        </span>
                        <input
                          type="text"
                          value={comment}
                          onChange={(e) => setComment(e.target.value)}
                          placeholder="e.g. Reverse proxy"
                          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100"
                        />
                      </label>
                    </div>
                  )}

                  {/* Row 3: Insertion Position + Live CLI Preview + Submit */}
                  <div className="flex flex-col gap-3 rounded-xl border border-slate-200/80 bg-slate-50/80 p-3 dark:border-zinc-800 dark:bg-zinc-950/60 lg:flex-row lg:items-center lg:justify-between">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-medium text-slate-500 dark:text-zinc-400">
                        Order:
                      </span>
                      <select
                        aria-label="Rule insertion order"
                        value={insertMode}
                        onChange={(e) =>
                          setInsertMode(e.target.value as UfwInsertMode)
                        }
                        className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-800 outline-none dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-200"
                      >
                        <option value="append">Append (bottom)</option>
                        <option value="prepend">Prepend (top #1)</option>
                        <option value="insert">Insert at #</option>
                      </select>

                      {insertMode === 'insert' && (
                        <input
                          type="number"
                          min={1}
                          value={insertPosition}
                          onChange={(e) => setInsertPosition(e.target.value)}
                          aria-label="Insert position number"
                          className="w-16 rounded-lg border border-slate-200 bg-white px-2 py-1 font-mono text-xs text-slate-900 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-100"
                        />
                      )}

                      <div className="flex items-center gap-1.5 font-mono text-xs">
                        <TerminalIcon className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                        {rulePreviewResult.ok ? (
                          <code className="rounded bg-white px-2 py-1 text-slate-800 ring-1 ring-slate-200 dark:bg-zinc-900 dark:text-cyan-300 dark:ring-zinc-700">
                            {rulePreviewResult.preview}
                          </code>
                        ) : (
                          <span className="font-sans text-xs text-slate-500 dark:text-zinc-400">
                            {rulePreviewResult.error}
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      {rulePreviewResult.ok && (
                        <button
                          type="button"
                          onClick={() =>
                            void copyText(
                              rulePreviewResult.preview,
                              'UFW command',
                            )
                          }
                          className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-200 dark:hover:bg-zinc-800"
                        >
                          Copy CLI
                        </button>
                      )}
                      <button
                        type="submit"
                        disabled={isAddingRule || !snapshot.installed}
                        className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-cyan-700 disabled:opacity-60"
                      >
                        <PlusIcon className="h-3.5 w-3.5" />
                        {isAddingRule
                          ? 'Applying…'
                          : canMutate
                            ? 'Add Rule'
                            : 'Unlock & Add'}
                      </button>
                    </div>
                  </div>
                </form>
              )}
            </section>

            {/* Filter Bar + Bulk Delete */}
            <section className="flex flex-col gap-3 rounded-2xl border border-slate-200/80 bg-white p-4 shadow-xs dark:border-zinc-800 dark:bg-zinc-900/80">
              <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                <div className="relative flex-1">
                  <SearchIcon className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400 dark:text-zinc-500" />
                  <input
                    type="text"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="Filter rules by port, IP/CIDR, profile, interface, or comment..."
                    aria-label="Filter firewall rules"
                    className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 pl-9 pr-9 text-sm text-slate-900 placeholder:text-slate-400 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100 dark:placeholder:text-zinc-500"
                  />
                  {query && (
                    <button
                      type="button"
                      onClick={() => setQuery('')}
                      aria-label="Clear rule filter"
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-slate-400 hover:bg-slate-200 hover:text-slate-700 dark:hover:bg-zinc-800 dark:hover:text-zinc-200"
                    >
                      <XIcon className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {/* Action Filter */}
                  <div
                    className="inline-flex rounded-xl border border-slate-200 bg-slate-50 p-1 text-xs dark:border-zinc-800 dark:bg-zinc-950"
                    role="group"
                    aria-label="Action filter"
                  >
                    {(['all', 'allow', 'deny', 'reject', 'limit'] as const).map(
                      (act) => (
                        <button
                          key={act}
                          type="button"
                          onClick={() => setActionFilter(act)}
                          aria-pressed={actionFilter === act}
                          className={`rounded-lg px-2 py-1 font-medium capitalize transition ${
                            actionFilter === act
                              ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-50'
                              : 'text-slate-500 hover:text-slate-800 dark:text-zinc-400 dark:hover:text-zinc-200'
                          }`}
                        >
                          {act}
                        </button>
                      ),
                    )}
                  </div>

                  {/* Direction Filter */}
                  <div
                    className="inline-flex rounded-xl border border-slate-200 bg-slate-50 p-1 text-xs dark:border-zinc-800 dark:bg-zinc-950"
                    role="group"
                    aria-label="Direction filter"
                  >
                    {(['all', 'in', 'out', 'fwd'] as const).map((dir) => (
                      <button
                        key={dir}
                        type="button"
                        onClick={() => setDirectionFilter(dir)}
                        aria-pressed={directionFilter === dir}
                        className={`rounded-lg px-2 py-1 font-mono text-[11px] font-medium uppercase transition ${
                          directionFilter === dir
                            ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-50'
                            : 'text-slate-500 hover:text-slate-800 dark:text-zinc-400 dark:hover:text-zinc-200'
                        }`}
                      >
                        {dir}
                      </button>
                    ))}
                  </div>

                  {/* IP Version Filter */}
                  <div
                    className="inline-flex rounded-xl border border-slate-200 bg-slate-50 p-1 text-xs dark:border-zinc-800 dark:bg-zinc-950"
                    role="group"
                    aria-label="IP version filter"
                  >
                    {(
                      [
                        { id: 'all', label: 'v4/v6' },
                        { id: 'v4', label: 'IPv4' },
                        { id: 'v6', label: 'IPv6' },
                      ] as const
                    ).map((ip) => (
                      <button
                        key={ip.id}
                        type="button"
                        onClick={() => setIpFilter(ip.id)}
                        aria-pressed={ipFilter === ip.id}
                        className={`rounded-lg px-2 py-1 font-medium transition ${
                          ipFilter === ip.id
                            ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-50'
                            : 'text-slate-500 hover:text-slate-800 dark:text-zinc-400 dark:hover:text-zinc-200'
                        }`}
                      >
                        {ip.label}
                      </button>
                    ))}
                  </div>

                  {selectedVisibleRules.length > 0 && (
                    <button
                      type="button"
                      onClick={() =>
                        void executeDeleteRules(selectedVisibleRules)
                      }
                      disabled={!canMutate || deletingIds.size > 0}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-rose-700 disabled:opacity-60"
                    >
                      <TrashIcon className="h-3.5 w-3.5" />
                      Delete Selected ({selectedVisibleRules.length})
                    </button>
                  )}
                </div>
              </div>
            </section>

            {/* Rules Table */}
            <section className="overflow-hidden rounded-2xl border border-slate-200/80 bg-white shadow-xs dark:border-zinc-800 dark:bg-zinc-900/80">
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50/80 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:border-zinc-800 dark:bg-zinc-950/60 dark:text-zinc-400">
                      <th className="w-10 px-3 py-3 text-center">
                        <input
                          type="checkbox"
                          aria-label="Select all rules in view"
                          checked={allVisibleSelected}
                          disabled={filteredRules.length === 0 || !canMutate}
                          onChange={toggleSelectAllVisible}
                          className="h-4 w-4 rounded border-slate-300 accent-cyan-600 disabled:opacity-40 dark:border-zinc-700"
                        />
                      </th>
                      <th className="px-3 py-3">#</th>
                      <th className="px-3 py-3">To / Port</th>
                      <th className="px-3 py-3">Action / Dir</th>
                      <th className="px-3 py-3">From / Source</th>
                      <th className="px-3 py-3">Flags &amp; Comment</th>
                      <th className="px-4 py-3 text-right">Action</th>
                    </tr>
                  </thead>

                  <tbody className="divide-y divide-slate-100 dark:divide-zinc-800/80">
                    {filteredRules.length === 0 ? (
                      <tr>
                        <td
                          colSpan={7}
                          className="px-6 py-14 text-center text-sm text-slate-500 dark:text-zinc-400"
                        >
                          {!canMutate ? (
                            <>
                              <p className="font-medium text-slate-700 dark:text-zinc-200">
                                UFW rules are hidden until privileges are unlocked.
                              </p>
                              <p className="mt-1 text-xs">
                                Click &ldquo;Unlock with Sudo&rdquo; above or configure
                                passwordless sudo for UFW.
                              </p>
                            </>
                          ) : hasActiveFilter ? (
                            <>
                              <p className="font-medium text-slate-700 dark:text-zinc-200">
                                No firewall rules match the current filter.
                              </p>
                              <button
                                type="button"
                                onClick={() => {
                                  setQuery('');
                                  setActionFilter('all');
                                  setDirectionFilter('all');
                                  setIpFilter('all');
                                }}
                                className="mt-3 rounded-lg bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-200 dark:hover:bg-zinc-700"
                              >
                                Reset Filters
                              </button>
                            </>
                          ) : (
                            <>
                              <p className="font-medium text-slate-700 dark:text-zinc-200">
                                No UFW rules configured yet.
                              </p>
                              <p className="mt-1 text-xs">
                                Use the rule builder or quick templates above to add
                                your first firewall rule.
                              </p>
                            </>
                          )}
                        </td>
                      </tr>
                    ) : (
                      filteredRules.map((rule) => {
                        const isExpanded = expandedIds.has(rule.id);
                        const isDeleting = deletingIds.has(rule.id);
                        const isSelected = selectedIds.has(rule.id);

                        const deleteCli =
                          rule.number !== null
                            ? `sudo ufw delete ${rule.number}`
                            : rule.command
                              ? `sudo ufw delete ${rule.command.replace(/^ufw\s+/i, '')}`
                              : `sudo ufw delete ${rule.action} ${rule.to}`;

                        return (
                          <Fragment key={rule.id}>
                            <tr
                              onClick={() => toggleExpanded(rule.id)}
                              className={`cursor-pointer transition-colors ${
                                isSelected
                                  ? 'bg-cyan-50/60 dark:bg-cyan-950/20'
                                  : 'hover:bg-slate-50/90 dark:hover:bg-zinc-800/40'
                              }`}
                            >
                              <td
                                className="px-3 py-3 text-center"
                                onClick={(e) => e.stopPropagation()}
                              >
                                <input
                                  type="checkbox"
                                  aria-label={`Select firewall rule ${rule.number ?? rule.to}`}
                                  checked={isSelected}
                                  disabled={!canMutate || isDeleting}
                                  onChange={() => toggleSelectOne(rule.id)}
                                  className="h-4 w-4 rounded border-slate-300 accent-cyan-600 disabled:opacity-40 dark:border-zinc-700"
                                />
                              </td>

                              <td className="whitespace-nowrap px-3 py-3 font-mono text-xs text-slate-500 dark:text-zinc-400">
                                {rule.number !== null ? `[${rule.number}]` : '—'}
                              </td>

                              <td className="px-3 py-3">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="inline-flex items-center rounded-lg bg-slate-900 px-2.5 py-1 font-mono text-xs font-semibold text-white dark:bg-zinc-800 dark:text-cyan-300 dark:ring-1 dark:ring-zinc-700">
                                    {rule.to}
                                  </span>
                                  {rule.v6 && (
                                    <span className="rounded bg-indigo-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-700 dark:bg-indigo-500/15 dark:text-indigo-300">
                                      IPv6
                                    </span>
                                  )}
                                  {rule.appProfile && (
                                    <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-700 dark:bg-zinc-800 dark:text-zinc-300">
                                      {rule.appProfile}
                                    </span>
                                  )}
                                </div>
                              </td>

                              <td className="whitespace-nowrap px-3 py-3">
                                <div className="flex items-center gap-1.5">
                                  <span
                                    className={`inline-flex items-center rounded-md px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${
                                      ACTION_BADGE_STYLES[rule.action]
                                    }`}
                                  >
                                    {rule.action}
                                  </span>
                                  <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-slate-600 dark:bg-zinc-800 dark:text-zinc-400">
                                    {rule.direction}
                                  </span>
                                </div>
                              </td>

                              <td className="px-3 py-3 font-mono text-xs text-slate-700 dark:text-zinc-300">
                                {rule.from}
                              </td>

                              <td className="max-w-xs px-3 py-3 text-xs">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <ChevronDownIcon
                                    className={`h-3.5 w-3.5 shrink-0 text-slate-400 transition-transform ${
                                      isExpanded ? 'rotate-180' : ''
                                    }`}
                                  />
                                  {rule.logMode && (
                                    <span className="rounded bg-amber-100 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-800 dark:bg-amber-500/15 dark:text-amber-300">
                                      {rule.logMode}
                                    </span>
                                  )}
                                  {rule.comment ? (
                                    <span className="truncate text-slate-700 dark:text-zinc-300">
                                      # {rule.comment}
                                    </span>
                                  ) : !rule.logMode ? (
                                    <span className="text-slate-400 dark:text-zinc-500">
                                      —
                                    </span>
                                  ) : null}
                                </div>
                              </td>

                              <td
                                className="whitespace-nowrap px-4 py-3 text-right"
                                onClick={(e) => e.stopPropagation()}
                              >
                                <button
                                  type="button"
                                  onClick={() => void executeDeleteRules([rule])}
                                  disabled={!canMutate || isDeleting}
                                  title={`Delete rule (${deleteCli})`}
                                  className="inline-flex items-center gap-1.5 rounded-lg border border-rose-200 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-700 transition hover:bg-rose-100 disabled:cursor-not-allowed disabled:opacity-50 dark:border-rose-500/35 dark:bg-rose-500/15 dark:text-rose-300 dark:hover:bg-rose-500/25"
                                >
                                  <TrashIcon className="h-3.5 w-3.5" />
                                  {isDeleting ? 'Deleting…' : 'Delete'}
                                </button>
                              </td>
                            </tr>

                            {isExpanded && (
                              <tr className="bg-slate-50/70 dark:bg-zinc-950/70">
                                <td colSpan={7} className="px-6 py-3.5">
                                  <div className="grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
                                    <div>
                                      <span className="font-semibold text-slate-500 dark:text-zinc-400">
                                        Raw UFW Output
                                      </span>
                                      <p className="mt-1 break-all font-mono text-[11px] text-slate-800 dark:text-zinc-200">
                                        {rule.raw}
                                      </p>
                                    </div>

                                    <div>
                                      <span className="font-semibold text-slate-500 dark:text-zinc-400">
                                        Canonical Command
                                      </span>
                                      <div className="mt-1 flex items-center gap-2">
                                        <code className="break-all rounded bg-white px-2 py-1 font-mono text-[11px] text-slate-800 ring-1 ring-slate-200 dark:bg-zinc-900 dark:text-zinc-200 dark:ring-zinc-800">
                                          {rule.command ??
                                            (rule.ruleArgs
                                              ? `ufw ${rule.ruleArgs.map(formatCliToken).join(' ')}`
                                              : 'Matched via status numbered')}
                                        </code>
                                      </div>
                                    </div>

                                    <div>
                                      <span className="font-semibold text-slate-500 dark:text-zinc-400">
                                        Delete CLI Equivalent
                                      </span>
                                      <div className="mt-1 flex items-center gap-2">
                                        <code className="inline-flex items-center gap-1 rounded bg-slate-200/80 px-2 py-0.5 font-mono text-[11px] text-slate-800 dark:bg-zinc-800 dark:text-zinc-200">
                                          <TerminalIcon className="h-3 w-3" />
                                          {deleteCli}
                                        </code>
                                        <button
                                          type="button"
                                          onClick={() =>
                                            void copyText(
                                              deleteCli,
                                              'delete command',
                                            )
                                          }
                                          className="rounded bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-600 hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-300 dark:hover:bg-zinc-700"
                                        >
                                          Copy
                                        </button>
                                      </div>
                                    </div>
                                  </div>
                                </td>
                              </tr>
                            )}
                          </Fragment>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}

        {activeTab === 'apps' && (
          <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {snapshot.appProfiles.length === 0 ? (
              <div className="col-span-full rounded-2xl border border-slate-200/80 bg-white p-10 text-center text-sm text-slate-500 dark:border-zinc-800 dark:bg-zinc-900/80 dark:text-zinc-400">
                No UFW application profiles found in{' '}
                <code className="font-mono">/etc/ufw/applications.d</code>.
              </div>
            ) : (
              snapshot.appProfiles.map((profile) => (
                <article
                  key={profile.name}
                  className="flex flex-col justify-between gap-3 rounded-2xl border border-slate-200/80 bg-white p-4 shadow-xs dark:border-zinc-800 dark:bg-zinc-900/80"
                >
                  <div>
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
                          {profile.name}
                        </h3>
                        {profile.title && (
                          <p className="text-xs text-slate-500 dark:text-zinc-400">
                            {profile.title}
                          </p>
                        )}
                      </div>
                      <span className="rounded-lg bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-700 dark:bg-zinc-800 dark:text-cyan-300">
                        {profile.ports}
                      </span>
                    </div>
                    {profile.description && (
                      <p className="mt-2 text-xs text-slate-600 dark:text-zinc-400">
                        {profile.description}
                      </p>
                    )}
                    <p className="mt-2 font-mono text-[10px] text-slate-400 dark:text-zinc-500">
                      /etc/ufw/applications.d/{profile.sourceFile}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 border-t border-slate-100 pt-3 dark:border-zinc-800">
                    <button
                      type="button"
                      disabled={isAddingRule}
                      onClick={() =>
                        void submitRule(
                          {
                            mode: 'app',
                            action: 'allow',
                            appProfile: profile.name,
                          },
                          profile.name,
                        )
                      }
                      className="rounded-lg bg-emerald-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
                    >
                      Allow
                    </button>
                    <button
                      type="button"
                      disabled={isAddingRule}
                      onClick={() =>
                        void submitRule(
                          {
                            mode: 'app',
                            action: 'limit',
                            appProfile: profile.name,
                          },
                          profile.name,
                        )
                      }
                      className="rounded-lg bg-cyan-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-cyan-700 disabled:opacity-50"
                    >
                      Limit
                    </button>
                    <button
                      type="button"
                      disabled={isAddingRule}
                      onClick={() =>
                        void submitRule(
                          {
                            mode: 'app',
                            action: 'deny',
                            appProfile: profile.name,
                          },
                          profile.name,
                        )
                      }
                      className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1 text-xs font-semibold text-rose-700 hover:bg-rose-100 disabled:opacity-50 dark:border-rose-500/35 dark:bg-rose-500/15 dark:text-rose-300"
                    >
                      Deny
                    </button>
                  </div>
                </article>
              ))
            )}
          </section>
        )}

        {activeTab === 'raw' && (
          <section className="grid gap-4 lg:grid-cols-2">
            {(
              [
                {
                  title: 'ufw status verbose',
                  content: snapshot.rawStatusVerbose,
                },
                {
                  title: 'ufw status numbered',
                  content: snapshot.rawStatusNumbered,
                },
                {
                  title: 'ufw show added',
                  content: snapshot.rawShowAdded,
                },
              ] as const
            ).map((block) => (
              <div
                key={block.title}
                className="flex flex-col gap-2 rounded-2xl border border-slate-200/80 bg-white p-4 shadow-xs dark:border-zinc-800 dark:bg-zinc-900/80"
              >
                <div className="flex items-center justify-between gap-2">
                  <code className="text-xs font-semibold text-slate-800 dark:text-zinc-200">
                    sudo {block.title}
                  </code>
                  {block.content && (
                    <button
                      type="button"
                      onClick={() => void copyText(block.content!, block.title)}
                      className="rounded-lg bg-slate-100 px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-200"
                    >
                      Copy
                    </button>
                  )}
                </div>
                <pre className="max-h-72 overflow-auto rounded-xl border border-slate-200 bg-slate-950 p-3 font-mono text-xs text-slate-100 dark:border-zinc-800">
                  {block.content ??
                    'Unavailable without elevated privileges (unlock sudo session to inspect live output).'}
                </pre>
              </div>
            ))}
          </section>
        )}
      </div>

      {/* Sudo Unlock Modal */}
      {showUnlockModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="unlock-ufw-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 backdrop-blur-xs"
          onClick={() => setShowUnlockModal(false)}
        >
          <div
            className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-5 shadow-xl dark:border-zinc-800 dark:bg-zinc-900"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <UnlockIcon className="h-5 w-5 text-amber-600 dark:text-amber-400" />
                <h2
                  id="unlock-ufw-title"
                  className="text-base font-semibold text-slate-900 dark:text-zinc-50"
                >
                  Unlock UFW with Sudo
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setShowUnlockModal(false)}
                aria-label="Close sudo dialog"
                className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-zinc-800"
              >
                <XIcon className="h-4 w-4" />
              </button>
            </div>

            <p className="mt-2 text-xs text-slate-600 dark:text-zinc-400">
              Your sudo password is verified directly via{' '}
              <code className="font-mono">/usr/bin/sudo</code> and kept only in
              local server memory for this browser session (auto-expires after 15
              minutes, never written to disk).
            </p>

            <form onSubmit={handleUnlockSubmit} className="mt-4 flex flex-col gap-3">
              <input
                type="password"
                autoFocus
                value={sudoPassword}
                onChange={(e) => {
                  setSudoPassword(e.target.value);
                  if (unlockError) setUnlockError(null);
                }}
                placeholder={`Password for ${snapshot.currentUser}`}
                aria-label="Sudo password"
                className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
              />

              {unlockError && (
                <p className="text-xs font-medium text-rose-600 dark:text-rose-400">
                  {unlockError}
                </p>
              )}

              <div className="flex items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setShowUnlockModal(false)}
                  className="rounded-xl border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isUnlocking}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-amber-600 px-4 py-2 text-xs font-semibold text-white hover:bg-amber-700 disabled:opacity-60"
                >
                  <UnlockIcon className="h-3.5 w-3.5" />
                  {isUnlocking ? 'Verifying…' : 'Unlock'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Confirmation Modal */}
      {confirmState && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-ufw-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 backdrop-blur-xs"
          onClick={() => setConfirmState(null)}
        >
          <div
            className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-5 shadow-xl dark:border-zinc-800 dark:bg-zinc-900"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-2">
              <AlertTriangleIcon
                className={`h-5 w-5 ${
                  confirmState.tone === 'danger'
                    ? 'text-rose-600 dark:text-rose-400'
                    : 'text-amber-600 dark:text-amber-400'
                }`}
              />
              <h2
                id="confirm-ufw-title"
                className="text-base font-semibold text-slate-900 dark:text-zinc-50"
              >
                {confirmState.title}
              </h2>
            </div>

            <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-zinc-400">
              {confirmState.description}
            </p>

            <div className="mt-5 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmState(null)}
                className="rounded-xl border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  const pending = confirmState;
                  setConfirmState(null);
                  void applyConfigPatch(pending.patch, pending.confirmLabel);
                }}
                className={`rounded-xl px-4 py-2 text-xs font-semibold text-white ${
                  confirmState.tone === 'danger'
                    ? 'bg-rose-600 hover:bg-rose-700'
                    : 'bg-amber-600 hover:bg-amber-700'
                }`}
              >
                {confirmState.confirmLabel}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Floating Toast Notifications */}
      {toasts.length > 0 && (
        <div
          aria-live="polite"
          className="fixed bottom-4 right-4 z-50 flex w-full max-w-sm flex-col gap-2 px-4 sm:px-0"
        >
          {toasts.map((toast) => (
            <div
              key={toast.id}
              className={`flex items-start justify-between gap-3 rounded-xl border p-3.5 shadow-lg backdrop-blur-md ${
                toast.tone === 'success'
                  ? 'border-emerald-200 bg-white/95 text-slate-900 dark:border-emerald-500/30 dark:bg-zinc-900/95 dark:text-zinc-100'
                  : toast.tone === 'warning'
                    ? 'border-amber-200 bg-white/95 text-slate-900 dark:border-amber-500/30 dark:bg-zinc-900/95 dark:text-zinc-100'
                    : 'border-rose-200 bg-white/95 text-slate-900 dark:border-rose-500/30 dark:bg-zinc-900/95 dark:text-zinc-100'
              }`}
            >
              <div className="min-w-0">
                <p
                  className={`text-xs font-semibold ${
                    toast.tone === 'success'
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : toast.tone === 'warning'
                        ? 'text-amber-700 dark:text-amber-400'
                        : 'text-rose-700 dark:text-rose-400'
                  }`}
                >
                  {toast.title}
                </p>
                <p className="mt-0.5 break-words text-xs text-slate-600 dark:text-zinc-400">
                  {toast.detail}
                </p>
              </div>
              <button
                type="button"
                onClick={() => dismissToast(toast.id)}
                aria-label="Dismiss notification"
                className="shrink-0 rounded p-0.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-zinc-800 dark:hover:text-zinc-200"
              >
                <XIcon className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
