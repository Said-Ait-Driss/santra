'use client';

import {
  Fragment,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from 'react';

import {
  formatBytes,
  formatDuration,
  matchesPortEntry,
  parseExplicitPorts,
  parsePortQuery,
  PORT_PRESETS,
} from '@/lib/port-query';
import type {
  KillAttemptResult,
  KillRequestBody,
  KillResponseBody,
  KillSignalMode,
  PortEntry,
  PortsSnapshot,
  ProtocolFilter,
} from '@/lib/types';

import {
  ActivityIcon,
  BoltIcon,
  ChevronDownIcon,
  PowerOffIcon,
  RefreshIcon,
  SearchIcon,
  ShieldLockIcon,
  TerminalIcon,
  XIcon,
} from './icons';

type SortField = 'port' | 'app' | 'memory' | 'uptime';
type SortDirection = 'asc' | 'desc';

interface ToastItem {
  id: string;
  tone: 'success' | 'error' | 'warning';
  title: string;
  detail: string;
}

interface PortMonitorProps {
  initialSnapshot: PortsSnapshot;
}

const POLL_INTERVAL_OPTIONS = [
  { label: '2s', ms: 2000 },
  { label: '5s', ms: 5000 },
  { label: 'Off', ms: 0 },
] as const;

export default function PortMonitor({ initialSnapshot }: PortMonitorProps) {
  const [snapshot, setSnapshot] = useState<PortsSnapshot>(initialSnapshot);
  const [query, setQuery] = useState('');
  const [activePreset, setActivePreset] = useState<string>('all');
  const [protocolFilter, setProtocolFilter] = useState<ProtocolFilter>('all');
  const [killableOnly, setKillableOnly] = useState(false);
  const [signalMode, setSignalMode] = useState<KillSignalMode>('auto');
  const [pollMs, setPollMs] = useState<number>(2000);

  const [sortField, setSortField] = useState<SortField>('port');
  const [sortDirection, setSortDirection] = useState<SortDirection>('asc');

  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const [killingKeys, setKillingKeys] = useState<Set<string>>(() => new Set());
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [quickPortInput, setQuickPortInput] = useState('');
  const [quickPortError, setQuickPortError] = useState<string | null>(null);
  const [isQuickKilling, setIsQuickKilling] = useState(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [fetchError, setFetchError] = useState<string | null>(null);

  const isMountedRef = useRef(true);
  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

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

  const refreshPorts = useCallback(async (silent = false) => {
    if (!silent) {
      setIsRefreshing(true);
    }
    try {
      const res = await fetch('/api/ports', { cache: 'no-store' });
      const data = (await res.json()) as PortsSnapshot & { error?: string };
      if (!res.ok) {
        throw new Error(data.error || 'Failed to inspect open ports.');
      }
      if (!isMountedRef.current) return;
      setSnapshot(data);
      setFetchError(null);
      setSelectedIds((prev) => {
        if (prev.size === 0) return prev;
        const validIds = new Set(
          data.entries.filter((e) => e.killable).map((e) => e.id),
        );
        const next = new Set<string>();
        for (const id of prev) {
          if (validIds.has(id)) next.add(id);
        }
        return next;
      });
    } catch (err) {
      if (!isMountedRef.current) return;
      setFetchError(
        err instanceof Error ? err.message : 'Unable to fetch open ports.',
      );
    } finally {
      if (isMountedRef.current && !silent) {
        setIsRefreshing(false);
      }
    }
  }, []);

  useEffect(() => {
    if (pollMs <= 0) return;
    const timer = setInterval(() => {
      void refreshPorts(true);
    }, pollMs);
    return () => clearInterval(timer);
  }, [pollMs, refreshPorts]);

  const parsedQuery = useMemo(() => parsePortQuery(query), [query]);

  const filteredEntries = useMemo(() => {
    const filtered = snapshot.entries.filter((entry) => {
      if (protocolFilter !== 'all' && entry.protocol !== protocolFilter) {
        return false;
      }
      if (killableOnly && !entry.killable) {
        return false;
      }
      return matchesPortEntry(entry, parsedQuery);
    });

    const sorted = [...filtered].sort((a, b) => {
      let cmp = 0;
      if (sortField === 'port') {
        cmp = a.port - b.port;
      } else if (sortField === 'app') {
        cmp = a.appLabel.localeCompare(b.appLabel);
      } else if (sortField === 'memory') {
        cmp = (a.memoryBytes ?? -1) - (b.memoryBytes ?? -1);
      } else if (sortField === 'uptime') {
        cmp = (a.uptimeSeconds ?? -1) - (b.uptimeSeconds ?? -1);
      }
      if (cmp === 0) {
        cmp = a.port - b.port;
      }
      return sortDirection === 'asc' ? cmp : -cmp;
    });

    return sorted;
  }, [
    snapshot.entries,
    protocolFilter,
    killableOnly,
    parsedQuery,
    sortField,
    sortDirection,
  ]);

  const filteredKillableEntries = useMemo(
    () => filteredEntries.filter((e) => e.killable && e.pid !== null),
    [filteredEntries],
  );

  const selectedVisibleEntries = useMemo(
    () =>
      filteredKillableEntries.filter((entry) => selectedIds.has(entry.id)),
    [filteredKillableEntries, selectedIds],
  );

  const handleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDirection((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDirection(field === 'memory' || field === 'uptime' ? 'desc' : 'asc');
    }
  };

  const applyPreset = (presetId: string) => {
    const preset = PORT_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setActivePreset(presetId);
    setQuery(preset.query);
  };

  const handleQueryChange = (value: string) => {
    setQuery(value);
    const matchingPreset = PORT_PRESETS.find((p) => p.query === value.trim());
    setActivePreset(matchingPreset ? matchingPreset.id : 'custom');
  };

  const reportKillOutcome = useCallback(
    (response: KillResponseBody) => {
      if (response.snapshot) {
        setSnapshot(response.snapshot);
      }

      const succeeded = response.results.filter((r) => r.ok);
      const failed = response.results.filter((r) => !r.ok);

      if (succeeded.length === 1 && failed.length === 0) {
        const r = succeeded[0];
        const portTag = r.port ? `:${r.port}` : '';
        pushToast(
          'success',
          `Killed ${r.processName ?? `PID ${r.pid}`} ${portTag}`.trim(),
          r.message,
        );
      } else if (succeeded.length > 0 && failed.length === 0) {
        const portsSummary = succeeded
          .map((r) => (r.port ? `:${r.port}` : `PID ${r.pid}`))
          .slice(0, 5)
          .join(', ');
        pushToast(
          'success',
          `Terminated ${succeeded.length} processes`,
          `Cleared ${portsSummary}${succeeded.length > 5 ? '…' : ''}`,
        );
      } else if (succeeded.length > 0 && failed.length > 0) {
        pushToast(
          'warning',
          `Killed ${succeeded.length}, ${failed.length} failed`,
          failed.map((f: KillAttemptResult) => f.message).join(' · '),
        );
      } else if (failed.length > 0) {
        pushToast(
          'error',
          failed.length === 1
            ? 'Could not terminate process'
            : `Failed to kill ${failed.length} targets`,
          failed.map((f: KillAttemptResult) => f.message).join(' · '),
        );
      }
    },
    [pushToast],
  );

  const executeKillRequest = useCallback(
    async (payload: KillRequestBody, trackKeys: string[]) => {
      setKillingKeys((prev) => {
        const next = new Set(prev);
        for (const key of trackKeys) next.add(key);
        return next;
      });

      try {
        const res = await fetch('/api/ports/kill', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ...payload, mode: signalMode }),
        });

        const data = (await res.json()) as KillResponseBody & {
          error?: string;
        };

        if (!res.ok && (!data.results || data.results.length === 0)) {
          throw new Error(data.error || 'Failed to terminate process.');
        }

        if (!isMountedRef.current) return;
        reportKillOutcome(data);
        setSelectedIds((prev) => {
          const next = new Set(prev);
          for (const key of trackKeys) next.delete(key);
          return next;
        });
      } catch (err) {
        if (!isMountedRef.current) return;
        pushToast(
          'error',
          'Kill action failed',
          err instanceof Error ? err.message : 'Unexpected error.',
        );
      } finally {
        if (isMountedRef.current) {
          setKillingKeys((prev) => {
            const next = new Set(prev);
            for (const key of trackKeys) next.delete(key);
            return next;
          });
        }
      }
    },
    [pushToast, reportKillOutcome, signalMode],
  );

  const handleKillSingle = (entry: PortEntry) => {
    if (!entry.killable || entry.pid === null) return;
    void executeKillRequest(
      { targets: [{ pid: entry.pid, port: entry.port }] },
      [entry.id],
    );
  };

  const handleKillSelected = () => {
    if (selectedVisibleEntries.length === 0) return;
    const targets = selectedVisibleEntries
      .filter((e): e is PortEntry & { pid: number } => e.pid !== null)
      .map((e) => ({ pid: e.pid, port: e.port }));
    const keys = selectedVisibleEntries.map((e) => e.id);
    void executeKillRequest({ targets }, keys);
  };

  const handleKillFiltered = () => {
    if (filteredKillableEntries.length === 0) return;
    const targets = filteredKillableEntries
      .filter((e): e is PortEntry & { pid: number } => e.pid !== null)
      .map((e) => ({ pid: e.pid, port: e.port }));
    const keys = filteredKillableEntries.map((e) => e.id);
    void executeKillRequest({ targets }, keys);
  };

  const handleQuickKillPort = async (e: FormEvent) => {
    e.preventDefault();
    const { ports, error } = parseExplicitPorts(quickPortInput);
    if (error || ports.length === 0) {
      setQuickPortError(error ?? 'Enter at least one valid port.');
      return;
    }

    setQuickPortError(null);
    setIsQuickKilling(true);
    try {
      await executeKillRequest(
        { ports, protocol: protocolFilter },
        [],
      );
      if (isMountedRef.current) {
        setQuickPortInput('');
      }
    } finally {
      if (isMountedRef.current) {
        setIsQuickKilling(false);
      }
    }
  };

  const toggleSelectAllVisible = () => {
    if (filteredKillableEntries.length === 0) return;
    const allSelected = filteredKillableEntries.every((e) =>
      selectedIds.has(e.id),
    );
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allSelected) {
        for (const e of filteredKillableEntries) next.delete(e.id);
      } else {
        for (const e of filteredKillableEntries) next.add(e.id);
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

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      pushToast('success', `Copied ${label}`, text);
    } catch {
      pushToast('error', 'Clipboard unavailable', text);
    }
  };

  const allVisibleKillableSelected =
    filteredKillableEntries.length > 0 &&
    filteredKillableEntries.every((e) => selectedIds.has(e.id));

  const hasActiveFilter =
    query.trim().length > 0 || protocolFilter !== 'all' || killableOnly;

  return (
    <div className="bg-slate-50 text-slate-900 dark:bg-zinc-950 dark:text-zinc-100">
      <div className="mx-auto flex w-full max-w-7xl flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
        {/* Header Bar */}
        <header className="flex flex-col gap-4 rounded-2xl border border-slate-200/80 bg-white/90 p-5 shadow-xs backdrop-blur-sm dark:border-zinc-800 dark:bg-zinc-900/80 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-cyan-600 text-white shadow-sm dark:bg-cyan-500/15 dark:text-cyan-400 dark:ring-1 dark:ring-cyan-500/30">
              <ActivityIcon className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="text-xl font-semibold tracking-tight text-slate-950 dark:text-zinc-50">
                  PortGuard
                </h1>
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ${
                    pollMs > 0
                      ? 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-500/25'
                      : 'bg-slate-100 text-slate-600 ring-1 ring-slate-200 dark:bg-zinc-800 dark:text-zinc-300 dark:ring-zinc-700'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      pollMs > 0
                        ? 'animate-pulse bg-emerald-500'
                        : 'bg-slate-400'
                    }`}
                  />
                  {pollMs > 0 ? `Live (${pollMs / 1000}s)` : 'Manual'}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-500 dark:text-zinc-400">
                <span className="font-mono">{snapshot.hostname}</span>
                {' · '}
                user <span className="font-mono">{snapshot.currentUser}</span>
                {' · '}
                inspector <span className="font-mono">{snapshot.inspector}</span>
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

          {/* Right Controls: Kill Mode + Refresh */}
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex items-center gap-1.5 rounded-xl border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs dark:border-zinc-800 dark:bg-zinc-950/60">
              <span className="font-medium text-slate-500 dark:text-zinc-400">
                Signal
              </span>
              <select
                aria-label="Termination signal mode"
                value={signalMode}
                onChange={(e) =>
                  setSignalMode(e.target.value as KillSignalMode)
                }
                className="bg-transparent font-mono text-xs font-semibold text-slate-800 outline-none dark:text-zinc-100"
              >
                <option value="auto" className="dark:bg-zinc-900">
                  Auto (TERM → KILL)
                </option>
                <option value="SIGTERM" className="dark:bg-zinc-900">
                  SIGTERM (Graceful)
                </option>
                <option value="SIGKILL" className="dark:bg-zinc-900">
                  SIGKILL (Force)
                </option>
              </select>
            </div>

            <div
              className="inline-flex rounded-xl border border-slate-200 bg-slate-50 p-1 text-xs dark:border-zinc-800 dark:bg-zinc-950/60"
              role="group"
              aria-label="Auto refresh interval"
            >
              {POLL_INTERVAL_OPTIONS.map((opt) => (
                <button
                  key={opt.label}
                  type="button"
                  onClick={() => setPollMs(opt.ms)}
                  aria-pressed={pollMs === opt.ms}
                  className={`rounded-lg px-2.5 py-1 font-medium transition ${
                    pollMs === opt.ms
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-50'
                      : 'text-slate-500 hover:text-slate-800 dark:text-zinc-400 dark:hover:text-zinc-200'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => void refreshPorts(false)}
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

        {/* KPI Strip */}
        <section className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-200/80 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900/70">
            <p className="text-xs font-medium text-slate-500 dark:text-zinc-400">
              Open Listening Ports
            </p>
            <div className="mt-1.5 flex items-baseline justify-between">
              <span className="font-mono text-2xl font-semibold">
                {snapshot.counts.total}
              </span>
              <span className="font-mono text-xs text-slate-500 dark:text-zinc-400">
                {snapshot.counts.tcp} TCP · {snapshot.counts.udp} UDP
              </span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200/80 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900/70">
            <p className="text-xs font-medium text-slate-500 dark:text-zinc-400">
              Killable User Apps
            </p>
            <div className="mt-1.5 flex items-baseline justify-between">
              <span className="font-mono text-2xl font-semibold text-emerald-600 dark:text-emerald-400">
                {snapshot.counts.killable}
              </span>
              <span className="text-xs text-slate-500 dark:text-zinc-400">
                1-click ready
              </span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200/80 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900/70">
            <p className="text-xs font-medium text-slate-500 dark:text-zinc-400">
              Protected / System
            </p>
            <div className="mt-1.5 flex items-baseline justify-between">
              <span className="font-mono text-2xl font-semibold text-amber-600 dark:text-amber-400">
                {snapshot.counts.protected}
              </span>
              <span className="text-xs text-slate-500 dark:text-zinc-400">
                Self &amp; root services
              </span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200/80 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900/70">
            <p className="text-xs font-medium text-slate-500 dark:text-zinc-400">
              Matching Filter
            </p>
            <div className="mt-1.5 flex items-baseline justify-between">
              <span className="font-mono text-2xl font-semibold text-cyan-600 dark:text-cyan-400">
                {filteredEntries.length}
              </span>
              <span className="text-xs text-slate-500 dark:text-zinc-400">
                {filteredKillableEntries.length} killable
              </span>
            </div>
          </div>
        </section>

        {/* Quick Single-Action Port Killer + Filter Controls */}
        <section className="flex flex-col gap-3 rounded-2xl border border-slate-200/80 bg-white p-4 shadow-xs dark:border-zinc-800 dark:bg-zinc-900/80">
          {/* Quick Kill Port Form */}
          <form
            onSubmit={handleQuickKillPort}
            className="flex flex-col gap-2 rounded-xl border border-rose-200/80 bg-rose-50/50 p-3 dark:border-rose-500/20 dark:bg-rose-950/20 sm:flex-row sm:items-center"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-rose-700 dark:text-rose-300 sm:shrink-0">
              <BoltIcon className="h-4 w-4" />
              <span>Quick Kill by Port</span>
            </div>
            <div className="relative flex-1">
              <input
                type="text"
                value={quickPortInput}
                onChange={(e) => {
                  setQuickPortInput(e.target.value);
                  if (quickPortError) setQuickPortError(null);
                }}
                placeholder="Enter port(s): e.g. 3000 or 3000, 5173 or 8000-8005"
                aria-label="Port numbers to kill immediately"
                className="w-full rounded-lg border border-rose-200 bg-white px-3 py-1.5 font-mono text-sm text-slate-900 placeholder:font-sans placeholder:text-xs placeholder:text-slate-400 focus:border-rose-500 focus:outline-none dark:border-rose-500/30 dark:bg-zinc-950 dark:text-zinc-100 dark:placeholder:text-zinc-500"
              />
            </div>
            <button
              type="submit"
              disabled={isQuickKilling}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-rose-600 px-4 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-rose-700 active:scale-[0.99] disabled:opacity-60 dark:bg-rose-600 dark:hover:bg-rose-500"
            >
              <PowerOffIcon className="h-3.5 w-3.5" />
              {isQuickKilling ? 'Killing…' : 'Kill Port'}
            </button>
          </form>
          {quickPortError && (
            <p className="px-1 text-xs font-medium text-rose-600 dark:text-rose-400">
              {quickPortError}
            </p>
          )}

          {/* Filter Bar */}
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <div className="relative flex-1">
              <SearchIcon className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400 dark:text-zinc-500" />
              <input
                type="text"
                value={query}
                onChange={(e) => handleQueryChange(e.target.value)}
                placeholder="Filter by port (3000, 3000-3010), app name, PID, or command..."
                aria-label="Filter open ports and apps"
                className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 pl-9 pr-9 text-sm text-slate-900 placeholder:text-slate-400 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-100 dark:placeholder:text-zinc-500 dark:focus:border-cyan-500"
              />
              {query && (
                <button
                  type="button"
                  onClick={() => handleQueryChange('')}
                  aria-label="Clear filter"
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-slate-400 hover:bg-slate-200 hover:text-slate-700 dark:hover:bg-zinc-800 dark:hover:text-zinc-200"
                >
                  <XIcon className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {/* Protocol Filter */}
              <div
                className="inline-flex rounded-xl border border-slate-200 bg-slate-50 p-1 text-xs dark:border-zinc-800 dark:bg-zinc-950"
                role="group"
                aria-label="Protocol filter"
              >
                {(
                  [
                    { id: 'all', label: `All (${snapshot.counts.total})` },
                    { id: 'tcp', label: `TCP (${snapshot.counts.tcp})` },
                    { id: 'udp', label: `UDP (${snapshot.counts.udp})` },
                  ] as const
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setProtocolFilter(item.id)}
                    aria-pressed={protocolFilter === item.id}
                    className={`rounded-lg px-2.5 py-1 font-medium transition ${
                      protocolFilter === item.id
                        ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-50'
                        : 'text-slate-500 hover:text-slate-800 dark:text-zinc-400 dark:hover:text-zinc-200'
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={() => setKillableOnly((prev) => !prev)}
                aria-pressed={killableOnly}
                className={`rounded-xl border px-3 py-1.5 text-xs font-medium transition ${
                  killableOnly
                    ? 'border-emerald-500/40 bg-emerald-50 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300'
                    : 'border-slate-200 bg-slate-50 text-slate-600 hover:text-slate-900 dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-400 dark:hover:text-zinc-200'
                }`}
              >
                Killable Only
              </button>
            </div>
          </div>

          {/* Port Presets + Bulk One-Click Kill Actions */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="mr-1 text-xs font-medium text-slate-400 dark:text-zinc-500">
                Presets:
              </span>
              {PORT_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  title={preset.description}
                  onClick={() => applyPreset(preset.id)}
                  aria-pressed={activePreset === preset.id}
                  className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                    activePreset === preset.id
                      ? 'bg-cyan-600 text-white dark:bg-cyan-500/20 dark:text-cyan-300 dark:ring-1 dark:ring-cyan-500/40'
                      : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-zinc-800/80 dark:text-zinc-300 dark:hover:bg-zinc-800'
                  }`}
                >
                  {preset.label}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {selectedVisibleEntries.length > 0 && (
                <button
                  type="button"
                  onClick={handleKillSelected}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-rose-700"
                >
                  <PowerOffIcon className="h-3.5 w-3.5" />
                  Kill Selected ({selectedVisibleEntries.length})
                </button>
              )}

              {hasActiveFilter && filteredKillableEntries.length > 0 && (
                <button
                  type="button"
                  onClick={handleKillFiltered}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-700 transition hover:bg-rose-100 dark:border-rose-500/35 dark:bg-rose-500/15 dark:text-rose-300 dark:hover:bg-rose-500/25"
                >
                  <BoltIcon className="h-3.5 w-3.5" />
                  Kill All Matching ({filteredKillableEntries.length})
                </button>
              )}
            </div>
          </div>
        </section>

        {fetchError && (
          <div className="rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-800 dark:border-rose-500/30 dark:bg-rose-950/30 dark:text-rose-200">
            {fetchError}
          </div>
        )}

        {/* Ports Table */}
        <section className="overflow-hidden rounded-2xl border border-slate-200/80 bg-white shadow-xs dark:border-zinc-800 dark:bg-zinc-900/80">
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/80 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:border-zinc-800 dark:bg-zinc-950/60 dark:text-zinc-400">
                  <th className="w-10 px-3 py-3 text-center">
                    <input
                      type="checkbox"
                      aria-label="Select all killable ports in view"
                      checked={allVisibleKillableSelected}
                      disabled={filteredKillableEntries.length === 0}
                      onChange={toggleSelectAllVisible}
                      className="h-4 w-4 rounded border-slate-300 accent-cyan-600 disabled:opacity-40 dark:border-zinc-700"
                    />
                  </th>
                  <th className="px-3 py-3">
                    <button
                      type="button"
                      onClick={() => handleSort('port')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-zinc-100"
                    >
                      Port
                      {sortField === 'port' && (
                        <span>{sortDirection === 'asc' ? '↑' : '↓'}</span>
                      )}
                    </button>
                  </th>
                  <th className="px-3 py-3">Proto</th>
                  <th className="px-3 py-3">
                    <button
                      type="button"
                      onClick={() => handleSort('app')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-zinc-100"
                    >
                      Application &amp; Command
                      {sortField === 'app' && (
                        <span>{sortDirection === 'asc' ? '↑' : '↓'}</span>
                      )}
                    </button>
                  </th>
                  <th className="px-3 py-3">PID / User</th>
                  <th className="px-3 py-3">Bind Address</th>
                  <th className="px-3 py-3">
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => handleSort('memory')}
                        className="hover:text-slate-900 dark:hover:text-zinc-100"
                      >
                        Mem
                        {sortField === 'memory' &&
                          (sortDirection === 'asc' ? '↑' : '↓')}
                      </button>
                      <span>·</span>
                      <button
                        type="button"
                        onClick={() => handleSort('uptime')}
                        className="hover:text-slate-900 dark:hover:text-zinc-100"
                      >
                        Uptime
                        {sortField === 'uptime' &&
                          (sortDirection === 'asc' ? '↑' : '↓')}
                      </button>
                    </div>
                  </th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>

              <tbody className="divide-y divide-slate-100 dark:divide-zinc-800/80">
                {filteredEntries.length === 0 ? (
                  <tr>
                    <td
                      colSpan={8}
                      className="px-6 py-14 text-center text-sm text-slate-500 dark:text-zinc-400"
                    >
                      <p className="font-medium text-slate-700 dark:text-zinc-200">
                        No open ports match the current filter.
                      </p>
                      <p className="mt-1 text-xs">
                        Try clearing your search query or switching protocol
                        filters.
                      </p>
                      {hasActiveFilter && (
                        <button
                          type="button"
                          onClick={() => {
                            setQuery('');
                            setActivePreset('all');
                            setProtocolFilter('all');
                            setKillableOnly(false);
                          }}
                          className="mt-3 rounded-lg bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-200 dark:hover:bg-zinc-700"
                        >
                          Reset Filters
                        </button>
                      )}
                    </td>
                  </tr>
                ) : (
                  filteredEntries.map((entry) => {
                    const isExpanded = expandedIds.has(entry.id);
                    const isKilling = killingKeys.has(entry.id);
                    const isSelected = selectedIds.has(entry.id);

                    return (
                      <Fragment key={entry.id}>
                        <tr
                          onClick={() => toggleExpanded(entry.id)}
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
                              aria-label={`Select port ${entry.port} (${entry.appLabel})`}
                              checked={isSelected}
                              disabled={!entry.killable || isKilling}
                              onChange={() => toggleSelectOne(entry.id)}
                              className="h-4 w-4 rounded border-slate-300 accent-cyan-600 disabled:cursor-not-allowed disabled:opacity-35 dark:border-zinc-700"
                            />
                          </td>

                          <td className="whitespace-nowrap px-3 py-3">
                            <span className="inline-flex items-center rounded-lg bg-slate-900 px-2.5 py-1 font-mono text-xs font-semibold text-white dark:bg-zinc-800 dark:text-cyan-300 dark:ring-1 dark:ring-zinc-700">
                              :{entry.port}
                            </span>
                          </td>

                          <td className="whitespace-nowrap px-3 py-3">
                            <span
                              className={`inline-flex items-center rounded-md px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${
                                entry.protocol === 'tcp'
                                  ? 'bg-indigo-50 text-indigo-700 dark:bg-indigo-500/15 dark:text-indigo-300'
                                  : 'bg-violet-50 text-violet-700 dark:bg-violet-500/15 dark:text-violet-300'
                              }`}
                            >
                              {entry.protocol}
                            </span>
                            <div className="mt-0.5 font-mono text-[10px] text-slate-400 dark:text-zinc-500">
                              {entry.state}
                            </div>
                          </td>

                          <td className="max-w-sm px-3 py-3">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-medium text-slate-900 dark:text-zinc-100">
                                {entry.appLabel}
                              </span>
                              {entry.isSelf && (
                                <span className="rounded-md bg-cyan-100 px-1.5 py-0.5 text-[10px] font-semibold text-cyan-800 dark:bg-cyan-500/20 dark:text-cyan-300">
                                  This App
                                </span>
                              )}
                              {!entry.isSelf && !entry.killable && (
                                <span className="rounded-md bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800 dark:bg-amber-500/15 dark:text-amber-300">
                                  Protected
                                </span>
                              )}
                            </div>
                            <div className="mt-0.5 flex items-center gap-1.5 text-xs text-slate-500 dark:text-zinc-400">
                              <ChevronDownIcon
                                className={`h-3.5 w-3.5 shrink-0 transition-transform ${
                                  isExpanded ? 'rotate-180' : ''
                                }`}
                              />
                              <span className="truncate font-mono text-[11px]">
                                {entry.command ||
                                  entry.processName ||
                                  'PID & command hidden without elevated permissions'}
                              </span>
                            </div>
                          </td>

                          <td className="whitespace-nowrap px-3 py-3 font-mono text-xs">
                            <div className="text-slate-800 dark:text-zinc-200">
                              {entry.pid !== null ? entry.pid : '—'}
                            </div>
                            <div className="text-[11px] text-slate-400 dark:text-zinc-500">
                              {entry.user ?? 'root / system'}
                            </div>
                          </td>

                          <td className="whitespace-nowrap px-3 py-3">
                            <div className="font-mono text-xs text-slate-700 dark:text-zinc-300">
                              {entry.addresses.join(', ')}
                            </div>
                            <div className="text-[11px] text-slate-400 dark:text-zinc-500">
                              {entry.exposure === 'loopback'
                                ? 'Localhost only'
                                : entry.exposure === 'all-interfaces'
                                  ? 'All interfaces'
                                  : 'LAN / interface'}
                            </div>
                          </td>

                          <td className="whitespace-nowrap px-3 py-3 font-mono text-xs">
                            <div className="text-slate-700 dark:text-zinc-300">
                              {formatBytes(entry.memoryBytes)}
                              {entry.cpuPercent !== null && (
                                <span className="text-slate-400 dark:text-zinc-500">
                                  {' '}
                                  · {entry.cpuPercent.toFixed(1)}%
                                </span>
                              )}
                            </div>
                            <div className="text-[11px] text-slate-400 dark:text-zinc-500">
                              up {formatDuration(entry.uptimeSeconds)}
                            </div>
                          </td>

                          <td
                            className="whitespace-nowrap px-4 py-3 text-right"
                            onClick={(e) => e.stopPropagation()}
                          >
                            {entry.killable ? (
                              <button
                                type="button"
                                onClick={() => handleKillSingle(entry)}
                                disabled={isKilling}
                                title={`Terminate ${entry.appLabel} (PID ${entry.pid}) in one action`}
                                className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-rose-700 active:scale-95 disabled:cursor-wait disabled:opacity-65 dark:bg-rose-600/90 dark:hover:bg-rose-500"
                              >
                                <PowerOffIcon className="h-3.5 w-3.5" />
                                {isKilling ? 'Killing…' : 'Kill'}
                              </button>
                            ) : (
                              <span
                                title={entry.unremovableReason ?? 'Protected'}
                                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-100 px-2.5 py-1.5 text-xs font-medium text-slate-500 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-500"
                              >
                                <ShieldLockIcon className="h-3.5 w-3.5" />
                                {entry.isSelf ? 'This App' : 'Locked'}
                              </span>
                            )}
                          </td>
                        </tr>

                        {isExpanded && (
                          <tr className="bg-slate-50/70 dark:bg-zinc-950/70">
                            <td colSpan={8} className="px-6 py-3.5">
                              <div className="grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
                                <div className="sm:col-span-2 lg:col-span-3">
                                  <span className="font-semibold text-slate-500 dark:text-zinc-400">
                                    Full Command
                                  </span>
                                  <div className="mt-1 flex items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2 font-mono text-[11px] text-slate-800 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-200">
                                    <span className="break-all">
                                      {entry.command ||
                                        entry.unremovableReason ||
                                        'Unavailable'}
                                    </span>
                                    {entry.command && (
                                      <button
                                        type="button"
                                        onClick={() =>
                                          void copyText(
                                            entry.command!,
                                            'command',
                                          )
                                        }
                                        className="shrink-0 rounded bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-600 hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-300 dark:hover:bg-zinc-700"
                                      >
                                        Copy
                                      </button>
                                    )}
                                  </div>
                                </div>

                                <div>
                                  <span className="font-semibold text-slate-500 dark:text-zinc-400">
                                    Working Directory
                                  </span>
                                  <p className="mt-1 break-all font-mono text-[11px] text-slate-700 dark:text-zinc-300">
                                    {entry.cwd ?? '—'}
                                  </p>
                                </div>

                                <div>
                                  <span className="font-semibold text-slate-500 dark:text-zinc-400">
                                    Process Tree &amp; Sockets
                                  </span>
                                  <p className="mt-1 font-mono text-[11px] text-slate-700 dark:text-zinc-300">
                                    PID: {entry.pid ?? '—'} · PPID:{' '}
                                    {entry.ppid ?? '—'} · Bindings:{' '}
                                    {entry.addresses
                                      .map((a) => `${a}:${entry.port}`)
                                      .join(', ')}
                                  </p>
                                </div>

                                <div>
                                  <span className="font-semibold text-slate-500 dark:text-zinc-400">
                                    CLI Equivalent
                                  </span>
                                  {entry.pid !== null ? (
                                    <div className="mt-1 flex items-center gap-2">
                                      <code className="inline-flex items-center gap-1 rounded bg-slate-200/80 px-2 py-0.5 font-mono text-[11px] text-slate-800 dark:bg-zinc-800 dark:text-zinc-200">
                                        <TerminalIcon className="h-3 w-3" />
                                        kill -9 {entry.pid}
                                      </code>
                                      <button
                                        type="button"
                                        onClick={() =>
                                          void copyText(
                                            `kill -9 ${entry.pid}`,
                                            'kill command',
                                          )
                                        }
                                        className="rounded bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-600 hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-300 dark:hover:bg-zinc-700"
                                      >
                                        Copy
                                      </button>
                                    </div>
                                  ) : (
                                    <p className="mt-1 text-[11px] text-slate-500 dark:text-zinc-400">
                                      {entry.unremovableReason}
                                    </p>
                                  )}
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
      </div>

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
