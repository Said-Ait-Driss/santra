'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';

import { ActivityIcon, FlameIcon, SentraShieldIcon } from './icons';

const MODULES = [
  {
    id: 'port-guard',
    href: '/',
    label: 'PortGuard',
    subtitle: 'Open Ports & Processes',
    Icon: ActivityIcon,
    isActive: (pathname: string) =>
      pathname === '/' || pathname.startsWith('/ports'),
  },
  {
    id: 'firewall-manager',
    href: '/firewall',
    label: 'Firewall Manager',
    subtitle: 'UFW Rules & Policy',
    Icon: FlameIcon,
    isActive: (pathname: string) => pathname.startsWith('/firewall'),
  },
] as const;

export function ModuleNavSkeleton() {
  return (
    <nav
      aria-label="Sentra modules"
      className="sticky top-0 z-40 border-b border-slate-200/80 bg-white/85 backdrop-blur-md dark:border-zinc-800 dark:bg-zinc-950/85"
    >
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3 sm:px-6 lg:px-8">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-900 text-white dark:bg-zinc-800 dark:text-cyan-400">
            <SentraShieldIcon className="h-4 w-4" />
          </div>
          <div>
            <span className="text-sm font-semibold tracking-tight text-slate-950 dark:text-zinc-50">
              Sentra
            </span>
            <span className="ml-2 hidden text-xs text-slate-400 dark:text-zinc-500 sm:inline">
              Host &amp; Network Suite
            </span>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <div className="h-9 w-28 animate-pulse rounded-xl bg-slate-100 dark:bg-zinc-900" />
          <div className="h-9 w-36 animate-pulse rounded-xl bg-slate-100 dark:bg-zinc-900" />
        </div>
      </div>
    </nav>
  );
}

export default function ModuleNav() {
  const pathname = usePathname() ?? '/';

  return (
    <nav
      aria-label="Sentra modules"
      className="sticky top-0 z-40 border-b border-slate-200/80 bg-white/85 backdrop-blur-md dark:border-zinc-800 dark:bg-zinc-950/85"
    >
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-2.5 sm:px-6 lg:px-8">
        <Link href="/" className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-900 text-white shadow-xs dark:bg-zinc-800 dark:text-cyan-400 dark:ring-1 dark:ring-zinc-700">
            <SentraShieldIcon className="h-4 w-4" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-sm font-semibold tracking-tight text-slate-950 dark:text-zinc-50">
              Sentra
            </span>
            <span className="hidden text-xs text-slate-400 dark:text-zinc-500 sm:inline">
              System Control Suite
            </span>
          </div>
        </Link>

        <div
          className="flex items-center gap-1.5 rounded-xl border border-slate-200/90 bg-slate-100/80 p-1 dark:border-zinc-800 dark:bg-zinc-900/80"
          role="tablist"
          aria-label="Application modules"
        >
          {MODULES.map((mod) => {
            const active = mod.isActive(pathname);
            const Icon = mod.Icon;
            return (
              <Link
                key={mod.id}
                href={mod.href}
                aria-current={active ? 'page' : undefined}
                className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  active
                    ? 'bg-white text-slate-950 shadow-xs ring-1 ring-slate-200/80 dark:bg-zinc-800 dark:text-zinc-50 dark:ring-zinc-700'
                    : 'text-slate-600 hover:bg-white/60 hover:text-slate-900 dark:text-zinc-400 dark:hover:bg-zinc-800/50 dark:hover:text-zinc-100'
                }`}
              >
                <Icon
                  className={`h-3.5 w-3.5 ${
                    active
                      ? mod.id === 'port-guard'
                        ? 'text-cyan-600 dark:text-cyan-400'
                        : 'text-amber-600 dark:text-amber-400'
                      : 'text-slate-400 dark:text-zinc-500'
                  }`}
                />
                <span>{mod.label}</span>
              </Link>
            );
          })}
        </div>
      </div>
    </nav>
  );
}
