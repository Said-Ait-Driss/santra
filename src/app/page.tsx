import type { Metadata } from 'next';
import { connection } from 'next/server';
import { Suspense } from 'react';

import PortMonitor from '@/components/port-monitor';
import { listOpenPorts } from '@/lib/ports-service';

export const metadata: Metadata = {
  title: 'PortGuard',
  description:
    'Inspect active listening TCP/UDP ports, filter by port or app, and terminate processes in one action.',
};

async function PortMonitorLoader() {
  await connection();
  const initialSnapshot = await listOpenPorts();
  return <PortMonitor initialSnapshot={initialSnapshot} />;
}

function PortMonitorSkeleton() {
  return (
    <div className="bg-slate-50 px-4 py-6 dark:bg-zinc-950 sm:px-6 lg:px-8">
      <div className="mx-auto flex max-w-7xl flex-col gap-5">
        <div className="h-24 animate-pulse rounded-2xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900" />
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          {Array.from({ length: 4 }).map((_, idx) => (
            <div
              key={idx}
              className="h-20 animate-pulse rounded-xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900"
            />
          ))}
        </div>
        <div className="h-28 animate-pulse rounded-2xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900" />
        <div className="h-80 animate-pulse rounded-2xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900" />
      </div>
    </div>
  );
}

export default function Home() {
  return (
    <Suspense fallback={<PortMonitorSkeleton />}>
      <PortMonitorLoader />
    </Suspense>
  );
}
