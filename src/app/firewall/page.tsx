import type { Metadata } from 'next';
import { cookies } from 'next/headers';
import { connection } from 'next/server';
import { Suspense } from 'react';

import FirewallManager from '@/components/firewall-manager';
import { getUfwSnapshot, UFW_SUDO_COOKIE_NAME } from '@/lib/ufw-service';

export const metadata: Metadata = {
  title: 'Firewall Manager',
  description:
    'Manage UFW firewall rules, default incoming/outgoing/routed policies, logging levels, and application profiles.',
};

async function FirewallLoader() {
  await connection();
  const cookieStore = await cookies();
  const sessionId = cookieStore.get(UFW_SUDO_COOKIE_NAME)?.value ?? null;
  const initialSnapshot = await getUfwSnapshot(sessionId);
  return <FirewallManager initialSnapshot={initialSnapshot} />;
}

function FirewallSkeleton() {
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
        <div className="h-44 animate-pulse rounded-2xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900" />
        <div className="h-72 animate-pulse rounded-2xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900" />
      </div>
    </div>
  );
}

export default function FirewallPage() {
  return (
    <Suspense fallback={<FirewallSkeleton />}>
      <FirewallLoader />
    </Suspense>
  );
}
