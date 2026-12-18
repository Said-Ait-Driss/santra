import type { Metadata } from 'next';
import { Geist, Geist_Mono } from 'next/font/google';
import { Suspense } from 'react';

import ModuleNav, { ModuleNavSkeleton } from '@/components/module-nav';
import './globals.css';

const geistSans = Geist({
  variable: '--font-geist-sans',
  subsets: ['latin'],
});

const geistMono = Geist_Mono({
  variable: '--font-geist-mono',
  subsets: ['latin'],
});

export const metadata: Metadata = {
  title: {
    default: 'Sentra — PortGuard & Firewall Manager',
    template: '%s · Sentra',
  },
  description:
    'Sentra local system control suite: inspect open TCP/UDP ports with PortGuard and manage UFW firewall rules with Firewall Manager.',
};

export default function RootLayout({ children }: LayoutProps<'/'>) {
  return (
    <html
      lang="en"
      className={`${geistSans.variable} ${geistMono.variable} h-full antialiased`}
    >
      <body className="min-h-full flex flex-col bg-slate-50 text-slate-900 selection:bg-cyan-500/20 selection:text-cyan-700 dark:bg-zinc-950 dark:text-zinc-100 dark:selection:text-cyan-200">
        <Suspense fallback={<ModuleNavSkeleton />}>
          <ModuleNav />
        </Suspense>
        <main className="flex-1">{children}</main>
      </body>
    </html>
  );
}
