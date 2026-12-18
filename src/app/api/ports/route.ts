import { connection, type NextRequest } from 'next/server';

import { matchesPortEntry, parsePortQuery } from '@/lib/port-query';
import { listOpenPorts } from '@/lib/ports-service';
import type { ProtocolFilter } from '@/lib/types';

export async function GET(request: NextRequest) {
  await connection();

  try {
    const snapshot = await listOpenPorts();

    const q = request.nextUrl.searchParams.get('q') ?? '';
    const protocolParam = request.nextUrl.searchParams.get('protocol');
    const protocol: ProtocolFilter =
      protocolParam === 'tcp' || protocolParam === 'udp' ? protocolParam : 'all';

    if (!q.trim() && protocol === 'all') {
      return Response.json(snapshot, {
        headers: {
          'Cache-Control': 'no-store, max-age=0',
        },
      });
    }

    const parsed = parsePortQuery(q);
    const filteredEntries = snapshot.entries.filter((entry) => {
      if (protocol !== 'all' && entry.protocol !== protocol) return false;
      return matchesPortEntry(entry, parsed);
    });

    return Response.json(
      {
        ...snapshot,
        entries: filteredEntries,
      },
      {
        headers: {
          'Cache-Control': 'no-store, max-age=0',
        },
      },
    );
  } catch (err) {
    return Response.json(
      {
        error:
          err instanceof Error
            ? err.message
            : 'Failed to inspect open system ports.',
      },
      {
        status: 500,
        headers: {
          'Cache-Control': 'no-store, max-age=0',
        },
      },
    );
  }
}
