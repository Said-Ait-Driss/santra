import { type NextRequest } from 'next/server';

import { killProcesses } from '@/lib/ports-service';
import type { KillRequestBody } from '@/lib/types';

export async function POST(request: NextRequest) {
  let body: KillRequestBody;

  try {
    body = (await request.json()) as KillRequestBody;
  } catch {
    return Response.json(
      { error: 'Invalid JSON request body.' },
      { status: 400 },
    );
  }

  if (!body || typeof body !== 'object') {
    return Response.json(
      { error: 'Request body must be a JSON object.' },
      { status: 400 },
    );
  }

  const hasPid = typeof body.pid === 'number';
  const hasPids = Array.isArray(body.pids) && body.pids.length > 0;
  const hasPorts = Array.isArray(body.ports) && body.ports.length > 0;
  const hasTargets = Array.isArray(body.targets) && body.targets.length > 0;

  if (!hasPid && !hasPids && !hasPorts && !hasTargets) {
    return Response.json(
      {
        error:
          'Provide at least one target via `pid`, `pids`, `ports`, or `targets`.',
      },
      { status: 400 },
    );
  }

  try {
    const result = await killProcesses(body);

    if (result.results.length === 0) {
      return Response.json(
        {
          error: 'No matching target processes were found.',
          ...result,
        },
        { status: 404 },
      );
    }

    return Response.json(result, {
      status: 200,
      headers: {
        'Cache-Control': 'no-store, max-age=0',
      },
    });
  } catch (err) {
    return Response.json(
      {
        error:
          err instanceof Error
            ? err.message
            : 'Unexpected error while terminating process.',
      },
      { status: 500 },
    );
  }
}
