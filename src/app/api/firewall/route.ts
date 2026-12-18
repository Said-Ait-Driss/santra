import { cookies } from 'next/headers';
import { connection, type NextRequest } from 'next/server';

import {
  getUfwSnapshot,
  UFW_SUDO_COOKIE_NAME,
  updateUfwSettings,
} from '@/lib/ufw-service';
import type { UfwConfigPatchInput } from '@/lib/ufw-types';

const NO_STORE_HEADERS = {
  'Cache-Control': 'no-store, max-age=0',
};

export async function GET() {
  await connection();
  try {
    const cookieStore = await cookies();
    const sessionId = cookieStore.get(UFW_SUDO_COOKIE_NAME)?.value ?? null;
    const snapshot = await getUfwSnapshot(sessionId);

    return Response.json(snapshot, { headers: NO_STORE_HEADERS });
  } catch (err) {
    return Response.json(
      {
        error:
          err instanceof Error
            ? err.message
            : 'Failed to inspect UFW firewall status.',
      },
      { status: 500, headers: NO_STORE_HEADERS },
    );
  }
}

export async function PATCH(request: NextRequest) {
  let body: UfwConfigPatchInput;

  try {
    body = (await request.json()) as UfwConfigPatchInput;
  } catch {
    return Response.json(
      { ok: false, error: 'Invalid JSON request body.' },
      { status: 400, headers: NO_STORE_HEADERS },
    );
  }

  if (!body || typeof body !== 'object') {
    return Response.json(
      { ok: false, error: 'Request body must be a JSON object.' },
      { status: 400, headers: NO_STORE_HEADERS },
    );
  }

  try {
    const cookieStore = await cookies();
    const sessionId = cookieStore.get(UFW_SUDO_COOKIE_NAME)?.value ?? null;
    const result = await updateUfwSettings(body, sessionId);

    const status = result.ok
      ? 200
      : result.snapshot?.privilegeMode === 'unprivileged'
        ? 403
        : 400;

    return Response.json(result, { status, headers: NO_STORE_HEADERS });
  } catch (err) {
    return Response.json(
      {
        ok: false,
        error:
          err instanceof Error
            ? err.message
            : 'Unexpected error while updating UFW configuration.',
      },
      { status: 500, headers: NO_STORE_HEADERS },
    );
  }
}
