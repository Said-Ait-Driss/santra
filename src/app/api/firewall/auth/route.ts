import { cookies } from 'next/headers';
import { type NextRequest } from 'next/server';

import {
  getUfwSnapshot,
  lockUfwSession,
  UFW_SUDO_COOKIE_NAME,
  unlockUfwSession,
} from '@/lib/ufw-service';

const NO_STORE_HEADERS = {
  'Cache-Control': 'no-store, max-age=0',
};

export async function POST(request: NextRequest) {
  let body: { password?: string };

  try {
    body = (await request.json()) as { password?: string };
  } catch {
    return Response.json(
      { ok: false, error: 'Invalid JSON request body.' },
      { status: 400, headers: NO_STORE_HEADERS },
    );
  }

  const password = typeof body?.password === 'string' ? body.password : '';
  const auth = await unlockUfwSession(password);

  if (!auth.ok || !auth.sessionId) {
    return Response.json(
      { ok: false, error: auth.error || 'Authentication failed.' },
      { status: 401, headers: NO_STORE_HEADERS },
    );
  }

  const cookieStore = await cookies();
  const isHttps = request.headers.get('x-forwarded-proto') === 'https';

  cookieStore.set(UFW_SUDO_COOKIE_NAME, auth.sessionId, {
    httpOnly: true,
    sameSite: 'strict',
    secure: isHttps,
    path: '/',
    maxAge: 15 * 60,
  });

  const snapshot = await getUfwSnapshot(auth.sessionId);

  return Response.json(
    {
      ok: true,
      message: 'Sudo session unlocked for UFW management.',
      expiresAt: auth.expiresAt,
      snapshot,
    },
    { status: 200, headers: NO_STORE_HEADERS },
  );
}

export async function DELETE() {
  const cookieStore = await cookies();
  const sessionId = cookieStore.get(UFW_SUDO_COOKIE_NAME)?.value ?? null;
  lockUfwSession(sessionId);
  cookieStore.delete(UFW_SUDO_COOKIE_NAME);

  const snapshot = await getUfwSnapshot(null);

  return Response.json(
    {
      ok: true,
      message: 'Sudo session locked.',
      snapshot,
    },
    { status: 200, headers: NO_STORE_HEADERS },
  );
}
