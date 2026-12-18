import { cookies } from 'next/headers';
import { type NextRequest } from 'next/server';

import {
  addUfwRule,
  deleteUfwRules,
  UFW_SUDO_COOKIE_NAME,
} from '@/lib/ufw-service';
import type { AddUfwRuleInput, DeleteUfwRulesInput } from '@/lib/ufw-types';

const NO_STORE_HEADERS = {
  'Cache-Control': 'no-store, max-age=0',
};

export async function POST(request: NextRequest) {
  let body: AddUfwRuleInput;

  try {
    body = (await request.json()) as AddUfwRuleInput;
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
    const result = await addUfwRule(body, sessionId);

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
            : 'Unexpected error while adding UFW rule.',
      },
      { status: 500, headers: NO_STORE_HEADERS },
    );
  }
}

export async function DELETE(request: NextRequest) {
  let body: DeleteUfwRulesInput;

  try {
    body = (await request.json()) as DeleteUfwRulesInput;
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
    const result = await deleteUfwRules(body, sessionId);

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
            : 'Unexpected error while deleting UFW rule(s).',
      },
      { status: 500, headers: NO_STORE_HEADERS },
    );
  }
}
