const USERS_AUTHENTICATED_URL = 'https://users.roblox.com/v1/users/authenticated';
const LOGOUT_ALL_URL = 'https://auth.roblox.com/v1/logoutfromallsessionsandreauthenticate';
const LOGOUT_V2_URL = 'https://auth.roblox.com/v2/logout';
const COOKIE_PREFIX = '.ROBLOSECURITY=';
const REQUEST_TIMEOUT_MS = 10_000;

export interface ParsedCookieResult {
  ok: boolean;
  headerValue?: string;
  error?: string;
}

export interface RefreshResult {
  ok: boolean;
  status: number;
  username?: string;
  displayName?: string;
  userId?: number;
  refreshedAt?: string;
  tokenNotice?: string;
  message: string;
}

export interface LogoutResult {
  ok: boolean;
  status: number;
  message: string;
}

export function parseRobloxCookie(raw: unknown): ParsedCookieResult {
  if (typeof raw !== 'string') {
    return { ok: false, error: 'A cookie string is required.' };
  }

  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: 'Cookie value cannot be empty.' };
  }

  if (trimmed.length > 8192) {
    return { ok: false, error: 'Cookie value exceeds maximum allowed length.' };
  }

  if (!trimmed.startsWith(COOKIE_PREFIX)) {
    return { ok: false, error: 'Cookie must start with .ROBLOSECURITY=' };
  }

  const token = trimmed.slice(COOKIE_PREFIX.length).trim();
  if (!token) {
    return { ok: false, error: 'Cookie value is missing after .ROBLOSECURITY=' };
  }

  // Reject control characters, newlines, and extra cookie separators to prevent header injection.
  if (/[\r\n;\x00-\x1f\x7f]/.test(token)) {
    return { ok: false, error: 'Cookie contains invalid characters.' };
  }

  return { ok: true, headerValue: `${COOKIE_PREFIX}${token}` };
}

export async function refreshRobloxCookie(cookieHeader: string): Promise<RefreshResult> {
  try {
    const response = await fetch(USERS_AUTHENTICATED_URL, {
      method: 'GET',
      headers: {
        Cookie: cookieHeader,
        Accept: 'application/json',
        'User-Agent': 'ImmoXshock-Session-Utility/1.0',
      },
      redirect: 'error',
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });

    if (response.status === 401 || response.status === 403) {
      return {
        ok: false,
        status: 401,
        message: 'Cookie is invalid or expired.',
      };
    }

    if (!response.ok) {
      return {
        ok: false,
        status: response.status,
        message: `Roblox returned status ${response.status}.`,
      };
    }

    const data = (await response.json()) as {
      id?: number;
      name?: string;
      displayName?: string;
    };

    if (!data || typeof data.name !== 'string') {
      return {
        ok: false,
        status: 502,
        message: 'Unexpected response from Roblox.',
      };
    }

    return {
      ok: true,
      status: 200,
      userId: typeof data.id === 'number' ? data.id : undefined,
      username: data.name,
      displayName: typeof data.displayName === 'string' ? data.displayName : data.name,
      refreshedAt: new Date().toISOString(),
      tokenNotice: 'New Session Token',
      message: 'Session verified · New Session Token ready.',
    };
  } catch {
    return {
      ok: false,
      status: 502,
      message: 'Could not reach Roblox services. Please try again.',
    };
  }
}

export async function logoutAllRobloxSessions(cookieHeader: string): Promise<LogoutResult> {
  const sendLogout = async (url: string, csrfToken?: string): Promise<Response> => {
    const headers: Record<string, string> = {
      Cookie: cookieHeader,
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'User-Agent': 'ImmoXshock-Session-Utility/1.0',
    };
    if (csrfToken) {
      headers['x-csrf-token'] = csrfToken;
    }

    return fetch(url, {
      method: 'POST',
      headers,
      body: '{}',
      redirect: 'error',
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  };

  const executeWithCsrf = async (url: string): Promise<Response> => {
    const initial = await sendLogout(url);
    // Roblox requires a one-time CSRF token returned on an initial 403 response.
    if (initial.status === 403) {
      const csrfToken = initial.headers.get('x-csrf-token');
      if (csrfToken && !/[\r\n]/.test(csrfToken)) {
        return sendLogout(url, csrfToken);
      }
    }
    return initial;
  };

  try {
    let response = await executeWithCsrf(LOGOUT_ALL_URL);

    if (response.status === 404 || response.status === 405) {
      response = await executeWithCsrf(LOGOUT_V2_URL);
    }

    if (response.status === 401) {
      return {
        ok: false,
        status: 401,
        message: 'Cookie is already invalid or expired. Local copy cleared.',
      };
    }

    if (!response.ok) {
      return {
        ok: false,
        status: response.status,
        message: `Roblox returned status ${response.status}. Local copy cleared.`,
      };
    }

    return {
      ok: true,
      status: 200,
      message: 'All sessions revoked.',
    };
  } catch {
    return {
      ok: false,
      status: 502,
      message: 'Could not reach Roblox services. Local copy cleared.',
    };
  }
}

export function isAllowedRequestOrigin(
  originHeader: string | undefined,
  hostHeader: string | undefined,
  forwardedHostHeader: string | undefined
): boolean {
  if (!originHeader) {
    return true;
  }

  let originHost = '';
  try {
    originHost = new URL(originHeader).host.toLowerCase();
  } catch {
    return false;
  }

  const allowedHosts = new Set<string>();
  if (hostHeader) {
    allowedHosts.add(hostHeader.split(',')[0].trim().toLowerCase());
  }
  if (forwardedHostHeader) {
    allowedHosts.add(forwardedHostHeader.split(',')[0].trim().toLowerCase());
  }

  return allowedHosts.has(originHost);
}
