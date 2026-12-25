import type { IncomingMessage, ServerResponse } from 'node:http';
import { isAllowedRequestOrigin, logoutAllRobloxSessions, parseRobloxCookie } from '../lib/roblox.js';

interface VercelRequest extends IncomingMessage {
  body?: unknown;
  method?: string;
}

interface VercelResponse extends ServerResponse {
  status: (code: number) => VercelResponse;
  json: (payload: unknown) => VercelResponse;
}

function getHeader(req: VercelRequest, name: string): string | undefined {
  const val = req.headers[name.toLowerCase()];
  return Array.isArray(val) ? val[0] : val;
}

function sendJson(res: VercelResponse, statusCode: number, payload: unknown): void {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (typeof res.status === 'function' && typeof res.json === 'function') {
    res.status(statusCode).json(payload);
    return;
  }
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(payload));
}

async function readJsonBody(req: VercelRequest): Promise<Record<string, unknown>> {
  if (req.body && typeof req.body === 'object') {
    return req.body as Record<string, unknown>;
  }
  if (typeof req.body === 'string') {
    return JSON.parse(req.body) as Record<string, unknown>;
  }

  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > 16_384) {
      throw new Error('PAYLOAD_TOO_LARGE');
    }
    chunks.push(buf);
  }
  if (chunks.length === 0) {
    return {};
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>;
}

export default async function handler(req: VercelRequest, res: VercelResponse): Promise<void> {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    sendJson(res, 405, { ok: false, message: 'Method not allowed.' });
    return;
  }

  const origin = getHeader(req, 'origin');
  const host = getHeader(req, 'host');
  const forwardedHost = getHeader(req, 'x-forwarded-host');
  if (!isAllowedRequestOrigin(origin, host, forwardedHost)) {
    sendJson(res, 403, { ok: false, message: 'Cross-origin request rejected.' });
    return;
  }

  if (getHeader(req, 'x-requested-with') !== 'ImmoXshock') {
    sendJson(res, 403, { ok: false, message: 'Missing required request header.' });
    return;
  }

  let body: Record<string, unknown>;
  try {
    body = await readJsonBody(req);
  } catch (err) {
    const code = err instanceof Error && err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400;
    sendJson(res, code, { ok: false, message: code === 413 ? 'Payload too large.' : 'Invalid JSON body.' });
    return;
  }

  const parsed = parseRobloxCookie(body.cookie);
  if (!parsed.ok || !parsed.headerValue) {
    sendJson(res, 400, { ok: false, message: parsed.error || 'Invalid cookie.' });
    return;
  }

  const result = await logoutAllRobloxSessions(parsed.headerValue);
  sendJson(res, result.ok ? 200 : result.status, result);
}
