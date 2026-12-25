import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isAllowedRequestOrigin,
  logoutAllRobloxSessions,
  parseRobloxCookie,
  refreshRobloxCookie,
} from './lib/roblox.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT) || 3000;
const isProduction = process.env.NODE_ENV === 'production';

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(express.json({ limit: '16kb' }));

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  app.post('/api/refresh', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const origin = req.get('origin');
    const host = req.get('host');
    const forwardedHost = req.get('x-forwarded-host');
    if (!isAllowedRequestOrigin(origin, host, forwardedHost)) {
      res.status(403).json({ ok: false, message: 'Cross-origin request rejected.' });
      return;
    }

    if (req.get('x-requested-with') !== 'ImmoXshock') {
      res.status(403).json({ ok: false, message: 'Missing required request header.' });
      return;
    }

    const parsed = parseRobloxCookie(req.body?.cookie);
    if (!parsed.ok || !parsed.headerValue) {
      res.status(400).json({ ok: false, message: parsed.error || 'Invalid cookie.' });
      return;
    }

    const result = await refreshRobloxCookie(parsed.headerValue);
    res.status(result.ok ? 200 : result.status).json(result);
  });

  app.post('/api/logout', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const origin = req.get('origin');
    const host = req.get('host');
    const forwardedHost = req.get('x-forwarded-host');
    if (!isAllowedRequestOrigin(origin, host, forwardedHost)) {
      res.status(403).json({ ok: false, message: 'Cross-origin request rejected.' });
      return;
    }

    if (req.get('x-requested-with') !== 'ImmoXshock') {
      res.status(403).json({ ok: false, message: 'Missing required request header.' });
      return;
    }

    const parsed = parseRobloxCookie(req.body?.cookie);
    if (!parsed.ok || !parsed.headerValue) {
      res.status(400).json({ ok: false, message: parsed.error || 'Invalid cookie.' });
      return;
    }

    const result = await logoutAllRobloxSessions(parsed.headerValue);
    res.status(result.ok ? 200 : result.status).json(result);
  });

  // Handle malformed JSON bodies safely without exposing stack traces.
  app.use((err: Error & { status?: number }, _req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (err && (err.status === 400 || err.status === 413)) {
      res.status(err.status).json({
        ok: false,
        message: err.status === 413 ? 'Payload too large.' : 'Invalid JSON body.',
      });
      return;
    }
    next(err);
  });

  if (isProduction) {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR !== 'true',
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err instanceof Error ? err.message : err);
  process.exit(1);
});
