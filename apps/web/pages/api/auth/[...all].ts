import type { NextApiRequest, NextApiResponse } from 'next';
import { toNodeHandler } from 'better-auth/node';
import { ensureLocalSqliteAuthSchemaReady, getAuth } from '@/lib/auth';
import proxyHandler from '../[...path]';

export const config = {
  api: {
    bodyParser: false,
  },
};

const LEGACY_FASTAPI_AUTH_PATHS = new Set([
  '/api/auth/session',
  '/api/auth/login',
  '/api/auth/logout',
]);

async function readRawBody(req: NextApiRequest): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });
    req.on('end', () => {
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', reject);
  });
}

export default async function betterAuthHandler(
  req: NextApiRequest,
  res: NextApiResponse
): Promise<void> {
  const rawPath = (req.url || '').split('?')[0];
  if (LEGACY_FASTAPI_AUTH_PATHS.has(rawPath)) {
    if ((req.method || 'GET').toUpperCase() === 'POST') {
      const text = await readRawBody(req);
      if (text) {
        req.body = text;
      }
    }
    await proxyHandler(req, res);
    return;
  }

  try {
    await ensureLocalSqliteAuthSchemaReady();
    const handler = toNodeHandler(getAuth());
    await handler(req, res);
  } catch (error) {
    const message =
      error instanceof Error ? error.message : 'Authentication handler failure';
    if (!res.headersSent) {
      res.status(500).json({
        error: 'AUTH_RUNTIME_ERROR',
        message,
      });
    }
  }
}
