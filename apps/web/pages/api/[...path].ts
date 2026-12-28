import type { NextApiRequest, NextApiResponse } from 'next';

const SAFE_ID_REGEX = /^[A-Za-z0-9_-]{1,64}$/;
const SAFE_SERVER_ID_REGEX = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
// MANTLE's auth flow uses Better Auth Bearer JWTs (three base64url segments).
// The proxy forwards only that shape; arbitrary credential values are not MANTLE auth material.
const BEARER_JWT_REGEX = /^Bearer\s+[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/i;

interface MatchedRoute {
  upstreamPath: string;
  allowedMethods: readonly string[];
  allowedQueryKeys?: readonly string[];
  timeoutMs: number;
  public?: boolean;
}

export const config = {
  api: {
    bodyParser: {
      sizeLimit: '1mb',
    },
  },
};

function getTrustedBackendBaseUrl(): string {
  const raw = (process.env.MANTLE_API_URL || 'http://127.0.0.1:8000').trim();
  const parsed = new URL(raw);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Unsupported backend protocol.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Backend URL must not include embedded credentials.');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('Backend URL must not contain query or hash fragments.');
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, '');
}

function sanitizeErrorText(input: string): string {
  return input
    .replace(/[A-Za-z]:\\[^\s"',;)}]+/g, '[redacted-path]')
    .replace(/\/(?:Users|home|var|tmp|opt|app|etc|srv)\/[^\s"',;)}]+/g, '[redacted-path]')
    .slice(0, 400);
}

function formatSafeErrorDetail(parsed: unknown, fallback: string): string {
  if (!parsed || typeof parsed !== 'object' || !('detail' in parsed)) {
    return fallback;
  }
  const detail = (parsed as { detail: unknown }).detail;
  if (typeof detail === 'string') {
    return sanitizeErrorText(detail) || fallback;
  }
  if (Array.isArray(detail)) {
    const msgs = detail
      .map((item) => {
        if (item && typeof item === 'object' && 'msg' in item) {
          return sanitizeErrorText(String((item as { msg: unknown }).msg));
        }
        return '';
      })
      .filter(Boolean);
    return msgs.length > 0 ? msgs.join('; ') : fallback;
  }
  return fallback;
}

function matchAllowedRoute(rawUrl: string | undefined): MatchedRoute | null {
  if (!rawUrl || !rawUrl.startsWith('/api/')) {
    return null;
  }
  // Reject scheme-relative URLs, backslashes, null bytes, or encoded traversal.
  if (
    rawUrl.startsWith('//') ||
    rawUrl.includes('\\') ||
    rawUrl.includes('\0') ||
    /%2e|%2f|%5c/i.test(rawUrl)
  ) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl, 'http://127.0.0.1');
  } catch {
    return null;
  }

  if (parsed.origin !== 'http://127.0.0.1') {
    return null;
  }

  const pathname = parsed.pathname;
  if (pathname.includes('..') || pathname.includes('//')) {
    return null;
  }

  if (
    pathname.startsWith('/api/auth/') &&
    pathname !== '/api/auth/session' &&
    pathname !== '/api/auth/login' &&
    pathname !== '/api/auth/logout'
  ) {
    // Better Auth routes are handled exclusively by pages/api/auth/[...all].ts.
    return null;
  }

  if (pathname === '/api/health') {
    return {
      upstreamPath: '/health',
      allowedMethods: ['GET'],
      timeoutMs: 10000,
      public: true,
    };
  }

  if (pathname === '/api/redteam/catalog') {
    return {
      upstreamPath: '/api/redteam/catalog',
      allowedMethods: ['GET'],
      timeoutMs: 15000,
    };
  }

  if (pathname === '/api/redteam/runs') {
    return {
      upstreamPath: '/api/redteam/runs',
      allowedMethods: ['GET', 'POST'],
      allowedQueryKeys: ['limit', 'offset'],
      timeoutMs: 45000,
    };
  }

  const segments = pathname.split('/').filter(Boolean);
  // ['api', 'redteam', 'runs', '<run_id>']
  if (
    segments.length === 4 &&
    segments[0] === 'api' &&
    segments[1] === 'redteam' &&
    segments[2] === 'runs' &&
    SAFE_ID_REGEX.test(segments[3])
  ) {
    return {
      upstreamPath: `/api/redteam/runs/${segments[3]}`,
      allowedMethods: ['GET'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'redteam', 'runs', '<run_id>', 'replay' | 'evidence' | 'export']
  if (
    segments.length === 5 &&
    segments[0] === 'api' &&
    segments[1] === 'redteam' &&
    segments[2] === 'runs' &&
    SAFE_ID_REGEX.test(segments[3])
  ) {
    const action = segments[4];
    if (action === 'replay') {
      return {
        upstreamPath: `/api/redteam/runs/${segments[3]}/replay`,
        allowedMethods: ['POST'],
        timeoutMs: 45000,
      };
    }
    if (action === 'evidence') {
      return {
        upstreamPath: `/api/redteam/runs/${segments[3]}/evidence`,
        allowedMethods: ['GET'],
        timeoutMs: 15000,
      };
    }
    if (action === 'export') {
      return {
        upstreamPath: `/api/redteam/runs/${segments[3]}/export`,
        allowedMethods: ['GET'],
        timeoutMs: 15000,
      };
    }
    return null;
  }

  if (pathname === '/api/redteam/regressions') {
    return {
      upstreamPath: '/api/redteam/regressions',
      allowedMethods: ['GET', 'POST'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'redteam', 'regressions', '<regression_id>', 'rerun']
  if (
    segments.length === 5 &&
    segments[0] === 'api' &&
    segments[1] === 'redteam' &&
    segments[2] === 'regressions' &&
    SAFE_ID_REGEX.test(segments[3]) &&
    segments[4] === 'rerun'
  ) {
    return {
      upstreamPath: `/api/redteam/regressions/${segments[3]}/rerun`,
      allowedMethods: ['POST'],
      timeoutMs: 45000,
    };
  }

  if (pathname === '/api/mcp/connections') {
    return {
      upstreamPath: '/api/mcp/connections',
      allowedMethods: ['GET'],
      allowedQueryKeys: ['limit'],
      timeoutMs: 15000,
    };
  }

  if (pathname === '/api/mcp/connections/test') {
    return {
      upstreamPath: '/api/mcp/connections/test',
      allowedMethods: ['POST'],
      timeoutMs: 30000,
    };
  }

  // ['api', 'mcp', 'connections', '<connection_id>', 'tools']
  if (
    segments.length === 5 &&
    segments[0] === 'api' &&
    segments[1] === 'mcp' &&
    segments[2] === 'connections' &&
    SAFE_ID_REGEX.test(segments[3]) &&
    segments[4] === 'tools'
  ) {
    return {
      upstreamPath: `/api/mcp/connections/${segments[3]}/tools`,
      allowedMethods: ['GET'],
      timeoutMs: 15000,
    };
  }

  if (pathname === '/api/mcp/external/servers') {
    return {
      upstreamPath: '/api/mcp/external/servers',
      allowedMethods: ['GET'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'mcp', 'external', 'servers', '<server_id>', 'test' | 'tools']
  if (
    segments.length === 6 &&
    segments[0] === 'api' &&
    segments[1] === 'mcp' &&
    segments[2] === 'external' &&
    segments[3] === 'servers' &&
    SAFE_SERVER_ID_REGEX.test(segments[4]) &&
    !segments[4].includes('..') &&
    (segments[5] === 'test' || segments[5] === 'tools')
  ) {
    return {
      upstreamPath: `/api/mcp/external/servers/${segments[4]}/${segments[5]}`,
      allowedMethods: segments[5] === 'test' ? ['POST'] : ['GET'],
      timeoutMs: segments[5] === 'test' ? 30000 : 15000,
    };
  }

  if (pathname === '/api/research/health') {
    return {
      upstreamPath: '/api/research/health',
      allowedMethods: ['GET'],
      timeoutMs: 15000,
    };
  }

  if (pathname === '/api/research/knowledge') {
    return {
      upstreamPath: '/api/research/knowledge',
      allowedMethods: ['GET'],
      allowedQueryKeys: ['q', 'source_type', 'limit'],
      timeoutMs: 15000,
    };
  }

  if (pathname === '/api/research/runs') {
    return {
      upstreamPath: '/api/research/runs',
      allowedMethods: ['GET', 'POST'],
      allowedQueryKeys: ['limit', 'offset'],
      timeoutMs: 195000,
    };
  }

  // ['api', 'research', 'runs', '<run_id>']
  if (
    segments.length === 4 &&
    segments[0] === 'api' &&
    segments[1] === 'research' &&
    segments[2] === 'runs' &&
    SAFE_ID_REGEX.test(segments[3])
  ) {
    return {
      upstreamPath: `/api/research/runs/${segments[3]}`,
      allowedMethods: ['GET'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'research', 'runs', '<run_id>', 'hypotheses' | 'plans' | 'findings']
  if (
    segments.length === 5 &&
    segments[0] === 'api' &&
    segments[1] === 'research' &&
    segments[2] === 'runs' &&
    SAFE_ID_REGEX.test(segments[3])
  ) {
    if (segments[4] === 'hypotheses') {
      return {
        upstreamPath: `/api/research/runs/${segments[3]}/hypotheses`,
        allowedMethods: ['GET'],
        allowedQueryKeys: ['limit', 'offset'],
        timeoutMs: 15000,
      };
    }
    if (segments[4] === 'plans') {
      return {
        upstreamPath: `/api/research/runs/${segments[3]}/plans`,
        allowedMethods: ['GET'],
        timeoutMs: 15000,
      };
    }
    if (segments[4] === 'findings') {
      return {
        upstreamPath: `/api/research/runs/${segments[3]}/findings`,
        allowedMethods: ['GET'],
        allowedQueryKeys: ['limit', 'offset'],
        timeoutMs: 15000,
      };
    }
    return null;
  }

  // ['api', 'research', 'runs', '<run_id>', 'hypotheses', '<hypothesis_id>', 'plans']
  if (
    segments.length === 7 &&
    segments[0] === 'api' &&
    segments[1] === 'research' &&
    segments[2] === 'runs' &&
    SAFE_ID_REGEX.test(segments[3]) &&
    segments[4] === 'hypotheses' &&
    SAFE_ID_REGEX.test(segments[5]) &&
    segments[6] === 'plans'
  ) {
    return {
      upstreamPath: `/api/research/runs/${segments[3]}/hypotheses/${segments[5]}/plans`,
      allowedMethods: ['POST'],
      timeoutMs: 15000,
    };
  }

  if (pathname === '/api/research/compatibility') {
    return {
      upstreamPath: '/api/research/compatibility',
      allowedMethods: ['GET'],
      timeoutMs: 15000,
    };
  }

  if (pathname === '/api/research/coverage') {
    return {
      upstreamPath: '/api/research/coverage',
      allowedMethods: ['GET'],
      allowedQueryKeys: ['connection_id'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'research', 'plans', 'pending']
  if (
    segments.length === 4 &&
    segments[0] === 'api' &&
    segments[1] === 'research' &&
    segments[2] === 'plans' &&
    segments[3] === 'pending'
  ) {
    return {
      upstreamPath: '/api/research/plans/pending',
      allowedMethods: ['GET'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'research', 'plans', '<plan_id>']
  if (
    segments.length === 4 &&
    segments[0] === 'api' &&
    segments[1] === 'research' &&
    segments[2] === 'plans' &&
    SAFE_ID_REGEX.test(segments[3])
  ) {
    return {
      upstreamPath: `/api/research/plans/${segments[3]}`,
      allowedMethods: ['GET'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'research', 'plans', '<plan_id>', 'approve' | 'reject' | 'execute']
  if (
    segments.length === 5 &&
    segments[0] === 'api' &&
    segments[1] === 'research' &&
    segments[2] === 'plans' &&
    SAFE_ID_REGEX.test(segments[3])
  ) {
    if (segments[4] === 'approve') {
      return {
        upstreamPath: `/api/research/plans/${segments[3]}/approve`,
        allowedMethods: ['POST'],
        timeoutMs: 15000,
      };
    }
    if (segments[4] === 'reject') {
      return {
        upstreamPath: `/api/research/plans/${segments[3]}/reject`,
        allowedMethods: ['POST'],
        timeoutMs: 15000,
      };
    }
    if (segments[4] === 'execute') {
      return {
        upstreamPath: `/api/research/plans/${segments[3]}/execute`,
        allowedMethods: ['POST'],
        timeoutMs: 60000,
      };
    }
    return null;
  }

  // ['api', 'research', 'executions', '<execution_id>']
  if (
    segments.length === 4 &&
    segments[0] === 'api' &&
    segments[1] === 'research' &&
    segments[2] === 'executions' &&
    SAFE_ID_REGEX.test(segments[3])
  ) {
    return {
      upstreamPath: `/api/research/executions/${segments[3]}`,
      allowedMethods: ['GET'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'research', 'executions', '<execution_id>', 'export']
  if (
    segments.length === 5 &&
    segments[0] === 'api' &&
    segments[1] === 'research' &&
    segments[2] === 'executions' &&
    SAFE_ID_REGEX.test(segments[3]) &&
    segments[4] === 'export'
  ) {
    return {
      upstreamPath: `/api/research/executions/${segments[3]}/export`,
      allowedMethods: ['GET'],
      timeoutMs: 15000,
    };
  }

  if (pathname === '/api/research/regressions') {
    return {
      upstreamPath: '/api/research/regressions',
      allowedMethods: ['GET', 'POST'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'research', 'regressions', '<regression_id>', 'rerun']
  if (
    segments.length === 5 &&
    segments[0] === 'api' &&
    segments[1] === 'research' &&
    segments[2] === 'regressions' &&
    SAFE_ID_REGEX.test(segments[3]) &&
    segments[4] === 'rerun'
  ) {
    return {
      upstreamPath: `/api/research/regressions/${segments[3]}/rerun`,
      allowedMethods: ['POST'],
      timeoutMs: 60000,
    };
  }

  // Phase 2.9: Customer-Managed Trusted MCP Target Registry
  if (pathname === '/api/mcp/targets') {
    return {
      upstreamPath: '/api/mcp/targets',
      allowedMethods: ['GET'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'mcp', 'targets', '<target_id>']
  if (
    segments.length === 4 &&
    segments[0] === 'api' &&
    segments[1] === 'mcp' &&
    segments[2] === 'targets' &&
    SAFE_SERVER_ID_REGEX.test(segments[3]) &&
    !segments[3].includes('..')
  ) {
    return {
      upstreamPath: `/api/mcp/targets/${segments[3]}`,
      allowedMethods: ['GET'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'mcp', 'targets', '<target_id>', 'validate' | 'discover' | 'tools']
  if (
    segments.length === 5 &&
    segments[0] === 'api' &&
    segments[1] === 'mcp' &&
    segments[2] === 'targets' &&
    SAFE_SERVER_ID_REGEX.test(segments[3]) &&
    !segments[3].includes('..')
  ) {
    if (segments[4] === 'validate') {
      return {
        upstreamPath: `/api/mcp/targets/${segments[3]}/validate`,
        allowedMethods: ['POST'],
        timeoutMs: 20000,
      };
    }
    if (segments[4] === 'discover') {
      return {
        upstreamPath: `/api/mcp/targets/${segments[3]}/discover`,
        allowedMethods: ['POST'],
        timeoutMs: 30000,
      };
    }
    if (segments[4] === 'tools') {
      return {
        upstreamPath: `/api/mcp/targets/${segments[3]}/tools`,
        allowedMethods: ['GET'],
        timeoutMs: 15000,
      };
    }
    return null;
  }

  // Phase 2.9: Security Assessment Projects
  if (pathname === '/api/assessments/projects') {
    return {
      upstreamPath: '/api/assessments/projects',
      allowedMethods: ['GET', 'POST'],
      allowedQueryKeys: ['limit', 'offset', 'target_id'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'assessments', 'projects', '<project_id>']
  if (
    segments.length === 4 &&
    segments[0] === 'api' &&
    segments[1] === 'assessments' &&
    segments[2] === 'projects' &&
    SAFE_ID_REGEX.test(segments[3])
  ) {
    return {
      upstreamPath: `/api/assessments/projects/${segments[3]}`,
      allowedMethods: ['GET', 'PATCH'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'assessments', 'projects', '<project_id>', 'discover' | 'research' | 'findings' | 'coverage' | 'report']
  if (
    segments.length === 5 &&
    segments[0] === 'api' &&
    segments[1] === 'assessments' &&
    segments[2] === 'projects' &&
    SAFE_ID_REGEX.test(segments[3])
  ) {
    if (segments[4] === 'discover') {
      return {
        upstreamPath: `/api/assessments/projects/${segments[3]}/discover`,
        allowedMethods: ['POST'],
        timeoutMs: 30000,
      };
    }
    if (segments[4] === 'research') {
      return {
        upstreamPath: `/api/assessments/projects/${segments[3]}/research`,
        allowedMethods: ['POST'],
        timeoutMs: 195000,
      };
    }
    if (segments[4] === 'findings' || segments[4] === 'coverage' || segments[4] === 'report') {
      return {
        upstreamPath: `/api/assessments/projects/${segments[3]}/${segments[4]}`,
        allowedMethods: ['GET'],
        timeoutMs: 20000,
      };
    }
    return null;
  }

  // Phase 2.10: Authentication, RBAC Administration, & Operational Readiness
  if (pathname === '/api/health/operations') {
    return {
      upstreamPath: '/api/health/operations',
      allowedMethods: ['GET'],
      timeoutMs: 20000,
    };
  }

  if (pathname === '/api/auth/session') {
    return {
      upstreamPath: '/api/auth/session',
      allowedMethods: ['GET'],
      timeoutMs: 10000,
    };
  }

  if (pathname === '/api/auth/login') {
    return {
      upstreamPath: '/api/auth/login',
      allowedMethods: ['POST'],
      timeoutMs: 15000,
    };
  }

  if (pathname === '/api/auth/logout') {
    return {
      upstreamPath: '/api/auth/logout',
      allowedMethods: ['POST'],
      timeoutMs: 10000,
    };
  }

  if (pathname === '/api/admin/users') {
    return {
      upstreamPath: '/api/admin/users',
      allowedMethods: ['GET', 'POST'],
      allowedQueryKeys: ['limit', 'offset'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'admin', 'users', '<user_id>']
  if (
    segments.length === 4 &&
    segments[0] === 'api' &&
    segments[1] === 'admin' &&
    segments[2] === 'users' &&
    SAFE_ID_REGEX.test(segments[3])
  ) {
    return {
      upstreamPath: `/api/admin/users/${segments[3]}`,
      allowedMethods: ['PATCH'],
      timeoutMs: 15000,
    };
  }

  // ['api', 'admin', 'users', '<user_id>', 'deactivate' | 'reset-password']
  if (
    segments.length === 5 &&
    segments[0] === 'api' &&
    segments[1] === 'admin' &&
    segments[2] === 'users' &&
    SAFE_ID_REGEX.test(segments[3]) &&
    (segments[4] === 'deactivate' || segments[4] === 'reset-password')
  ) {
    return {
      upstreamPath: `/api/admin/users/${segments[3]}/${segments[4]}`,
      allowedMethods: ['POST'],
      timeoutMs: 15000,
    };
  }

  if (pathname === '/api/admin/audit') {
    return {
      upstreamPath: '/api/admin/audit',
      allowedMethods: ['GET'],
      allowedQueryKeys: ['limit', 'offset'],
      timeoutMs: 15000,
    };
  }

  if (pathname === '/api/admin/settings') {
    return {
      upstreamPath: '/api/admin/settings',
      allowedMethods: ['GET', 'PATCH'],
      timeoutMs: 15000,
    };
  }

  if (pathname === '/api/admin/settings/validate') {
    return {
      upstreamPath: '/api/admin/settings/validate',
      allowedMethods: ['POST'],
      timeoutMs: 20000,
    };
  }

  if (pathname === '/api/web3/status') {
    return {
      upstreamPath: '/api/web3/status',
      allowedMethods: ['GET'],
      allowedQueryKeys: ['limit'],
      timeoutMs: 10000,
    };
  }

  if (pathname === '/api/web3/attestations') {
    return {
      upstreamPath: '/api/web3/attestations',
      allowedMethods: ['POST'],
      timeoutMs: 25000,
    };
  }

  if (pathname === '/api/web3/attestations/verify') {
    return {
      upstreamPath: '/api/web3/attestations/verify',
      allowedMethods: ['POST'],
      timeoutMs: 15000,
    };
  }

  if (
    segments.length === 4 &&
    segments[0] === 'api' &&
    segments[1] === 'web3' &&
    segments[2] === 'attestations' &&
    SAFE_ID_REGEX.test(segments[3])
  ) {
    return {
      upstreamPath: `/api/web3/attestations/${segments[3]}`,
      allowedMethods: ['GET'],
      timeoutMs: 10000,
    };
  }

  if (
    segments.length === 5 &&
    segments[0] === 'api' &&
    segments[1] === 'web3' &&
    segments[2] === 'agents' &&
    SAFE_ID_REGEX.test(segments[3]) &&
    segments[4] === 'credential'
  ) {
    return {
      upstreamPath: `/api/web3/agents/${segments[3]}/credential`,
      allowedMethods: ['GET'],
      allowedQueryKeys: ['run_id', 'execution_id'],
      timeoutMs: 10000,
    };
  }

  if (pathname === '/api/orgs') {
    return {
      upstreamPath: '/api/orgs',
      allowedMethods: ['GET', 'POST'],
      timeoutMs: 15000,
    };
  }

  if (pathname === '/api/orgs/current') {
    return {
      upstreamPath: '/api/orgs/current',
      allowedMethods: ['GET'],
      timeoutMs: 10000,
    };
  }

  if (pathname === '/api/orgs/members') {
    return {
      upstreamPath: '/api/orgs/members',
      allowedMethods: ['GET', 'POST'],
      timeoutMs: 15000,
    };
  }

  if (pathname === '/api/trueforge/status') {
    return {
      upstreamPath: '/api/trueforge/status',
      allowedMethods: ['GET'],
      timeoutMs: 10000,
    };
  }

  if (pathname === '/api/trueforge/capabilities') {
    return {
      upstreamPath: '/api/trueforge/capabilities',
      allowedMethods: ['GET'],
      timeoutMs: 10000,
    };
  }

  return null;
}

function buildSafeSearch(rawUrl: string | undefined, allowedKeys?: readonly string[]): string {
  if (!rawUrl || !allowedKeys || allowedKeys.length === 0) {
    return '';
  }
  const incoming = new URL(rawUrl, 'http://127.0.0.1').searchParams;
  const filtered = new URLSearchParams();
  for (const key of allowedKeys) {
    const val = incoming.get(key);
    if (val === null) {
      continue;
    }
    if ((key === 'limit' || key === 'offset') && /^\d{1,5}$/.test(val)) {
      filtered.set(key, val);
    } else if (
      key === 'source_type' &&
      (val === 'owasp_agentic_2026' || val === 'mantle_attack_catalog')
    ) {
      filtered.set(key, val);
    } else if (key === 'q' && /^[A-Za-z0-9 _.-]{0,200}$/.test(val)) {
      filtered.set(key, val);
    } else if ((key === 'run_id' || key === 'execution_id') && SAFE_ID_REGEX.test(val)) {
      filtered.set(key, val);
    } else if (key === 'connection_id' && SAFE_ID_REGEX.test(val)) {
      filtered.set(key, val);
    } else if (
      key === 'target_id' &&
      SAFE_SERVER_ID_REGEX.test(val) &&
      !val.includes('..')
    ) {
      filtered.set(key, val);
    }
  }
  const qs = filtered.toString();
  return qs ? `?${qs}` : '';
}

function setSecurityHeaders(res: NextApiResponse): void {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

function extractMantleCookies(cookieHeader: string | string[] | undefined): string | null {
  const raw = Array.isArray(cookieHeader) ? cookieHeader.join('; ') : cookieHeader;
  if (!raw || !raw.trim()) {
    return null;
  }
  const allowedPairs: string[] = [];
  for (const part of raw.split(';')) {
    const trimmed = part.trim();
    if (trimmed.startsWith('mantle_session=') || trimmed.startsWith('mantle_csrf=')) {
      allowedPairs.push(trimmed);
    }
  }
  return allowedPairs.length > 0 ? allowedPairs.join('; ') : null;
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  setSecurityHeaders(res);

  let backendBaseUrl: string;
  try {
    backendBaseUrl = getTrustedBackendBaseUrl();
  } catch {
    return res.status(500).json({ detail: 'Invalid MANTLE backend configuration.' });
  }

  const matched = matchAllowedRoute(req.url);
  if (!matched) {
    return res.status(404).json({ detail: 'Unsupported MANTLE API route.' });
  }

  const method = (req.method || 'GET').toUpperCase();
  if (!matched.allowedMethods.includes(method)) {
    res.setHeader('Allow', matched.allowedMethods.join(', '));
    return res.status(405).json({ detail: `Method ${method} is not allowed on this route.` });
  }

  const safeSearch = buildSafeSearch(req.url, matched.allowedQueryKeys);
  const targetUrl = `${backendBaseUrl}${matched.upstreamPath}${safeSearch}`;

  let body: string | undefined;
  if ((method === 'POST' || method === 'PATCH') && req.body !== undefined && req.body !== '') {
    if (typeof req.body === 'string') {
      try {
        JSON.parse(req.body);
        body = req.body;
      } catch {
        return res.status(400).json({ detail: 'Request body must be valid JSON.' });
      }
    } else if (typeof req.body === 'object' && req.body !== null) {
      body = JSON.stringify(req.body);
    } else {
      return res.status(400).json({ detail: 'Request body must be a JSON object.' });
    }
  }

  const controller = new AbortController();
  let timedOut = false;
  let clientClosed = false;

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, matched.timeoutMs);

  const onClientClose = () => {
    if (!res.writableEnded) {
      clientClosed = true;
      controller.abort();
    }
  };
  res.on('close', onClientClose);

  try {
    const upstreamHeaders: Record<string, string> = {
      Accept: 'application/json',
    };
    if (body !== undefined) {
      upstreamHeaders['Content-Type'] = 'application/json';
    }
    const filteredCookies = extractMantleCookies(req.headers.cookie);
    if (filteredCookies) {
      upstreamHeaders['Cookie'] = filteredCookies;
    }
    const csrfHeader = req.headers['x-mantle-csrf'];
    if (typeof csrfHeader === 'string' && csrfHeader.trim()) {
      upstreamHeaders['X-MANTLE-CSRF'] = csrfHeader.trim();
    }
    const authHeader = req.headers.authorization;
    // Public endpoints never receive credentials; protected MANTLE routes forward the Bearer JWT to the trusted local backend only.
    if (
      !matched.public &&
      typeof authHeader === 'string' &&
      BEARER_JWT_REGEX.test(authHeader.trim())
    ) {
      upstreamHeaders['Authorization'] = authHeader.trim();
    }
    const orgHeader = req.headers['x-mantle-org-id'];
    if (typeof orgHeader === 'string' && /^[a-zA-Z0-9._-]{2,128}$/.test(orgHeader.trim())) {
      upstreamHeaders['X-MANTLE-ORG-ID'] = orgHeader.trim();
    }

    const upstreamResponse = await fetch(targetUrl, {
      method,
      headers: upstreamHeaders,
      body,
      cache: 'no-store',
      redirect: 'manual',
      signal: controller.signal,
    });

    const headerWithGetSetCookie = upstreamResponse.headers as unknown as {
      getSetCookie?: () => string[];
    };
    const setCookies =
      typeof headerWithGetSetCookie.getSetCookie === 'function'
        ? headerWithGetSetCookie.getSetCookie()
        : upstreamResponse.headers.get('set-cookie')
        ? [upstreamResponse.headers.get('set-cookie') as string]
        : [];
    if (setCookies.length > 0) {
      res.setHeader('Set-Cookie', setCookies);
    }

    if (upstreamResponse.status >= 300 && upstreamResponse.status < 400) {
      return res.status(502).json({ detail: 'Unexpected redirect from local MANTLE API.' });
    }

    const payload = await upstreamResponse.text();

    if (upstreamResponse.status >= 500) {
      return res
        .status(upstreamResponse.status)
        .json({ detail: 'MANTLE backend encountered an internal error.' });
    }

    if (upstreamResponse.status >= 400) {
      try {
        const parsedError = payload ? JSON.parse(payload) : null;
        return res.status(upstreamResponse.status).json({
          detail: formatSafeErrorDetail(
            parsedError,
            `Request rejected by MANTLE backend (HTTP ${upstreamResponse.status}).`
          ),
        });
      } catch {
        return res.status(upstreamResponse.status).json({
          detail: `Request rejected by MANTLE backend (HTTP ${upstreamResponse.status}).`,
        });
      }
    }

    const contentType = upstreamResponse.headers.get('content-type') || '';
    if (!contentType.toLowerCase().includes('application/json')) {
      return res.status(502).json({ detail: 'MANTLE backend returned a non-JSON response.' });
    }

    res.status(upstreamResponse.status);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    return res.send(payload);
  } catch {
    if (clientClosed) {
      return;
    }
    if (timedOut) {
      return res.status(504).json({ detail: 'Timed out waiting for local MANTLE API.' });
    }
    return res.status(502).json({ detail: 'Unable to reach local MANTLE API.' });
  } finally {
    clearTimeout(timer);
    res.off('close', onClientClose);
  }
}
