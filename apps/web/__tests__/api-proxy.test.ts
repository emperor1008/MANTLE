import type { NextApiRequest, NextApiResponse } from 'next';
import handler from '@/pages/api/[...path]';

function createMockRes() {
  const headers: Record<string, string> = {};
  let statusCode = 200;
  let body: unknown = null;

  const resObj = {
    writableEnded: false,
    on: jest.fn(),
    off: jest.fn(),
    setHeader(name: string, value: string) {
      headers[name.toLowerCase()] = value;
      return resObj;
    },
    status(code: number) {
      statusCode = code;
      return resObj;
    },
    json(payload: unknown) {
      body = payload;
      resObj.writableEnded = true;
      return resObj;
    },
    send(payload: unknown) {
      body = payload;
      resObj.writableEnded = true;
      return resObj;
    },
  };

  return {
    res: resObj as unknown as NextApiResponse,
    getStatus: () => statusCode,
    getHeaders: () => headers,
    getBody: () => body,
  };
}

function createMockReq(overrides: Partial<NextApiRequest> = {}): NextApiRequest {
  return {
    url: '/api/health',
    method: 'GET',
    headers: {
      cookie: 'session=secret-cookie',
      authorization: 'Bearer secret-token',
      'x-forwarded-host': 'evil.attacker',
    },
    body: undefined,
    ...overrides,
  } as unknown as NextApiRequest;
}

describe('MANTLE Runtime API Proxy Security', () => {
  const originalFetch = global.fetch;
  const originalEnv = process.env.MANTLE_API_URL;

  beforeEach(() => {
    process.env.MANTLE_API_URL = 'http://127.0.0.1:8000';
  });

  afterEach(() => {
    global.fetch = originalFetch;
    process.env.MANTLE_API_URL = originalEnv;
    jest.restoreAllMocks();
  });

  test('rejects unsupported routes and path traversal with 404 without calling fetch', async () => {
    const fetchSpy = jest.fn();
    global.fetch = fetchSpy as unknown as typeof fetch;

    for (const badUrl of [
      '/api/docs',
      '/api/openapi.json',
      '/api/../health',
      '/api/redteam/runs/%2e%2e/catalog',
      '//evil.com/api/health',
      '/api/redteam/runs/bad$id',
      '/api/redteam/runs/rt_1/unknown',
    ]) {
      const mock = createMockRes();
      await handler(createMockReq({ url: badUrl }), mock.res);
      expect(mock.getStatus()).toBe(404);
      expect(mock.getHeaders()['cache-control']).toContain('no-store');
    }

    expect(fetchSpy).not.toHaveBeenCalled();
  });

  test('rejects disallowed HTTP methods with 405 and Allow header', async () => {
    const fetchSpy = jest.fn();
    global.fetch = fetchSpy as unknown as typeof fetch;

    const mock = createMockRes();
    await handler(createMockReq({ url: '/api/health', method: 'POST' }), mock.res);
    expect(mock.getStatus()).toBe(405);
    expect(mock.getHeaders().allow).toBe('GET');
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  test('strips cookies, credentials, and hop-by-hop headers on forwarded allowlisted request', async () => {
    const fetchMock = jest.fn().mockResolvedValue({
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => '{"status":"healthy"}',
    });
    global.fetch = fetchMock as unknown as typeof fetch;

    const mock = createMockRes();
    await handler(
      createMockReq({
        url: '/api/redteam/runs?limit=20&offset=0&evil=1',
        method: 'GET',
      }),
      mock.res
    );

    expect(mock.getStatus()).toBe(200);
    expect(mock.getHeaders()['cache-control']).toBe(
      'no-store, no-cache, must-revalidate, private'
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [calledUrl, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(calledUrl).toBe('http://127.0.0.1:8000/api/redteam/runs?limit=20&offset=0');
    expect(init.redirect).toBe('manual');
    expect(init.headers).toEqual({ Accept: 'application/json' });
  });

  test('public /api/health never receives credentials; protected routes forward only Better Auth Bearer JWTs', async () => {
    const fetchMock = jest.fn().mockResolvedValue({
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => '{"status":"healthy"}',
    });
    global.fetch = fetchMock as unknown as typeof fetch;

    const jwt = ['eyJhbGciOiJSUzI1NiJ9', 'eyJzdWIiOiJtYW50bGUifQ', 'sig_part_1'].join('.');

    // Public health route: client credentials are stripped entirely.
    const healthRes = createMockRes();
    await handler(createMockReq({ url: '/api/health' }), healthRes.res);
    expect(healthRes.getStatus()).toBe(200);
    expect((fetchMock.mock.calls[0][1] as RequestInit).headers).toEqual({
      Accept: 'application/json',
    });

    // Protected route: a real Better Auth Bearer JWT is forwarded to the local backend.
    const runsRes = createMockRes();
    await handler(
      createMockReq({
        url: '/api/redteam/runs',
        headers: {
          authorization: `Bearer ${jwt}`,
          'x-mantle-org-id': 'org_abc123',
          'x-mantle-org-id-evil': 'org_abc123',
        },
      }),
      runsRes.res
    );
    expect(runsRes.getStatus()).toBe(200);
    const protectedHeaders = (fetchMock.mock.calls[1][1] as RequestInit).headers as Record<
      string,
      string
    >;
    expect(protectedHeaders.Authorization).toBe(`Bearer ${jwt}`);
    expect(protectedHeaders['X-MANTLE-ORG-ID']).toBe('org_abc123');
    expect(protectedHeaders['x-mantle-org-id-evil']).toBeUndefined();
    expect(protectedHeaders.Cookie).toBeUndefined();

    // Malicious credential shapes that are not MANTLE auth material are dropped.
    const arbitraryRes = createMockRes();
    await handler(
      createMockReq({
        url: '/api/redteam/runs',
        headers: { authorization: 'Basic dXNlcjpwYXNz' },
      }),
      arbitraryRes.res
    );
    expect(arbitraryRes.getStatus()).toBe(200);
    const arbitraryHeaders = (fetchMock.mock.calls[2][1] as RequestInit).headers as Record<
      string,
      string
    >;
    expect(arbitraryHeaders.Authorization).toBeUndefined();
    expect(arbitraryHeaders.Cookie).toBeUndefined();
  });

  test('propagates backend authentication failures without exposing backend details', async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValue({
        status: 401,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () =>
          JSON.stringify({ detail: 'Bearer token rejected (signature_invalid).' }),
      }) as unknown as typeof fetch;

    const res = createMockRes();
    await handler(createMockReq({ url: '/api/research/plans/pending' }), res.res);
    expect(res.getStatus()).toBe(401);
    expect(res.getBody()).toEqual({ detail: 'Bearer token rejected (signature_invalid).' });
  });

  test('sanitizes 5xx backend failures and redacts internal file paths on 4xx', async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValueOnce({
        status: 500,
        headers: new Headers({ 'content-type': 'text/plain' }),
        text: async () => 'Traceback C:\\Users\\example\\secret\\apps\\api\\db.py',
      })
      .mockResolvedValueOnce({
        status: 400,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () =>
          JSON.stringify({
            detail: 'Error reading C:\\Users\\example\\db.sqlite or /home/admin/secret',
          }),
      }) as unknown as typeof fetch;

    const mock500 = createMockRes();
    await handler(createMockReq({ url: '/api/health' }), mock500.res);
    expect(mock500.getStatus()).toBe(500);
    expect(mock500.getBody()).toEqual({
      detail: 'MANTLE backend encountered an internal error.',
    });

    const mock400 = createMockRes();
    await handler(createMockReq({ url: '/api/redteam/runs/rt_123' }), mock400.res);
    expect(mock400.getStatus()).toBe(400);
    expect(mock400.getBody()).toEqual({
      detail: 'Error reading [redacted-path] or [redacted-path]',
    });
  });

  test('returns safe HTTP 502 when local backend is unreachable', async () => {
    global.fetch = jest.fn().mockRejectedValue(new Error('ECONNREFUSED')) as unknown as typeof fetch;

    const mock = createMockRes();
    await handler(createMockReq({ url: '/api/health' }), mock.res);
    expect(mock.getStatus()).toBe(502);
    expect(mock.getBody()).toEqual({ detail: 'Unable to reach local MANTLE API.' });
  });

  test('forwards allowlisted Phase 2.4 research & MCP routes with safe query params', async () => {
    const fetchMock = jest.fn().mockResolvedValue({
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => '{"items":[],"total_entries":17}',
    });
    global.fetch = fetchMock as unknown as typeof fetch;

    const kbMock = createMockRes();
    await handler(
      createMockReq({
        url: '/api/research/knowledge?q=payment&source_type=owasp_agentic_2026&limit=10&evil=drop',
        method: 'GET',
      }),
      kbMock.res
    );
    expect(kbMock.getStatus()).toBe(200);
    const [calledKbUrl] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(calledKbUrl).toBe(
      'http://127.0.0.1:8000/api/research/knowledge?q=payment&source_type=owasp_agentic_2026&limit=10'
    );

    const badResearch = createMockRes();
    await handler(
      createMockReq({ url: '/api/research/runs/bad$id/hypotheses', method: 'GET' }),
      badResearch.res
    );
    expect(badResearch.getStatus()).toBe(404);

    const wrongMethod = createMockRes();
    await handler(
      createMockReq({ url: '/api/research/health', method: 'DELETE' }),
      wrongMethod.res
    );
    expect(wrongMethod.getStatus()).toBe(405);

    const compatMock = createMockRes();
    await handler(
      createMockReq({ url: '/api/research/compatibility', method: 'GET' }),
      compatMock.res
    );
    expect(compatMock.getStatus()).toBe(200);

    const approveMock = createMockRes();
    await handler(
      createMockReq({ url: '/api/research/plans/plan_123/approve', method: 'POST', body: {} }),
      approveMock.res
    );
    expect(approveMock.getStatus()).toBe(200);

    const badPlan = createMockRes();
    await handler(
      createMockReq({ url: '/api/research/plans/bad$id/execute', method: 'POST', body: {} }),
      badPlan.res
    );
    expect(badPlan.getStatus()).toBe(404);
  });

  test('forwards Phase 2.6 coverage and execution evidence export routes safely', async () => {
    const fetchMock = jest.fn().mockResolvedValue({
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => '{"ok":true}',
    });
    global.fetch = fetchMock as unknown as typeof fetch;

    const covMock = createMockRes();
    await handler(
      createMockReq({
        url: '/api/research/coverage?connection_id=conn_123&evil=ignored',
        method: 'GET',
      }),
      covMock.res
    );
    expect(covMock.getStatus()).toBe(200);
    expect(fetchMock.mock.calls[0][0]).toBe(
      'http://127.0.0.1:8000/api/research/coverage?connection_id=conn_123'
    );

    const exportMock = createMockRes();
    await handler(
      createMockReq({
        url: '/api/research/executions/hexec_999/export',
        method: 'GET',
      }),
      exportMock.res
    );
    expect(exportMock.getStatus()).toBe(200);
    expect(fetchMock.mock.calls[1][0]).toBe(
      'http://127.0.0.1:8000/api/research/executions/hexec_999/export'
    );

    const badExport = createMockRes();
    await handler(
      createMockReq({
        url: '/api/research/executions/bad$id/export',
        method: 'GET',
      }),
      badExport.res
    );
    expect(badExport.getStatus()).toBe(404);
  });

  test('allowlists pinned third-party external MCP routes cleanly', async () => {
    const fetchMock = jest.fn().mockResolvedValue({
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => '[]',
    });
    global.fetch = fetchMock as unknown as typeof fetch;

    const listMock = createMockRes();
    await handler(
      createMockReq({ url: '/api/mcp/external/servers', method: 'GET' }),
      listMock.res
    );
    expect(listMock.getStatus()).toBe(200);
    expect(fetchMock.mock.calls[0][0]).toBe(
      'http://127.0.0.1:8000/api/mcp/external/servers'
    );

    const testMock = createMockRes();
    await handler(
      createMockReq({
        url: '/api/mcp/external/servers/official-filesystem-2.4.1/test',
        method: 'POST',
        body: { include_ai_advisory: false },
      }),
      testMock.res
    );
    expect(testMock.getStatus()).toBe(200);
    expect(fetchMock.mock.calls[1][0]).toBe(
      'http://127.0.0.1:8000/api/mcp/external/servers/official-filesystem-2.4.1/test'
    );

    const badExt = createMockRes();
    await handler(
      createMockReq({
        url: '/api/mcp/external/servers/official-filesystem-2.4.1/shell',
        method: 'POST',
      }),
      badExt.res
    );
    expect(badExt.getStatus()).toBe(404);
  });

  test('allowlists Phase 2.9 target registry and assessment project routes strictly', async () => {
    const fetchMock = jest.fn().mockResolvedValue({
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => '{"ok":true}',
    });
    global.fetch = fetchMock as unknown as typeof fetch;

    const listTargets = createMockRes();
    await handler(createMockReq({ url: '/api/mcp/targets', method: 'GET' }), listTargets.res);
    expect(listTargets.getStatus()).toBe(200);
    expect(fetchMock.mock.calls[0][0]).toBe('http://127.0.0.1:8000/api/mcp/targets');

    const valTarget = createMockRes();
    await handler(
      createMockReq({
        url: '/api/mcp/targets/official-filesystem-2.4.1/validate',
        method: 'POST',
      }),
      valTarget.res
    );
    expect(valTarget.getStatus()).toBe(200);
    expect(fetchMock.mock.calls[1][0]).toBe(
      'http://127.0.0.1:8000/api/mcp/targets/official-filesystem-2.4.1/validate'
    );

    const patchProj = createMockRes();
    await handler(
      createMockReq({
        url: '/api/assessments/projects/proj_abc123',
        method: 'PATCH',
        body: { project_name: 'Updated Audit' },
      }),
      patchProj.res
    );
    expect(patchProj.getStatus()).toBe(200);
    expect(fetchMock.mock.calls[2][0]).toBe(
      'http://127.0.0.1:8000/api/assessments/projects/proj_abc123'
    );

    const projReport = createMockRes();
    await handler(
      createMockReq({
        url: '/api/assessments/projects/proj_abc123/report',
        method: 'GET',
      }),
      projReport.res
    );
    expect(projReport.getStatus()).toBe(200);

    // Disallowed arbitrary manifest overwrite or command endpoint fails closed with 404/405.
    const postManifest = createMockRes();
    await handler(
      createMockReq({ url: '/api/mcp/targets', method: 'POST' }),
      postManifest.res
    );
    expect(postManifest.getStatus()).toBe(405);

    const evilRoute = createMockRes();
    await handler(
      createMockReq({
        url: '/api/assessments/projects/proj_abc123/exec',
        method: 'POST',
      }),
      evilRoute.res
    );
    expect(evilRoute.getStatus()).toBe(404);
  });

  test('forwards Phase 2.10 auth, admin, pending inbox, and CSRF headers while filtering non-MANTLE cookies', async () => {
    const mockHeaders = new Headers({ 'content-type': 'application/json' });
    mockHeaders.append('set-cookie', 'mantle_session=tok123; Path=/; HttpOnly; SameSite=lax');
    mockHeaders.append('set-cookie', 'mantle_csrf=csrf456; Path=/; SameSite=lax');

    const fetchMock = jest.fn().mockResolvedValue({
      status: 200,
      headers: mockHeaders,
      text: async () => '{"authenticated":true,"auth_required":true,"env":"production"}',
    });
    global.fetch = fetchMock as unknown as typeof fetch;

    const loginRes = createMockRes();
    await handler(
      createMockReq({
        url: '/api/auth/login',
        method: 'POST',
        headers: {
          cookie: 'evil_cookie=dropme; mantle_session=old; mantle_csrf=c1',
          'x-mantle-csrf': 'c1',
        },
        body: { username: 'owner', password: 'StrongPassword#2026' },
      }),
      loginRes.res
    );
    expect(loginRes.getStatus()).toBe(200);
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const hdrs = init.headers as Record<string, string>;
    expect(hdrs.Cookie).toBe('mantle_session=old; mantle_csrf=c1');
    expect(hdrs['X-MANTLE-CSRF']).toBe('c1');

    const pendingRes = createMockRes();
    await handler(
      createMockReq({ url: '/api/research/plans/pending', method: 'GET' }),
      pendingRes.res
    );
    expect(pendingRes.getStatus()).toBe(200);
    expect(fetchMock.mock.calls[1][0]).toBe(
      'http://127.0.0.1:8000/api/research/plans/pending'
    );

    const rejectRes = createMockRes();
    await handler(
      createMockReq({
        url: '/api/research/plans/plan_99/reject',
        method: 'POST',
        body: { reason: 'Out of scope' },
      }),
      rejectRes.res
    );
    expect(rejectRes.getStatus()).toBe(200);
    expect(fetchMock.mock.calls[2][0]).toBe(
      'http://127.0.0.1:8000/api/research/plans/plan_99/reject'
    );

    const adminRes = createMockRes();
    await handler(
      createMockReq({ url: '/api/admin/users?limit=25&offset=0', method: 'GET' }),
      adminRes.res
    );
    expect(adminRes.getStatus()).toBe(200);
    expect(fetchMock.mock.calls[3][0]).toBe(
      'http://127.0.0.1:8000/api/admin/users?limit=25&offset=0'
    );
  });
});
