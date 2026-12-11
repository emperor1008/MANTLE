import React from 'react';
import { render, screen } from '@testing-library/react';
import type { NextApiRequest, NextApiResponse } from 'next';
import { OverviewView } from '@/components/views/OverviewView';
import { ApiError, mantleApi } from '@/lib/api';
import type { TrueForgeRuntimeStatus } from '@/lib/types';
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
    getBody: () => body,
  };
}

function createFetchResponse(payload: unknown, status = 200, contentType = 'application/json') {
  const raw = typeof payload === 'string' ? payload : JSON.stringify(payload);
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers({ 'content-type': contentType }),
    text: async () => raw,
  };
}

function createMockReq(overrides: Partial<NextApiRequest> = {}): NextApiRequest {
  return {
    url: '/api/health',
    method: 'GET',
    headers: {},
    body: undefined,
    ...overrides,
  } as unknown as NextApiRequest;
}

describe('MANTLE P0 API Connectivity & Service Distinction Regression', () => {
  const originalFetch = global.fetch;
  const originalEnv = process.env.MANTLE_API_URL;

  beforeEach(() => {
    process.env.MANTLE_API_URL = 'http://127.0.0.1:8000';
  });

  afterEach(() => {
    global.fetch = originalFetch;
    if (originalEnv === undefined) {
      delete process.env.MANTLE_API_URL;
    } else {
      process.env.MANTLE_API_URL = originalEnv;
    }
    jest.restoreAllMocks();
    jest.useRealTimers();
  });

  test('proxy forwards /api/health -> /health and client parses healthy response', async () => {
    const mockFetch = jest
      .fn()
      .mockResolvedValue(createFetchResponse({ status: 'healthy' }, 200));
    global.fetch = mockFetch as unknown as typeof fetch;

    const req = createMockReq({ url: '/api/health' });
    const mock = createMockRes();
    await handler(req, mock.res);

    expect(mock.getStatus()).toBe(200);
    expect(mock.getBody()).toBe('{"status":"healthy"}');
    expect(mockFetch).toHaveBeenCalledWith(
      'http://127.0.0.1:8000/health',
      expect.objectContaining({ method: 'GET' })
    );

    const health = await mantleApi.getHealth();
    expect(health).toEqual({ status: 'healthy' });
  });

  test('proxy allowlists read-only TrueForge status and capabilities routes cleanly', async () => {
    const tfPayload: TrueForgeRuntimeStatus = {
      trueforge_available: true,
      trueforge_url: 'http://127.0.0.1:8790',
      trueforge_version: '0.188.0',
      sdk_version: '0.188.0',
      configured_model: 'ollama-local/qwen25-3b',
      sandbox_status: {
        trueforge_sandbox_enabled: false,
        reason: 'Windows host fails closed',
        host_os: 'Windows',
        fail_closed: true,
        mantle_fixture_isolation: 'Isolated temp store',
      },
      error: null,
    };
    const mockFetch = jest
      .fn()
      .mockResolvedValue(createFetchResponse(tfPayload, 200));
    global.fetch = mockFetch as unknown as typeof fetch;

    const req = createMockReq({ url: '/api/trueforge/status' });
    const mock = createMockRes();
    await handler(req, mock.res);

    expect(mock.getStatus()).toBe(200);
    expect(mockFetch).toHaveBeenCalledWith(
      'http://127.0.0.1:8000/api/trueforge/status',
      expect.objectContaining({ method: 'GET' })
    );

    const parsed = await mantleApi.getTrueForgeStatus();
    expect(parsed.trueforge_available).toBe(true);
    expect(parsed.sandbox_status.fail_closed).toBe(true);
  });

  test('backend unavailable returns 502 with safe diagnostic detail', async () => {
    global.fetch = jest
      .fn()
      .mockRejectedValue(new Error('connect ECONNREFUSED 127.0.0.1:8000')) as unknown as typeof fetch;

    const req = createMockReq({ url: '/api/health' });
    const mock = createMockRes();
    await handler(req, mock.res);

    expect(mock.getStatus()).toBe(502);
    expect(mock.getBody()).toEqual({ detail: 'Unable to reach local MANTLE API.' });
  });

  test('incorrect proxy target rejects invalid configuration (500) and unreachable wrong port (502)', async () => {
    process.env.MANTLE_API_URL = 'ftp://invalid-backend:8000';
    const invalidMock = createMockRes();
    await handler(createMockReq({ url: '/api/health' }), invalidMock.res);
    expect(invalidMock.getStatus()).toBe(500);
    expect(invalidMock.getBody()).toEqual({ detail: 'Invalid MANTLE backend configuration.' });

    process.env.MANTLE_API_URL = 'http://127.0.0.1:59999';
    const fetchMock = jest
      .fn()
      .mockRejectedValue(new Error('connect ECONNREFUSED 127.0.0.1:59999'));
    global.fetch = fetchMock as unknown as typeof fetch;

    const wrongPortMock = createMockRes();
    await handler(createMockReq({ url: '/api/health' }), wrongPortMock.res);
    expect(fetchMock).toHaveBeenCalledWith(
      'http://127.0.0.1:59999/health',
      expect.any(Object)
    );
    expect(wrongPortMock.getStatus()).toBe(502);
  });

  test('proxy timeout returns 504 Gateway Timeout instead of hanging', async () => {
    jest.useFakeTimers();
    global.fetch = jest.fn((_url: string, init?: RequestInit) => {
      return new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(new DOMException('The operation was aborted.', 'AbortError'));
        });
      });
    }) as unknown as typeof fetch;

    const req = createMockReq({ url: '/api/health' });
    const mock = createMockRes();
    const pending = handler(req, mock.res);
    await jest.advanceTimersByTimeAsync(10050);
    await pending;

    expect(mock.getStatus()).toBe(504);
    expect(mock.getBody()).toEqual({ detail: 'Timed out waiting for local MANTLE API.' });
  });

  test('backend HTTP error (503) propagates status safely through proxy and client', async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValue(createFetchResponse({ detail: 'unhealthy' }, 503)) as unknown as typeof fetch;

    const req = createMockReq({ url: '/api/health' });
    const mock = createMockRes();
    await handler(req, mock.res);
    expect(mock.getStatus()).toBe(503);

    await expect(mantleApi.getHealth()).rejects.toMatchObject<Partial<ApiError>>({
      status: 503,
      code: 'HTTP_ERROR',
    });
  });

  test('malformed health response throws ApiError INVALID_SCHEMA', async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValue(createFetchResponse({ ok: true }, 200)) as unknown as typeof fetch;

    await expect(mantleApi.getHealth()).rejects.toMatchObject<Partial<ApiError>>({
      status: 200,
      code: 'INVALID_SCHEMA',
    });
  });

  test('OverviewView keeps FastAPI ONLINE distinct when TrueForge and OS Sandbox are unavailable', () => {
    render(
      <OverviewView
        runs={[]}
        latestRunDetail={null}
        loading={false}
        onNavigate={jest.fn()}
        onOpenRun={jest.fn()}
        onRunQuickSuite={jest.fn()}
        runningSuite={false}
        apiHealthy
        trueforgeStatus={{
          trueforge_available: false,
          trueforge_url: 'http://127.0.0.1:8790',
          trueforge_version: '0.188.0',
          sdk_version: '0.188.0',
          configured_model: 'ollama-local/qwen25-3b',
          sandbox_status: {
            trueforge_sandbox_enabled: false,
            reason: 'Windows host unsupported',
            host_os: 'Windows',
            fail_closed: true,
            mantle_fixture_isolation: 'Isolated temp store',
          },
          error: 'TrueForge unreachable',
        }}
      />
    );

    expect(screen.getByText('FastAPI API')).toBeInTheDocument();
    expect(screen.getByText('ONLINE')).toBeInTheDocument();
    expect(screen.getByText('TrueForge Runtime')).toBeInTheDocument();
    expect(screen.getByText('OS Sandbox')).toBeInTheDocument();
    expect(screen.getByText('UNAVAILABLE (FAIL-CLOSED)')).toBeInTheDocument();
  });
});
