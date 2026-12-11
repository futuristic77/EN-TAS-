import { afterEach, describe, expect, it } from 'vitest';
import {
  buildUpstreamApiUrl,
  forwardProxyRequest,
  resolveBackendOrigin,
  type ProxyFetch,
} from '../src/lib/backend-proxy';
import { entasApi } from '../src/lib/api-client';

const ORIGINAL_INTERNAL_URL = process.env.ENTAS_API_INTERNAL_URL;

afterEach(() => {
  if (ORIGINAL_INTERNAL_URL === undefined) {
    delete process.env.ENTAS_API_INTERNAL_URL;
  } else {
    process.env.ENTAS_API_INTERNAL_URL = ORIGINAL_INTERNAL_URL;
  }
});

describe('EN-TAS Runtime Next.js Backend Proxy', () => {
  it('resolves ENTAS_API_INTERNAL_URL dynamically at request time without double /api/v1', () => {
    process.env.ENTAS_API_INTERNAL_URL = 'http://api:8000/api/v1/';
    expect(resolveBackendOrigin()).toBe('http://api:8000');

    const firstUrl = buildUpstreamApiUrl(['devices', 'dev-1', 'toggle-pause'], '?verbose=true');
    expect(firstUrl.toString()).toBe('http://api:8000/api/v1/devices/dev-1/toggle-pause?verbose=true');

    process.env.ENTAS_API_INTERNAL_URL = 'http://127.0.0.1:8001';
    const secondUrl = buildUpstreamApiUrl(['api', 'v1', 'health'], '');
    expect(secondUrl.toString()).toBe('http://127.0.0.1:8001/api/v1/health');
  });

  it('forwards HTTP methods, auth headers, cookies, query strings, and bodies', async () => {
    process.env.ENTAS_API_INTERNAL_URL = 'http://api:8000';

    const captured: Array<{ url: string; method: string; auth: string | null; cookie: string | null; body: string }> = [];
    const mockFetch: ProxyFetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      const bodyText =
        init?.body && typeof init.body !== 'string'
          ? await new Response(init.body).text()
          : String(init?.body ?? '');
      captured.push({
        url: String(input),
        method: init?.method ?? 'GET',
        auth: headers.get('authorization'),
        cookie: headers.get('cookie'),
        body: bodyText,
      });

      const respHeaders = new Headers({
        'content-type': 'application/json',
        'x-upstream-trace': 'ok',
      });
      respHeaders.append('set-cookie', 'session=abc; Path=/; HttpOnly');
      return new Response(JSON.stringify({ ok: true }), {
        status: 201,
        statusText: 'Created',
        headers: respHeaders,
      });
    };

    for (const method of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']) {
      const req = new Request(`http://localhost:3001/api/v1/settings?scope=global`, {
        method,
        headers: {
          authorization: 'Bearer test-jwt-token',
          cookie: 'prefs=compact',
          'content-type': 'application/json',
        },
        body: method === 'GET' || method === 'HEAD' ? undefined : JSON.stringify({ method }),
      });

      const res = await forwardProxyRequest(req, ['settings'], mockFetch);
      expect(res.status).toBe(201);
      expect(res.headers.get('x-upstream-trace')).toBe('ok');
      expect(res.headers.get('set-cookie')).toContain('session=abc');
      if (method === 'HEAD') {
        expect(await res.text()).toBe('');
      } else {
        expect(await res.json()).toEqual({ ok: true });
      }
    }

    expect(captured.map((item) => item.method)).toEqual([
      'GET',
      'POST',
      'PUT',
      'PATCH',
      'DELETE',
      'OPTIONS',
      'HEAD',
    ]);
    expect(captured[0]?.url).toBe('http://api:8000/api/v1/settings?scope=global');
    expect(captured[1]?.auth).toBe('Bearer test-jwt-token');
    expect(captured[1]?.cookie).toBe('prefs=compact');
    expect(captured[1]?.body).toBe('{"method":"POST"}');
  });

  it('streams upstream responses without buffering', async () => {
    process.env.ENTAS_API_INTERNAL_URL = 'http://api:8000';
    const encoder = new TextEncoder();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode('chunk-1|'));
        controller.enqueue(encoder.encode('chunk-2'));
        controller.close();
      },
    });

    const mockFetch: ProxyFetch = async () =>
      new Response(stream, { status: 200, headers: { 'content-type': 'text/plain' } });

    const req = new Request('http://localhost:3001/api/v1/health');
    const res = await forwardProxyRequest(req, ['health'], mockFetch);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('chunk-1|chunk-2');
  });

  it('prevents proxy loops and rejects path traversal segments', async () => {
    process.env.ENTAS_API_INTERNAL_URL = 'http://localhost:3001';
    const selfLoopReq = new Request('http://localhost:3001/api/v1/health', {
      headers: { host: 'localhost:3001' },
    });
    const selfLoopRes = await forwardProxyRequest(selfLoopReq, ['health']);
    expect(selfLoopRes.status).toBe(508);

    process.env.ENTAS_API_INTERNAL_URL = 'http://api:8000';
    const hopLoopReq = new Request('http://localhost:3001/api/v1/health', {
      headers: { 'x-entas-proxy-hop': '1' },
    });
    const hopLoopRes = await forwardProxyRequest(hopLoopReq, ['health']);
    expect(hopLoopRes.status).toBe(508);

    const traversalReq = new Request('http://localhost:3001/api/v1/..');
    const traversalRes = await forwardProxyRequest(traversalReq, ['..']);
    expect(traversalRes.status).toBe(400);
  });

  it('returns 502 without leaking ENTAS_API_INTERNAL_URL when backend is unreachable', async () => {
    process.env.ENTAS_API_INTERNAL_URL = 'http://secret-internal-host:8000';
    const failingFetch: ProxyFetch = async () => {
      throw new Error('connect ECONNREFUSED secret-internal-host:8000');
    };

    const req = new Request('http://localhost:3001/api/v1/health');
    const res = await forwardProxyRequest(req, ['health'], failingFetch);
    expect(res.status).toBe(502);
    const body = (await res.json()) as { detail: string };
    expect(body.detail).toBe('Service backend EN-TAS injoignable.');
    expect(body.detail).not.toContain('secret-internal-host');
  });

  it('calls aligned /demo/clear and /demo/restore API endpoints from entasApi', async () => {
    const originalFetch = globalThis.fetch;
    const called: Array<{ url: string; method: string }> = [];
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      called.push({ url: String(input), method: init?.method ?? 'GET' });
      return new Response(JSON.stringify({ overview: { demoModeActive: false } }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;

    try {
      await entasApi.clearDemoData();
      await entasApi.restoreDemoData();
      expect(called).toEqual([
        { url: '/api/v1/demo/clear', method: 'POST' },
        { url: '/api/v1/demo/restore', method: 'POST' },
      ]);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
