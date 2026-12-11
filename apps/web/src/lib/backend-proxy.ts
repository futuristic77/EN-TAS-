const DEFAULT_BACKEND_ORIGIN = 'http://127.0.0.1:8000';
const PROXY_HOP_HEADER = 'x-entas-proxy-hop';

const HOP_BY_HOP_REQUEST_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
  'host',
  'content-length',
]);

const HOP_BY_HOP_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
  'content-length',
]);

export type ProxyFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export function resolveBackendOrigin(): string {
  const raw = (process.env.ENTAS_API_INTERNAL_URL || DEFAULT_BACKEND_ORIGIN).trim();
  const parsed = new URL(raw);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Invalid ENTAS_API_INTERNAL_URL protocol; expected http or https.');
  }
  const normalizedPath = parsed.pathname.replace(/\/+$/, '').replace(/\/api\/v1$/, '');
  return `${parsed.origin}${normalizedPath}`;
}

export function buildUpstreamApiUrl(
  pathSegments: string[],
  search: string,
  backendOrigin: string = resolveBackendOrigin()
): URL {
  const sanitized = [...pathSegments];
  if (sanitized.length >= 2 && sanitized[0] === 'api' && sanitized[1] === 'v1') {
    sanitized.splice(0, 2);
  }

  for (const segment of sanitized) {
    if (!segment || segment === '.' || segment === '..' || segment.includes('\\') || segment.includes('\0')) {
      throw new Error('Invalid API proxy path segment.');
    }
  }

  const suffix = sanitized.map((segment) => encodeURIComponent(segment)).join('/');
  const baseWithSlash = `${backendOrigin.replace(/\/+$/, '')}/api/v1`;
  const fullPath = suffix ? `${baseWithSlash}/${suffix}` : baseWithSlash;
  return new URL(`${fullPath}${search}`);
}

export function buildForwardRequestHeaders(incomingHeaders: Headers, requestUrl: URL): Headers {
  const forwarded = new Headers();
  incomingHeaders.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_REQUEST_HEADERS.has(lower)) {
      return;
    }
    forwarded.set(key, value);
  });

  const incomingHost = incomingHeaders.get('host');
  if (incomingHost && !forwarded.has('x-forwarded-host')) {
    forwarded.set('x-forwarded-host', incomingHost);
  }
  if (!forwarded.has('x-forwarded-proto')) {
    forwarded.set('x-forwarded-proto', requestUrl.protocol.replace(':', ''));
  }

  const currentHop = Number(incomingHeaders.get(PROXY_HOP_HEADER) || '0');
  forwarded.set(PROXY_HOP_HEADER, String((Number.isFinite(currentHop) ? currentHop : 0) + 1));
  return forwarded;
}

export function buildForwardResponseHeaders(upstreamHeaders: Headers): Headers {
  const headers = new Headers();
  upstreamHeaders.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_RESPONSE_HEADERS.has(lower) || lower === 'set-cookie') {
      return;
    }
    headers.set(key, value);
  });

  const maybeWithCookies = upstreamHeaders as Headers & { getSetCookie?: () => string[] };
  if (typeof maybeWithCookies.getSetCookie === 'function') {
    for (const cookie of maybeWithCookies.getSetCookie()) {
      headers.append('set-cookie', cookie);
    }
  } else {
    const singleCookie = upstreamHeaders.get('set-cookie');
    if (singleCookie) {
      headers.append('set-cookie', singleCookie);
    }
  }

  headers.set('cache-control', upstreamHeaders.get('cache-control') || 'no-store');
  return headers;
}

export async function forwardProxyRequest(
  request: Request,
  pathSegments: string[],
  fetchImpl: ProxyFetch = fetch
): Promise<Response> {
  const incomingUrl = new URL(request.url);
  const currentHop = Number(request.headers.get(PROXY_HOP_HEADER) || '0');
  if (Number.isFinite(currentHop) && currentHop >= 1) {
    return Response.json(
      { detail: 'Proxy loop detected on /api/v1.' },
      { status: 508 }
    );
  }

  let targetUrl: URL;
  try {
    const backendOrigin = resolveBackendOrigin();
    targetUrl = buildUpstreamApiUrl(pathSegments, incomingUrl.search, backendOrigin);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Invalid proxy request.';
    const status = message.includes('path segment') ? 400 : 500;
    return Response.json(
      { detail: status === 400 ? 'Chemin API invalide.' : 'Configuration du proxy backend invalide.' },
      { status }
    );
  }

  const incomingHost = request.headers.get('host');
  if (incomingHost && targetUrl.host === incomingHost && targetUrl.pathname.startsWith('/api/v1')) {
    return Response.json(
      { detail: 'Self-referential proxy loop prevented.' },
      { status: 508 }
    );
  }

  const method = request.method.toUpperCase();
  const headers = buildForwardRequestHeaders(request.headers, incomingUrl);
  const hasBody = method !== 'GET' && method !== 'HEAD' && request.body !== null;

  const requestInit: RequestInit & { duplex?: 'half' } = {
    method,
    headers,
    redirect: 'manual',
  };

  if (hasBody) {
    requestInit.body = request.body;
    requestInit.duplex = 'half';
  }

  try {
    const upstreamResponse = await fetchImpl(targetUrl, requestInit);
    const responseHeaders = buildForwardResponseHeaders(upstreamResponse.headers);
    return new Response(method === 'HEAD' ? null : upstreamResponse.body, {
      status: upstreamResponse.status,
      statusText: upstreamResponse.statusText,
      headers: responseHeaders,
    });
  } catch {
    return Response.json(
      { detail: 'Service backend EN-TAS injoignable.' },
      { status: 502 }
    );
  }
}
