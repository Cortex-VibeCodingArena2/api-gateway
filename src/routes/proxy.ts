export interface ServiceProxyOptions {
  serviceOrigin: URL;
  publicOrigin: URL;
  pathPattern: RegExp;
  requestHeaders: readonly string[];
  allowCookie?: (pathname: string) => boolean;
  timeoutMs: number;
  unavailableError: string;
}

export function createServiceProxy({
  serviceOrigin,
  publicOrigin,
  pathPattern,
  requestHeaders,
  allowCookie = () => true,
  timeoutMs,
  unavailableError,
}: ServiceProxyOptions) {
  return async (request: Request, peerAddress: string, extraHeaders?: Headers) => {
    const incoming = new URL(request.url);
    if (!pathPattern.test(incoming.pathname)) {
      return Response.json({ error: 'not_found' }, { status: 404 });
    }
    const target = new URL(serviceOrigin);
    target.pathname = incoming.pathname;
    target.search = incoming.search;

    const headers = new Headers();
    const hopByHop = request.headers.get('connection')?.toLowerCase().split(',').map((item) => item.trim()) ?? [];
    for (const name of requestHeaders) {
      if (name === 'cookie' && !allowCookie(incoming.pathname)) continue;
      const value = request.headers.get(name);
      if (value !== null && !hopByHop.includes(name)) headers.set(name, value);
    }
    if (extraHeaders) {
      for (const [name, value] of extraHeaders) headers.set(name, value);
    }
    headers.set('x-forwarded-host', publicOrigin.host);
    headers.set('x-forwarded-proto', publicOrigin.protocol.slice(0, -1));
    headers.set('x-forwarded-for', peerAddress);

    const timeout = AbortSignal.timeout(timeoutMs);
    try {
      let body: ArrayBuffer | undefined;
      if (request.method === 'POST' || request.method === 'PUT' || request.method === 'PATCH') {
        body = await request.arrayBuffer();
      } else if (request.method === 'DELETE' && request.body !== null) {
        const buffer = await request.arrayBuffer();
        if (buffer.byteLength > 0) body = buffer;
      }
      const upstream = await fetch(target, {
        method: request.method,
        headers,
        body,
        redirect: 'manual',
        signal: AbortSignal.any([timeout, request.signal]),
      });
      const result = new Headers();
      for (const name of ['content-type', 'cache-control', 'location', 'retry-after', 'www-authenticate']) {
        const value = upstream.headers.get(name);
        if (value !== null) result.set(name, value);
      }
      for (const cookie of upstream.headers.getSetCookie()) result.append('set-cookie', cookie);
      return new Response(upstream.body, { status: upstream.status, headers: result });
    } catch {
      return Response.json({ error: unavailableError }, { status: timeout.aborted ? 504 : 502 });
    }
  };
}
