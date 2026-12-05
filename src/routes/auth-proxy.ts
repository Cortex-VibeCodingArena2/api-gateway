const requestHeaders = [
  'accept', 'accept-language', 'content-type', 'cookie', 'origin', 'referer',
  'sec-fetch-dest', 'sec-fetch-mode', 'sec-fetch-site', 'user-agent',
];

export function createAuthProxy(serviceOrigin: URL, publicOrigin: URL) {
  return async (request: Request, peerAddress: string) => {
    const incoming = new URL(request.url);
    // Only canonical auth paths may reach the private service.
    if (!/^\/api\/auth(?:\/[a-zA-Z0-9_-]+)+\/?$/.test(incoming.pathname)) {
      return Response.json({ error: 'not_found' }, { status: 404 });
    }
    const target = new URL(serviceOrigin);
    target.pathname = incoming.pathname;
    target.search = incoming.search;

    const headers = new Headers();
    const hopByHop = request.headers.get('connection')?.toLowerCase().split(',').map((item) => item.trim()) ?? [];
    for (const name of requestHeaders) {
      const value = request.headers.get(name);
      if (value !== null && !hopByHop.includes(name)) headers.set(name, value);
    }
    headers.set('x-forwarded-host', publicOrigin.host);
    headers.set('x-forwarded-proto', publicOrigin.protocol.slice(0, -1));
    headers.set('x-forwarded-for', peerAddress);

    const timeout = AbortSignal.timeout(10_000);
    try {
      const upstream = await fetch(target, {
        method: request.method,
        headers,
        body: request.method === 'POST' ? await request.arrayBuffer() : undefined,
        redirect: 'manual',
        signal: AbortSignal.any([timeout, request.signal]),
      });
      const result = new Headers();
      for (const name of ['content-type', 'location', 'retry-after', 'www-authenticate']) {
        const value = upstream.headers.get(name);
        if (value !== null) result.set(name, value);
      }
      for (const cookie of upstream.headers.getSetCookie()) result.append('set-cookie', cookie);
      return new Response(upstream.body, { status: upstream.status, headers: result });
    } catch {
      return Response.json({ error: 'auth_service_unavailable' }, { status: timeout.aborted ? 504 : 502 });
    }
  };
}
