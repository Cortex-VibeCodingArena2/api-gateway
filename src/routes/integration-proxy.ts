import { createServiceProxy } from './proxy.js';

const requestHeaders = [
  'accept', 'accept-language', 'authorization', 'content-type', 'cookie', 'user-agent',
];

export function createIntegrationProxy(serviceOrigin: URL, publicOrigin: URL) {
  return createServiceProxy({
    serviceOrigin,
    publicOrigin,
    // Only canonical integration paths may reach the private service.
    pathPattern: /^\/api\/integrations(?:\/[a-zA-Z0-9_-]+)+\/?$/,
    requestHeaders,
    // Only OAuth callback needs the browser-binding cookie; never leak auth session cookies.
    allowCookie: (pathname) => /^\/api\/integrations\/[a-z0-9_-]+\/callback\/?$/.test(pathname),
    timeoutMs: 60_000,
    unavailableError: 'integration_service_unavailable',
  });
}
