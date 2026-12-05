import { createServiceProxy } from './proxy.js';

const requestHeaders = [
  'accept', 'accept-language', 'content-type', 'cookie', 'origin', 'referer',
  'sec-fetch-dest', 'sec-fetch-mode', 'sec-fetch-site', 'user-agent',
];

export function createAuthProxy(serviceOrigin: URL, publicOrigin: URL) {
  return createServiceProxy({
    serviceOrigin,
    publicOrigin,
    // Only canonical auth paths may reach the private service.
    pathPattern: /^\/api\/auth(?:\/[a-zA-Z0-9_-]+)+\/?$/,
    requestHeaders,
    timeoutMs: 10_000,
    unavailableError: 'auth_service_unavailable',
  });
}
