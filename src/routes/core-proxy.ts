import { createServiceProxy } from './proxy.js';

const requestHeaders = [
  'accept', 'accept-language', 'content-type', 'user-agent',
];

export function createCoreProxy(serviceOrigin: URL, publicOrigin: URL) {
  return createServiceProxy({
    serviceOrigin,
    publicOrigin,
    // Never expose /internal/*; only user-facing core routes are allowed.
    pathPattern: /^\/(?:chat|challenge|insights(?:\/[a-zA-Z0-9_-]+)+|processes(?:\/[a-zA-Z0-9_-]+)*|alerts(?:\/[a-zA-Z0-9_-](?:[a-zA-Z0-9_.:-]|%3[aA])*(?:\/summarize)?)?)\/?$/,
    requestHeaders,
    timeoutMs: 120_000,
    unavailableError: 'core_service_unavailable',
  });
}
