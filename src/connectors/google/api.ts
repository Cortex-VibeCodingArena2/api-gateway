import { ReauthorizationRequiredError } from '../types.js';

export const googleEndpoints = {
  authorize: 'https://accounts.google.com/o/oauth2/v2/auth',
  token: 'https://oauth2.googleapis.com/token',
  revoke: 'https://oauth2.googleapis.com/revoke',
  userinfo: 'https://openidconnect.googleapis.com/v1/userinfo',
  gmail: 'https://gmail.googleapis.com/gmail/v1',
  drive: 'https://www.googleapis.com/drive/v3',
  calendar: 'https://www.googleapis.com/calendar/v3',
};
export type GoogleEndpoints = typeof googleEndpoints;

export interface GoogleCredentials {
  clientId: string;
  clientSecret: string;
  redirectUri: string;
}

export interface TokenResponse {
  access_token: string;
  expires_in: number;
  refresh_token?: string;
  scope?: string;
}

export class GoogleApiError extends Error {
  constructor(readonly status: number, readonly reason: string) {
    super(`Google API error ${status}: ${reason}`);
  }
}

const TIMEOUT_MS = 10_000;

function requestSignal(signal?: AbortSignal) {
  const timeout = AbortSignal.timeout(TIMEOUT_MS);
  return signal ? AbortSignal.any([timeout, signal]) : timeout;
}

/** Thin fetch wrapper: no SDK, explicit endpoints, bounded timeouts, error bodies never leaked. */
export class GoogleApi {
  constructor(readonly endpoints: GoogleEndpoints, readonly credentials: GoogleCredentials) {}

  private async token(body: Record<string, string>, signal?: AbortSignal): Promise<TokenResponse> {
    const response = await fetch(this.endpoints.token, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: this.credentials.clientId,
        client_secret: this.credentials.clientSecret,
        ...body,
      }),
      signal: requestSignal(signal),
    });
    const json = await response.json().catch(() => ({})) as Partial<TokenResponse> & { error?: string };
    if (json.error === 'invalid_grant') throw new ReauthorizationRequiredError();
    if (!response.ok || !json.access_token || typeof json.expires_in !== 'number') {
      throw new GoogleApiError(response.status, json.error ?? 'token_request_failed');
    }
    return json as TokenResponse;
  }

  exchangeCode(code: string, codeVerifier: string) {
    return this.token({
      grant_type: 'authorization_code',
      code,
      code_verifier: codeVerifier,
      redirect_uri: this.credentials.redirectUri,
    });
  }

  refresh(refreshToken: string, signal?: AbortSignal) {
    return this.token({ grant_type: 'refresh_token', refresh_token: refreshToken }, signal);
  }

  async revoke(token: string) {
    const response = await fetch(this.endpoints.revoke, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    await response.body?.cancel();
    // 400 = already revoked/expired: the goal (no valid grant) is reached either way.
    if (!response.ok && response.status !== 400) throw new GoogleApiError(response.status, 'revoke_failed');
  }

  private async request(url: string, accessToken: string, accept: string | undefined, signal?: AbortSignal) {
    const headers: Record<string, string> = { authorization: `Bearer ${accessToken}` };
    if (accept) headers.accept = accept;
    const response = await fetch(url, {
      headers,
      redirect: 'error',
      signal: requestSignal(signal),
    });
    if (response.status === 401) {
      await response.body?.cancel();
      throw new ReauthorizationRequiredError();
    }
    if (!response.ok) {
      const json = await response.json().catch(() => ({})) as { error?: { status?: string; message?: string } };
      throw new GoogleApiError(response.status, json.error?.status ?? 'request_failed');
    }
    return response;
  }

  async json<T>(url: string, accessToken: string, signal?: AbortSignal): Promise<T> {
    return await (await this.request(url, accessToken, 'application/json', signal)).json() as T;
  }

  /** Reads at most `maxBytes` of a text body. */
  async text(url: string, accessToken: string, maxBytes = 512 * 1024, signal?: AbortSignal): Promise<string> {
    const response = await this.request(url, accessToken, undefined, signal);
    const reader = response.body?.getReader();
    if (!reader) return '';
    const chunks: Uint8Array[] = [];
    let size = 0;
    while (size < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      size += value.byteLength;
    }
    await reader.cancel();
    return Buffer.concat(chunks).subarray(0, maxBytes).toString('utf8');
  }

  userinfo(accessToken: string) {
    return this.json<{ sub: string; email?: string; email_verified?: boolean; name?: string }>(this.endpoints.userinfo, accessToken);
  }
}

export function url(base: string, path: string, params: Record<string, string | number | boolean | undefined> = {}) {
  const target = new URL(base + path);
  for (const [key, value] of Object.entries(params)) if (value !== undefined) target.searchParams.set(key, String(value));
  return target.toString();
}
