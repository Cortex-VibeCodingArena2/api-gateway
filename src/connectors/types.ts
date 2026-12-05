import type { CanonicalEvent } from '../canonical.js';
import type { Connection } from '../store/types.js';

export interface SourceInfo {
  id: string;
  name: string;
  sourceTool: string;
  scope: string | null;
}

export interface ConnectorInfo {
  id: string;
  name: string;
  mode: 'live' | 'mock';
  /** "direct" = API/webhooks of the tool, "channel" = bot present in each service's channel. */
  access: 'direct' | 'channel';
  sources: SourceInfo[];
}

export interface SyncOptions {
  sources: string[];
  sinceDays: number;
  maxItemsPerSource: number;
}

export interface SyncResult {
  events: CanonicalEvent[];
  counts: Record<string, number>;
  errors: Record<string, string>;
}

/** Raised when the provider no longer accepts the stored grant: the user must reconnect. */
export class ReauthorizationRequiredError extends Error {
  constructor() {
    super('Reauthorization required');
  }
}

export interface Connector {
  info(): ConnectorInfo;
  sync(connection: Connection, options: SyncOptions, signal?: AbortSignal): Promise<SyncResult>;
}
