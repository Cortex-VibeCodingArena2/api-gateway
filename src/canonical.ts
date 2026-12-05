import { z } from 'zod';

/** Max characters of content kept per item: the brain never needs a whole mailbox (token frugality). */
export const MAX_CONTENT_CHARS = 8_000;

export const visibility = z.enum(['private', 'restricted', 'domain', 'public']);

/**
 * Common format shared by every connector (see Company Brain spec, section 10).
 * Connectors only translate; the Data Cleaner and the brain consume this shape.
 */
export const canonicalEvent = z.object({
  event_id: z.uuid(),
  timestamp: z.iso.datetime(),
  ingested_at: z.iso.datetime(),
  connector: z.string().min(1),
  source_tool: z.string().min(1),
  source_id: z.string().min(1),
  source_url: z.url().nullable(),
  owner_user_id: z.string().min(1),
  author: z.object({
    id: z.string().nullable(),
    name: z.string().nullable(),
    email: z.string().nullable(),
    role: z.string().nullable(),
    service: z.string().nullable(),
  }),
  title: z.string().nullable(),
  content: z.string(),
  content_type: z.enum(['message', 'doc', 'file', 'event', 'ticket']),
  permissions: z.object({
    visibility,
    read_users: z.array(z.string()),
    read_emails: z.array(z.string()),
    read_roles: z.array(z.string()),
    read_services: z.array(z.string()),
  }),
  metadata: z.record(z.string(), z.unknown()),
});

export type CanonicalEvent = z.infer<typeof canonicalEvent>;
export type Visibility = z.infer<typeof visibility>;

export function clip(text: string, max = MAX_CONTENT_CHARS) {
  const normalized = text.replace(/\r\n?/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
  return normalized.length > max
    ? { content: normalized.slice(0, max), truncated: true }
    : { content: normalized, truncated: false };
}

export function parseAddress(raw: string | undefined | null): { name: string | null; email: string | null } {
  if (!raw) return { name: null, email: null };
  const match = /^\s*"?([^"<]*?)"?\s*<([^>]+)>\s*$/.exec(raw);
  if (match) return { name: match[1]?.trim() || null, email: match[2]!.trim().toLowerCase() };
  const email = raw.trim().toLowerCase();
  return { name: null, email: email.includes('@') ? email : null };
}

export function parseAddressList(raw: string | undefined | null) {
  if (!raw) return [];
  return raw.split(/,(?=(?:[^"]*"[^"]*")*[^"]*$)/).map(parseAddress).flatMap((a) => a.email ? [a.email] : []);
}

export const unique = <T>(items: T[]) => [...new Set(items)];
