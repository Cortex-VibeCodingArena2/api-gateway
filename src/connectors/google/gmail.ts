import { parseAddress, parseAddressList } from '../../canonical.js';
import { htmlToText, mapLimit } from '../../util.js';
import { GoogleApiError, url, type GoogleApi } from './api.js';
import type { DraftEvent } from './event.js';
import { GOOGLE_SOURCES } from './sources.js';

interface Header { name: string; value: string }
interface Part {
  mimeType?: string;
  filename?: string;
  headers?: Header[];
  body?: { data?: string; size?: number };
  parts?: Part[];
}
interface Message {
  id: string;
  threadId: string;
  labelIds?: string[];
  snippet?: string;
  internalDate?: string;
  payload?: Part;
}

const decode = (data: string) => Buffer.from(data, 'base64url').toString('utf8');

function findBody(part: Part | undefined, mimeType: string): string | null {
  if (!part) return null;
  if (part.mimeType === mimeType && !part.filename && part.body?.data) return decode(part.body.data);
  for (const child of part.parts ?? []) {
    const found = findBody(child, mimeType);
    if (found) return found;
  }
  return null;
}

function attachments(part: Part | undefined, out: string[] = []) {
  if (!part) return out;
  if (part.filename) out.push(part.filename);
  for (const child of part.parts ?? []) attachments(child, out);
  return out;
}

export function gmailToDraft(message: Message, now = new Date()): DraftEvent {
  const headers = new Map((message.payload?.headers ?? []).map((h) => [h.name.toLowerCase(), h.value]));
  const from = parseAddress(headers.get('from'));
  const to = parseAddressList(headers.get('to'));
  const cc = parseAddressList(headers.get('cc'));
  const plain = findBody(message.payload, 'text/plain');
  const html = plain?.trim() ? null : findBody(message.payload, 'text/html');
  const content = (plain?.trim() ? plain : null) ?? (html ? htmlToText(html) : message.snippet ?? '');
  const ms = message.internalDate ? Number(message.internalDate) : NaN;
  const timestamp = Number.isFinite(ms) ? new Date(ms).toISOString() : now.toISOString();
  return {
    sourceTool: GOOGLE_SOURCES.gmail.sourceTool,
    sourceId: message.id,
    sourceUrl: `https://mail.google.com/mail/u/0/#all/${encodeURIComponent(message.threadId)}`,
    timestamp,
    author: { name: from.name, email: from.email },
    title: headers.get('subject') ?? null,
    content,
    contentType: 'message',
    // A mailbox is personal: only its owner granted access to Cortex.
    visibility: 'private',
    readEmails: [...(from.email ? [from.email] : []), ...to, ...cc],
    metadata: {
      thread_id: message.threadId,
      labels: message.labelIds ?? [],
      to,
      cc,
      attachments: attachments(message.payload),
    },
  };
}

export async function fetchGmail(
  api: GoogleApi,
  token: string,
  sinceDays: number,
  max: number,
  now = new Date(),
  signal?: AbortSignal,
): Promise<DraftEvent[]> {
  const base = api.endpoints.gmail;
  const list = await api.json<{ messages?: { id: string }[] }>(url(base, '/users/me/messages', {
    maxResults: max,
    q: `newer_than:${sinceDays}d -in:spam -in:trash -category:promotions`,
  }), token, signal);
  const ids = (list.messages ?? []).slice(0, max).map((m) => m.id);
  const messages = await mapLimit(ids, 5, async (id) => {
    try {
      return await api.json<Message>(url(base, `/users/me/messages/${encodeURIComponent(id)}`, { format: 'full' }), token, signal);
    } catch (error) {
      if (error instanceof GoogleApiError && error.status === 404) return null;
      throw error;
    }
  });
  return messages.filter((m): m is Message => m !== null).map((m) => gmailToDraft(m, now));
}
