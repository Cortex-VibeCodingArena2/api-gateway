import { canonicalEvent, type CanonicalEvent, clip, unique, type Visibility } from '../../canonical.js';
import { stableEventId } from '../../crypto.js';
import { GOOGLE_PROVIDER } from './sources.js';

export interface DraftEvent {
  sourceTool: string;
  sourceId: string;
  sourceUrl: string | null;
  timestamp: string;
  author: { id?: string | null; name: string | null; email: string | null };
  title: string | null;
  content: string;
  contentType: CanonicalEvent['content_type'];
  visibility: Visibility;
  readEmails: string[];
  metadata: Record<string, unknown>;
}

export function toCanonical(ownerUserId: string, draft: DraftEvent, now: Date): CanonicalEvent {
  const { content, truncated } = clip(draft.content);
  const parsedDate = new Date(draft.timestamp);
  const timestamp = Number.isNaN(parsedDate.getTime()) ? now.toISOString() : parsedDate.toISOString();
  return canonicalEvent.parse({
    event_id: stableEventId(GOOGLE_PROVIDER, draft.sourceTool, draft.sourceId, ownerUserId),
    timestamp,
    ingested_at: now.toISOString(),
    connector: GOOGLE_PROVIDER,
    source_tool: draft.sourceTool,
    source_id: draft.sourceId,
    source_url: draft.sourceUrl,
    owner_user_id: ownerUserId,
    author: {
      id: draft.author.id ?? null,
      name: draft.author.name,
      email: draft.author.email,
      // Role and service are resolved later from the company directory, not guessed here.
      role: null,
      service: null,
    },
    title: draft.title,
    content,
    content_type: draft.contentType,
    permissions: {
      visibility: draft.visibility,
      read_users: [ownerUserId],
      read_emails: unique(draft.readEmails.map((email) => email.toLowerCase())).sort(),
      read_roles: [],
      read_services: [],
    },
    metadata: { ...draft.metadata, truncated },
  });
}
