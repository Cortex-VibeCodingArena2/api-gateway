import { url, type GoogleApi } from './api.js';
import type { DraftEvent } from './event.js';
import { GOOGLE_SOURCES } from './sources.js';

interface Attendee { email?: string; displayName?: string; responseStatus?: string; organizer?: boolean; resource?: boolean }
interface CalendarEvent {
  id: string;
  status?: string;
  htmlLink?: string;
  summary?: string;
  description?: string;
  location?: string;
  visibility?: 'default' | 'public' | 'private' | 'confidential';
  start?: { dateTime?: string; date?: string };
  end?: { dateTime?: string; date?: string };
  organizer?: { email?: string; displayName?: string };
  attendees?: Attendee[];
  hangoutLink?: string;
  recurringEventId?: string;
}

const when = (t?: { dateTime?: string; date?: string }) => t?.dateTime ?? t?.date ?? null;

export function calendarToDraft(event: CalendarEvent, now = new Date()): DraftEvent {
  const attendees = (event.attendees ?? []).filter((a) => !a.resource && a.email);
  const start = when(event.start);
  const end = when(event.end);
  const lines = [
    event.summary ?? '(sans titre)',
    `Début : ${start ?? '?'} — Fin : ${end ?? '?'}`,
    event.location ? `Lieu : ${event.location}` : null,
    attendees.length ? `Participants : ${attendees.map((a) => `${a.displayName ?? a.email} (${a.responseStatus ?? 'needsAction'})`).join(', ')}` : null,
    event.description ? `\n${event.description}` : null,
  ];
  const isPrivate = event.visibility === 'private' || event.visibility === 'confidential';
  return {
    sourceTool: GOOGLE_SOURCES.calendar.sourceTool,
    sourceId: event.id,
    sourceUrl: event.htmlLink ?? null,
    timestamp: start ?? now.toISOString(),
    author: { name: event.organizer?.displayName ?? null, email: event.organizer?.email?.toLowerCase() ?? null },
    title: event.summary ?? null,
    content: lines.filter(Boolean).join('\n'),
    contentType: 'event',
    visibility: event.visibility === 'public' ? 'public' : isPrivate ? 'private' : 'restricted',
    readEmails: [...attendees.map((a) => a.email!), ...(event.organizer?.email ? [event.organizer.email] : [])],
    metadata: {
      start,
      end,
      all_day: !event.start?.dateTime,
      status: event.status ?? null,
      location: event.location ?? null,
      meet_link: event.hangoutLink ?? null,
      recurring_event_id: event.recurringEventId ?? null,
      attendees: attendees.map((a) => ({ email: a.email!.toLowerCase(), response: a.responseStatus ?? null, organizer: a.organizer ?? false })),
    },
  };
}

export async function fetchCalendar(
  api: GoogleApi,
  token: string,
  sinceDays: number,
  max: number,
  now = new Date(),
  signal?: AbortSignal,
): Promise<DraftEvent[]> {
  const nowMs = now.getTime();
  const list = await api.json<{ items?: CalendarEvent[] }>(url(api.endpoints.calendar, '/calendars/primary/events', {
    timeMin: new Date(nowMs - sinceDays * 86_400_000).toISOString(),
    timeMax: new Date(nowMs + 30 * 86_400_000).toISOString(),
    singleEvents: true,
    orderBy: 'startTime',
    maxResults: max,
  }), token, signal);
  return (list.items ?? []).filter((e) => e.status !== 'cancelled').slice(0, max).map((e) => calendarToDraft(e, now));
}
