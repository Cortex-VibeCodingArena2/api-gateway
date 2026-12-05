import type { Visibility } from '../../canonical.js';
import { mapLimit } from '../../util.js';
import { ReauthorizationRequiredError } from '../types.js';
import { url, type GoogleApi } from './api.js';
import type { DraftEvent } from './event.js';
import { GOOGLE_SOURCES } from './sources.js';

interface Person { displayName?: string; emailAddress?: string }
interface Permission { type: 'user' | 'group' | 'domain' | 'anyone'; role: string; emailAddress?: string; domain?: string }
interface DriveFile {
  id: string;
  name: string;
  mimeType: string;
  modifiedTime: string;
  webViewLink?: string;
  description?: string;
  size?: string;
  owners?: Person[];
  lastModifyingUser?: Person;
  permissions?: Permission[];
}

const EXPORTS = new Map<string, string>([
  ['application/vnd.google-apps.document', 'text/plain'],
  ['application/vnd.google-apps.presentation', 'text/plain'],
  ['application/vnd.google-apps.spreadsheet', 'text/csv'],
]);
const PLAIN = /^(text\/|application\/json$)/;
const MAX_DOWNLOAD = 256 * 1024;

export function driveVisibility(file: DriveFile): { visibility: Visibility; readEmails: string[] } {
  const permissions = file.permissions ?? [];
  const readEmails = [
    ...permissions.flatMap((p) => p.emailAddress ? [p.emailAddress] : []),
    ...(file.owners ?? []).flatMap((o) => o.emailAddress ? [o.emailAddress] : []),
  ];
  if (permissions.some((p) => p.type === 'anyone')) return { visibility: 'public', readEmails };
  if (permissions.some((p) => p.type === 'domain')) return { visibility: 'domain', readEmails };
  return { visibility: 'restricted', readEmails };
}

export function driveToDraft(file: DriveFile, text: string | null): DraftEvent {
  const owner = file.owners?.[0];
  const { visibility, readEmails } = driveVisibility(file);
  const isDoc = EXPORTS.has(file.mimeType) || PLAIN.test(file.mimeType);
  return {
    sourceTool: GOOGLE_SOURCES.drive.sourceTool,
    sourceId: file.id,
    sourceUrl: file.webViewLink ?? null,
    timestamp: file.modifiedTime,
    author: { name: owner?.displayName ?? null, email: owner?.emailAddress?.toLowerCase() ?? null },
    title: file.name,
    content: text ?? [file.name, file.description].filter(Boolean).join('\n\n'),
    contentType: isDoc ? 'doc' : 'file',
    visibility,
    readEmails,
    metadata: {
      mime_type: file.mimeType,
      content_extracted: text !== null,
      last_modified_by: file.lastModifyingUser?.emailAddress?.toLowerCase() ?? null,
      owners: (file.owners ?? []).flatMap((o) => o.emailAddress ? [o.emailAddress.toLowerCase()] : []),
      shared_with: (file.permissions ?? []).map((p) => ({ type: p.type, role: p.role, email: p.emailAddress ?? null, domain: p.domain ?? null })),
    },
  };
}

async function readContent(api: GoogleApi, token: string, file: DriveFile, signal?: AbortSignal): Promise<string | null> {
  const base = api.endpoints.drive;
  const id = encodeURIComponent(file.id);
  const exportAs = EXPORTS.get(file.mimeType);
  try {
    if (exportAs) return await api.text(url(base, `/files/${id}/export`, { mimeType: exportAs }), token, MAX_DOWNLOAD, signal);
    if (PLAIN.test(file.mimeType) && Number(file.size ?? Infinity) <= MAX_DOWNLOAD) {
      return await api.text(url(base, `/files/${id}`, { alt: 'media', supportsAllDrives: true }), token, MAX_DOWNLOAD, signal);
    }
  } catch (error) {
    if (signal?.aborted || error instanceof ReauthorizationRequiredError) throw error;
    // Export can be refused (size, owner policy): keep metadata only.
  }
  return null;
}

export async function fetchDrive(
  api: GoogleApi,
  token: string,
  sinceDays: number,
  max: number,
  now = new Date(),
  signal?: AbortSignal,
): Promise<DraftEvent[]> {
  const since = new Date(now.getTime() - sinceDays * 86_400_000).toISOString();
  const list = await api.json<{ files?: DriveFile[] }>(url(api.endpoints.drive, '/files', {
    pageSize: max,
    orderBy: 'modifiedTime desc',
    q: `modifiedTime > '${since}' and trashed = false and mimeType != 'application/vnd.google-apps.folder'`,
    fields: 'files(id,name,mimeType,modifiedTime,webViewLink,description,size,owners(displayName,emailAddress),lastModifyingUser(displayName,emailAddress),permissions(type,role,emailAddress,domain))',
    includeItemsFromAllDrives: true,
    supportsAllDrives: true,
  }), token, signal);
  const files = (list.files ?? []).slice(0, max);
  return mapLimit(files, 4, async (file) => driveToDraft(file, await readContent(api, token, file, signal)));
}
