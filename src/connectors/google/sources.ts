import type { SourceInfo } from '../types.js';

export const GOOGLE_PROVIDER = 'google';
export const IDENTITY_SCOPES = ['openid', 'email', 'profile'];

export const GOOGLE_SOURCES = {
  gmail: { id: 'gmail', name: 'Gmail', sourceTool: 'gmail', scope: 'https://www.googleapis.com/auth/gmail.readonly' },
  drive: { id: 'drive', name: 'Google Drive', sourceTool: 'google_drive', scope: 'https://www.googleapis.com/auth/drive.readonly' },
  calendar: { id: 'calendar', name: 'Google Calendar', sourceTool: 'google_calendar', scope: 'https://www.googleapis.com/auth/calendar.readonly' },
} as const satisfies Record<string, SourceInfo>;

export type GoogleSourceId = keyof typeof GOOGLE_SOURCES;
export const GOOGLE_SOURCE_IDS = Object.keys(GOOGLE_SOURCES) as GoogleSourceId[];

export const isGoogleSource = (value: string): value is GoogleSourceId => value in GOOGLE_SOURCES;
