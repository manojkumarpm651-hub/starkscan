import type fs from 'node:fs';

export interface Perm {
  worldWritable: boolean;
  worldReadable: boolean;
  permsSupported: boolean;
  grantee: string;
  reason?: string;
}

export interface AlternateStream {
  name: string;
  size: number;
}

export function supportsPermissions(): boolean {
  return process.platform !== 'win32';
}

export function inspectPerm(_realPath: string, info: fs.Stats): Perm {
  if (process.platform === 'win32') {
    return {
      worldWritable: false,
      worldReadable: false,
      permsSupported: false,
      grantee: '',
      reason: 'Windows ACL inspection not available in Node runtime',
    };
  }
  const mode = info.mode & 0o777;
  return {
    worldWritable: (mode & 0o002) !== 0,
    worldReadable: (mode & 0o004) !== 0,
    permsSupported: true,
    grantee: 'other',
  };
}

export function hiddenAttr(_info: fs.Stats): boolean {
  return false;
}

export function listStreams(_realPath: string): AlternateStream[] {
  return [];
}

export function linkCount(info: fs.Stats): { count: number; ok: boolean } {
  if (typeof info.nlink === 'number') {
    return { count: info.nlink, ok: true };
  }
  return { count: 0, ok: false };
}
