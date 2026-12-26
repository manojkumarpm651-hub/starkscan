import type { Severity } from './types';

export interface ApkManifestAnalysis {
  permissions: string[];
  debuggable: boolean;
  cleartextTraffic: boolean;
  highRiskCombinations: Array<{
    title: string;
    detail: string;
    evidence: string;
    severity: Severity;
  }>;
}

const utf8Decoder = new TextDecoder('utf-8', { fatal: false });
const utf16Decoder = new TextDecoder('utf-16le', { fatal: false });

function extractStringsFromAxmlPool(bytes: Uint8Array): string[] {
  const strings: string[] = [];
  if (bytes.length < 28) return strings;

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  // Find RES_STRING_POOL_TYPE (0x0001) after XML header (8 bytes)
  const chunkType = view.getUint16(8, true);
  if (chunkType !== 0x0001) return strings;

  const chunkSize = view.getUint32(12, true);
  const stringCount = view.getUint32(16, true);
  const flags = view.getUint32(24, true);
  const stringsStart = view.getUint32(28, true);
  const isUtf8 = (flags & (1 << 8)) !== 0;

  const offsetsTableStart = 8 + 28;
  const poolBase = 8 + stringsStart;
  const poolEnd = Math.min(bytes.length, 8 + chunkSize);

  const safeCount = Math.min(stringCount, 4096);
  for (let i = 0; i < safeCount; i++) {
    const offPos = offsetsTableStart + i * 4;
    if (offPos + 4 > poolEnd) break;
    const strRelOffset = view.getUint32(offPos, true);
    let pos = poolBase + strRelOffset;
    if (pos >= poolEnd) continue;

    if (isUtf8) {
      // UTF-16 length (1-2 bytes) + UTF-8 length (1-2 bytes)
      if (pos + 2 >= poolEnd) continue;
      if ((bytes[pos] & 0x80) !== 0) pos += 2;
      else pos += 1;
      if (pos >= poolEnd) continue;
      let byteLen = bytes[pos];
      if ((byteLen & 0x80) !== 0) {
        if (pos + 1 >= poolEnd) continue;
        byteLen = ((byteLen & 0x7f) << 8) | bytes[pos + 1];
        pos += 2;
      } else {
        pos += 1;
      }
      const end = Math.min(poolEnd, pos + byteLen);
      if (end > pos) {
        strings.push(utf8Decoder.decode(bytes.subarray(pos, end)));
      }
    } else {
      if (pos + 2 > poolEnd) continue;
      let charLen = view.getUint16(pos, true);
      if ((charLen & 0x8000) !== 0) {
        if (pos + 4 > poolEnd) continue;
        charLen = ((charLen & 0x7fff) << 16) | view.getUint16(pos + 2, true);
        pos += 4;
      } else {
        pos += 2;
      }
      const byteLen = charLen * 2;
      const end = Math.min(poolEnd, pos + byteLen);
      if (end > pos) {
        strings.push(utf16Decoder.decode(bytes.subarray(pos, end)));
      }
    }
  }
  return strings;
}

export function analyzeAndroidManifestBytes(bytes: Uint8Array): ApkManifestAnalysis {
  const perms = new Set<string>();
  let debuggable = false;
  let cleartextTraffic = false;

  if (bytes.length === 0) {
    return { permissions: [], debuggable: false, cleartextTraffic: false, highRiskCombinations: [] };
  }

  // Handle binary AXML header (0x0003 0x0008 or standard 0x0003 type) vs plain text XML
  let extractedStrings: string[] = [];
  if (bytes.length >= 16 && bytes[0] === 0x03 && bytes[1] === 0x00) {
    extractedStrings = extractStringsFromAxmlPool(bytes);
  } else {
    const plain = utf8Decoder.decode(bytes);
    const permMatches = plain.match(/android\.permission\.[A-Z0-9_]+/g) || [];
    extractedStrings = permMatches;
    if (/android:debuggable\s*=\s*"true"/i.test(plain)) debuggable = true;
    if (/android:usesCleartextTraffic\s*=\s*"true"/i.test(plain)) cleartextTraffic = true;
  }

  for (const s of extractedStrings) {
    const trimmed = s.trim();
    if (trimmed.startsWith('android.permission.')) {
      perms.add(trimmed.replace('android.permission.', ''));
    }
    if (trimmed === 'usesCleartextTraffic') {
      // Binary attribute presence hints manifest config overrides
    }
  }

  const permissions = [...perms].sort();
  const has = (p: string) => perms.has(p);
  const highRiskCombinations: ApkManifestAnalysis['highRiskCombinations'] = [];

  if (
    has('INTERNET') &&
    (has('READ_SMS') || has('RECEIVE_SMS') || has('READ_CALL_LOG'))
  ) {
    highRiskCombinations.push({
      title: 'High-risk APK permission combo: SMS/Call exfiltration capability',
      detail:
        'Declares network access alongside SMS or call log reading permissions, a hallmark of banking trojans and OTP stealers.',
      evidence: permissions.filter((p) =>
        ['INTERNET', 'READ_SMS', 'RECEIVE_SMS', 'READ_CALL_LOG'].includes(p),
      ).join(', '),
      severity: 'CRITICAL',
    });
  }

  if (has('INTERNET') && has('REQUEST_INSTALL_PACKAGES')) {
    highRiskCombinations.push({
      title: 'High-risk APK permission combo: Silent dropper capability',
      detail:
        'Combines full internet access with package-installation privileges, allowing downloaded second-stage APKs to prompt sideloading.',
      evidence: 'INTERNET, REQUEST_INSTALL_PACKAGES',
      severity: 'HIGH',
    });
  }

  if (
    has('BIND_ACCESSIBILITY_SERVICE') ||
    (has('SYSTEM_ALERT_WINDOW') && has('INTERNET'))
  ) {
    highRiskCombinations.push({
      title: 'High-risk APK permission combo: Screen overlay / accessibility control',
      detail:
        'Accessibility or screen overlay combined with network access enables clickjacking and credential harvesting overlays.',
      evidence: permissions.filter((p) =>
        ['BIND_ACCESSIBILITY_SERVICE', 'SYSTEM_ALERT_WINDOW', 'INTERNET'].includes(p),
      ).join(', '),
      severity: 'HIGH',
    });
  }

  if (
    has('RECORD_AUDIO') &&
    has('CAMERA') &&
    has('ACCESS_FINE_LOCATION') &&
    has('RECEIVE_BOOT_COMPLETED')
  ) {
    highRiskCombinations.push({
      title: 'High-risk APK permission combo: Persistent surveillance profile',
      detail:
        'Requests background boot start alongside microphone, camera, and precise GPS location.',
      evidence: 'RECORD_AUDIO, CAMERA, ACCESS_FINE_LOCATION, RECEIVE_BOOT_COMPLETED',
      severity: 'HIGH',
    });
  }

  return { permissions, debuggable, cleartextTraffic, highRiskCombinations };
}
