export function containsFold(b: Buffer, lit: string): boolean {
  const n = lit.length;
  if (n === 0) return true;
  if (b.length < n) return false;

  const lower = lit.charCodeAt(0);
  const upper = lower >= 0x61 && lower <= 0x7a ? lower - 32 : lower;
  const limit = b.length - n + 1;

  const next = (from: number, c: number): number => {
    if (from >= limit) return -1;
    const idx = b.indexOf(c, from);
    if (idx < 0 || idx >= limit) return -1;
    return idx;
  };

  let iLower = next(0, lower);
  let iUpper = upper !== lower ? next(0, upper) : -1;

  while (true) {
    let i = iLower;
    if (i < 0 || (iUpper >= 0 && iUpper < i)) {
      i = iUpper;
    }
    if (i < 0) return false;

    if (equalFoldASCII(b, i, lit)) {
      return true;
    }
    if (iLower === i) iLower = next(i + 1, lower);
    if (iUpper === i) iUpper = next(i + 1, upper);
  }
}

function equalFoldASCII(b: Buffer, offset: number, lower: string): boolean {
  for (let i = 0; i < lower.length; i++) {
    let c = b[offset + i];
    if (c >= 0x41 && c <= 0x5a) {
      c += 32;
    }
    if (c !== lower.charCodeAt(i)) {
      return false;
    }
  }
  return true;
}

export function anyContainsFold(b: Buffer, literals: string[]): boolean {
  if (!literals || literals.length === 0) {
    return true;
  }
  for (const lit of literals) {
    if (containsFold(b, lit)) {
      return true;
    }
  }
  return false;
}

export function shannon(b: Buffer): number {
  if (b.length === 0) return 0;
  const counts = new Float64Array(256);
  for (let i = 0; i < b.length; i++) {
    counts[b[i]]++;
  }
  const n = b.length;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c === 0) continue;
    const p = c / n;
    h -= p * Math.log2(p);
  }
  return h;
}

const PLACEHOLDER_HINTS = [
  'example',
  'changeme',
  'placeholder',
  'your_',
  'yourkey',
  'dummy',
  'sample',
  'redacted',
  'xxxxx',
  '<insert',
  'notreal',
  'fake',
  'todo',
  'replace_me',
  'replaceme',
  'abcdef',
  '123456',
  'test_key',
];

export function looksLikePlaceholder(v: string): boolean {
  const lv = v.toLowerCase();
  for (const h of PLACEHOLDER_HINTS) {
    if (lv.includes(h)) {
      return true;
    }
  }
  if (lv.length > 0) {
    const uniq = new Set<string>();
    for (const ch of lv) {
      uniq.add(ch);
      if (uniq.size > 2) break;
    }
    if (uniq.size <= 2) {
      return true;
    }
  }
  return false;
}

export function executableKind(b: Buffer): string {
  if (b.length >= 2 && b[0] === 0x4d && b[1] === 0x5a) {
    return 'PE/Windows executable';
  }
  if (
    b.length >= 4 &&
    b[0] === 0x7f &&
    b[1] === 0x45 &&
    b[2] === 0x4c &&
    b[3] === 0x46
  ) {
    return 'ELF executable';
  }
  if (b.length >= 4) {
    const m0 = b[0];
    const m1 = b[1];
    const m2 = b[2];
    const m3 = b[3];
    if (
      (m0 === 0xfe && m1 === 0xed && m2 === 0xfa && (m3 === 0xce || m3 === 0xcf)) ||
      ((m0 === 0xcf || m0 === 0xce) && m1 === 0xfa && m2 === 0xed && m3 === 0xfe)
    ) {
      return 'Mach-O executable';
    }
  }
  return '';
}
