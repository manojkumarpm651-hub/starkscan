export type Encoding = 'bytes' | 'UTF-16LE' | 'UTF-16BE';

const SNIFF_LIMIT = 8192;

function bomEncoding(b: Buffer): Encoding {
  if (b.length < 2) {
    return 'bytes';
  }
  if (b[0] === 0xff && b[1] === 0xfe) {
    if (b.length >= 4 && b[2] === 0x00 && b[3] === 0x00) {
      return 'bytes';
    }
    return 'UTF-16LE';
  }
  if (b[0] === 0xfe && b[1] === 0xff) {
    return 'UTF-16BE';
  }
  return 'bytes';
}

function nulPatternEncoding(b: Buffer): Encoding {
  const sampleLen = Math.min(b.length, SNIFF_LIMIT) & ~1;
  if (sampleLen < 16) {
    return 'bytes';
  }
  let evenNul = 0;
  let oddNul = 0;
  for (let i = 0; i < sampleLen; i += 2) {
    if (b[i] === 0) evenNul++;
    if (b[i + 1] === 0) oddNul++;
  }
  const pairs = sampleLen / 2;
  const strong = 0.6;
  const quiet = 0.1;
  if (oddNul / pairs >= strong && evenNul / pairs <= quiet) {
    return 'UTF-16LE';
  }
  if (evenNul / pairs >= strong && oddNul / pairs <= quiet) {
    return 'UTF-16BE';
  }
  return 'bytes';
}

function decodesToText(b: Buffer, enc: Encoding): boolean {
  const sampleLen = Math.min(b.length, SNIFF_LIMIT) & ~1;
  if (sampleLen < 2) {
    return false;
  }
  let ascii = 0;
  let total = 0;
  for (let i = 0; i + 1 < sampleLen; i += 2) {
    const u = enc === 'UTF-16LE' ? b.readUInt16LE(i) : b.readUInt16BE(i);
    total++;
    if (u === 0x0a || u === 0x0d || u === 0x09 || (u >= 0x20 && u <= 0x7e)) {
      ascii++;
    }
  }
  if (total === 0) {
    return false;
  }
  return ascii / total >= 0.7;
}

export function detectEncoding(b: Buffer): Encoding {
  let candidate = bomEncoding(b);
  if (candidate === 'bytes') {
    candidate = nulPatternEncoding(b);
  }
  if (candidate === 'bytes') {
    return 'bytes';
  }
  if (!decodesToText(b, candidate)) {
    return 'bytes';
  }
  return candidate;
}

export function decodeText(b: Buffer): { text: Buffer; encoding: Encoding } {
  const enc = detectEncoding(b);
  if (enc === 'bytes') {
    return { text: b, encoding: enc };
  }

  let body = b;
  if (body.length >= 2) {
    if (
      (enc === 'UTF-16LE' && body[0] === 0xff && body[1] === 0xfe) ||
      (enc === 'UTF-16BE' && body[0] === 0xfe && body[1] === 0xff)
    ) {
      body = body.subarray(2);
    }
  }
  const evenLen = body.length & ~1;
  body = body.subarray(0, evenLen);

  let decodedStr: string;
  if (enc === 'UTF-16LE') {
    decodedStr = body.toString('utf16le');
  } else {
    const swapped = Buffer.allocUnsafe(body.length);
    for (let i = 0; i < body.length; i += 2) {
      swapped[i] = body[i + 1];
      swapped[i + 1] = body[i];
    }
    decodedStr = swapped.toString('utf16le');
  }

  return {
    text: Buffer.from(decodedStr, 'utf8'),
    encoding: enc,
  };
}

export function looksBinary(text: Buffer): boolean {
  const n = Math.min(text.length, SNIFF_LIMIT);
  return text.subarray(0, n).indexOf(0) >= 0;
}
