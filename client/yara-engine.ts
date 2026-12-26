import type { Severity } from './types';

export interface YaraStringPattern {
  id: string;
  kind: 'text' | 'regex' | 'hex';
  raw: string;
  nocase?: boolean;
  wide?: boolean;
  hexPattern?: Array<number | null>;
  regex?: RegExp;
}

export interface YaraRule {
  name: string;
  description: string;
  severity: Severity;
  strings: YaraStringPattern[];
  condition: string;
}

export interface YaraMatchResult {
  ruleName: string;
  description: string;
  severity: Severity;
  matchedIdentifiers: string[];
}

export const BUILTIN_YARA_RULES_TEXT = `
rule Suspicious_PHP_WebShell {
  meta:
    description = "Detects classic PHP request-to-eval webshell sink"
    severity = "CRITICAL"
  strings:
    $php = "<?php" nocase
    $eval = /\\b(?:eval|assert|system|shell_exec|passthru)\\s*\\(\\s*\\$_(?:POST|GET|REQUEST|COOKIE)/i
  condition:
    $php and $eval
}

rule Suspicious_PowerShell_AMSI_Bypass {
  meta:
    description = "Detects common PowerShell AMSI memory patch indicators"
    severity = "HIGH"
  strings:
    $a = "AmsiScanBuffer" nocase
    $b = "amsiInitFailed" nocase
    $c = "System.Management.Automation.AmsiUtils" nocase
  condition:
    any of them
}

rule Embedded_UPX_Packed_Header {
  meta:
    description = "Detects UPX packer signature inside binary executables"
    severity = "MEDIUM"
  strings:
    $mz = { 4D 5A }
    $upx0 = "UPX0"
    $upx1 = "UPX1"
  condition:
    $mz and ($upx0 or $upx1)
}
`.trim();

function mapMetaSeverity(val: string | undefined): Severity {
  const s = String(val || 'HIGH').trim().toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH' || s === 'MEDIUM' || s === 'LOW' || s === 'INFO') {
    return s;
  }
  return 'HIGH';
}

function parseHexBytes(rawHex: string): Array<number | null> {
  const cleaned = rawHex.replace(/[{}]/g, '').trim().split(/\s+/).filter(Boolean);
  const pattern: Array<number | null> = [];
  for (const tok of cleaned) {
    if (tok === '??' || tok === '?') {
      pattern.push(null);
    } else if (/^[0-9a-fA-F]{2}$/.test(tok)) {
      pattern.push(parseInt(tok, 16));
    }
  }
  return pattern;
}

export function parseYaraRulesText(rawText: string): YaraRule[] {
  const rules: YaraRule[] = [];
  if (!rawText || !rawText.trim()) return rules;

  // Strip C-style comments safely
  const noComments = rawText
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\n]*/g, '');

  const ruleHeaderRe = /\brule\s+([A-Za-z0-9_]+)(?:\s*:\s*[^{]+)?\s*\{/g;
  let match: RegExpExecArray | null;

  while ((match = ruleHeaderRe.exec(noComments)) !== null) {
    const ruleName = match[1];
    const startIdx = match.index + match[0].length;
    let depth = 1;
    let i = startIdx;
    let inString: string | null = null;
    while (i < noComments.length && depth > 0) {
      const ch = noComments[i];
      if (inString) {
        if (ch === '\\') {
          i += 2;
          continue;
        }
        if (ch === inString) inString = null;
      } else {
        if (ch === '"' || ch === "'") inString = ch;
        else if (ch === '{') depth++;
        else if (ch === '}') depth--;
      }
      i++;
    }
    if (depth !== 0) continue;
    const body = noComments.slice(startIdx, i - 1);
    ruleHeaderRe.lastIndex = i;

    const metaSec = /\bmeta\s*:\s*([\s\S]*?)(?=\bstrings\s*:|\bcondition\s*:|$)/i.exec(body)?.[1] || '';
    const stringsSec = /\bstrings\s*:\s*([\s\S]*?)(?=\bcondition\s*:|$)/i.exec(body)?.[1] || '';
    const condSec = /\bcondition\s*:\s*([\s\S]*)$/i.exec(body)?.[1]?.trim() || 'any of them';

    const descMatch = /\bdescription\s*=\s*"([^"]*)"/i.exec(metaSec);
    const sevMatch = /\bseverity\s*=\s*"([^"]*)"/i.exec(metaSec);

    const strings: YaraStringPattern[] = [];
    for (const rawLine of stringsSec.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line.startsWith('$')) continue;
      const eqIdx = line.indexOf('=');
      if (eqIdx < 0) continue;
      const id = line.slice(0, eqIdx).trim();
      const rhs = line.slice(eqIdx + 1).trim();

      if (rhs.startsWith('{')) {
        const endBrace = rhs.indexOf('}');
        const hexStr = endBrace > 0 ? rhs.slice(0, endBrace + 1) : rhs;
        const hexPattern = parseHexBytes(hexStr);
        if (hexPattern.length > 0) {
          strings.push({ id, kind: 'hex', raw: hexStr, hexPattern });
        }
      } else if (rhs.startsWith('/')) {
        const lastSlash = rhs.lastIndexOf('/');
        if (lastSlash > 0) {
          const patternSrc = rhs.slice(1, lastSlash);
          const flags = rhs.slice(lastSlash + 1).trim().replace(/[^ims]/g, '');
          try {
            strings.push({
              id,
              kind: 'regex',
              raw: rhs,
              regex: new RegExp(patternSrc, flags),
            });
          } catch {
            // Skip invalid regex inside custom rule
          }
        }
      } else if (rhs.startsWith('"')) {
        const closeQuote = rhs.indexOf('"', 1);
        if (closeQuote > 0) {
          const literal = rhs.slice(1, closeQuote);
          const mods = rhs.slice(closeQuote + 1).toLowerCase();
          strings.push({
            id,
            kind: 'text',
            raw: literal,
            nocase: mods.includes('nocase'),
            wide: mods.includes('wide'),
          });
        }
      }
    }

    if (strings.length > 0) {
      rules.push({
        name: ruleName,
        description: descMatch?.[1] || `Matched YARA rule ${ruleName}`,
        severity: mapMetaSeverity(sevMatch?.[1]),
        strings,
        condition: condSec,
      });
    }
  }

  return rules;
}

function bytesContainHex(haystack: Uint8Array, pattern: Array<number | null>): boolean {
  if (pattern.length === 0 || haystack.length < pattern.length) return false;
  const limit = haystack.length - pattern.length;
  for (let i = 0; i <= limit; i++) {
    let ok = true;
    for (let j = 0; j < pattern.length; j++) {
      const want = pattern[j];
      if (want !== null && haystack[i + j] !== want) {
        ok = false;
        break;
      }
    }
    if (ok) return true;
  }
  return false;
}

function matchYaraPattern(
  pat: YaraStringPattern,
  rawBytes: Uint8Array,
  textStr: string,
  textLow: string,
): boolean {
  if (pat.kind === 'hex' && pat.hexPattern) {
    return bytesContainHex(rawBytes, pat.hexPattern);
  }
  if (pat.kind === 'regex' && pat.regex) {
    pat.regex.lastIndex = 0;
    return pat.regex.test(textStr);
  }
  if (pat.kind === 'text') {
    if (pat.wide) {
      // UTF-16LE byte check (ASCII chars interleaved with 0x00)
      const wideHex: number[] = [];
      for (let i = 0; i < pat.raw.length; i++) {
        wideHex.push(pat.raw.charCodeAt(i), 0x00);
      }
      if (bytesContainHex(rawBytes, wideHex)) return true;
    }
    if (pat.nocase) {
      return textLow.includes(pat.raw.toLowerCase());
    }
    return textStr.includes(pat.raw);
  }
  return false;
}

function evalCondition(
  condition: string,
  matchedSet: Set<string>,
  allVars: string[],
): boolean {
  const c = condition.trim().replace(/\s+/g, ' ');
  if (/^any of them$/i.test(c)) {
    return matchedSet.size > 0;
  }
  if (/^all of them$/i.test(c)) {
    return allVars.length > 0 && allVars.every((v) => matchedSet.has(v));
  }
  const nOfThem = /^(\d+)\s+of\s+them$/i.exec(c);
  if (nOfThem) {
    return matchedSet.size >= Number(nOfThem[1]);
  }
  const groupMatch = /^(any|all|\d+)\s+of\s+\(\s*\$([A-Za-z0-9_]+)\*\s*\)$/i.exec(c);
  if (groupMatch) {
    const prefix = '$' + groupMatch[2];
    const subset = allVars.filter((v) => v.startsWith(prefix));
    const hits = subset.filter((v) => matchedSet.has(v)).length;
    if (groupMatch[1].toLowerCase() === 'any') return hits > 0;
    if (groupMatch[1].toLowerCase() === 'all') return subset.length > 0 && hits === subset.length;
    return hits >= Number(groupMatch[1]);
  }

  // Safe boolean expression evaluation substituting $var -> true/false
  let expr = c.replace(/\$[A-Za-z0-9_]+/g, (id) => (matchedSet.has(id) ? 'true' : 'false'));
  expr = expr
    .replace(/\band\b/gi, '&&')
    .replace(/\bor\b/gi, '||')
    .replace(/\bnot\b/gi, '!');

  if (/[^truefalse&|!()\s]/.test(expr)) {
    return matchedSet.size > 0 && matchedSet.size === allVars.length;
  }

  try {
    const fn = new Function(`return Boolean(${expr});`) as () => boolean;
    return fn();
  } catch {
    return false;
  }
}

export function evaluateYaraRules(
  rules: YaraRule[],
  rawBytes: Uint8Array,
  textStr: string,
): YaraMatchResult[] {
  if (!rules || rules.length === 0 || rawBytes.length === 0) return [];
  const textLow = textStr.toLowerCase();
  const hits: YaraMatchResult[] = [];

  for (const rule of rules) {
    const matchedIds: string[] = [];
    const matchedSet = new Set<string>();

    for (const pat of rule.strings) {
      if (matchYaraPattern(pat, rawBytes, textStr, textLow)) {
        matchedIds.push(pat.id);
        matchedSet.add(pat.id);
      }
    }

    const allVars = rule.strings.map((s) => s.id);
    if (evalCondition(rule.condition, matchedSet, allVars)) {
      hits.push({
        ruleName: rule.name,
        description: rule.description,
        severity: rule.severity,
        matchedIdentifiers: matchedIds,
      });
    }
  }

  return hits;
}
