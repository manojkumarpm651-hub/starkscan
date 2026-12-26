import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  BUILTIN_YARA_RULES_TEXT,
  evaluateYaraRules,
  parseYaraRulesText,
} from './yara-engine';

test('parseYaraRulesText parses starter pack and evaluates hex/regex/text rules cleanly', () => {
  const rules = parseYaraRulesText(BUILTIN_YARA_RULES_TEXT);
  assert.equal(rules.length, 3);

  const phpSample = '<?php eval($_POST["cmd"]); ?>';
  const enc = new TextEncoder();
  const phpHits = evaluateYaraRules(rules, enc.encode(phpSample), phpSample);
  assert.equal(phpHits.length, 1);
  assert.equal(phpHits[0].ruleName, 'Suspicious_PHP_WebShell');
  assert.equal(phpHits[0].severity, 'CRITICAL');

  const upxBytes = new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x55, 0x50, 0x58, 0x30]);
  const upxHits = evaluateYaraRules(rules, upxBytes, 'MZ\x90\x00UPX0');
  assert.equal(upxHits.length, 1);
  assert.equal(upxHits[0].ruleName, 'Embedded_UPX_Packed_Header');
});

test('evaluateYaraRules supports quantifier conditions and wide UTF-16LE strings', () => {
  const custom = `
rule Wide_Marker_Rule {
  meta:
    description = "Detects wide marker"
    severity = "HIGH"
  strings:
    $a = "Dropper" wide
    $b = { CA FE ?? BE }
  condition:
    2 of them
}
`;
  const rules = parseYaraRulesText(custom);
  assert.equal(rules.length, 1);

  const payload = new Uint8Array([
    0x44, 0x00, 0x72, 0x00, 0x6f, 0x00, 0x70, 0x00, 0x70, 0x00, 0x65, 0x00, 0x72, 0x00,
    0xca, 0xfe, 0xba, 0xbe,
  ]);
  const hits = evaluateYaraRules(rules, payload, '');
  assert.equal(hits.length, 1);
  assert.equal(hits[0].matchedIdentifiers.length, 2);
});
