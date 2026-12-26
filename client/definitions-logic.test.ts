import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EMPTY_DEFINITIONS_META,
  THIRTY_DAYS_MS,
  evaluateDefinitionFreshness,
  parseAndValidateHashesText,
} from './definitions-logic';

test('parseAndValidateHashesText validates 64-hex digests and deduplicates entries', () => {
  const sample = [
    '# comment line',
    'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA sample-malware',
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa duplicate-upper',
    'not-a-valid-hash',
    '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
  ].join('\n');

  const parsed = parseAndValidateHashesText(sample);
  assert.equal(parsed.count, 2);
  assert.match(parsed.normalizedText, /sample-malware/);
  assert.match(parsed.normalizedText, /threat-feed/);
});

test('evaluateDefinitionFreshness handles never-updated, fresh, due-monthly, and snoozed states', () => {
  const now = Date.UTC(2026, 11, 25, 12, 0, 0);

  const never = evaluateDefinitionFreshness(EMPTY_DEFINITIONS_META, now);
  assert.equal(never.status, 'never-updated');
  assert.equal(never.shouldPrompt, true);

  const snoozed = evaluateDefinitionFreshness(
    {
      ...EMPTY_DEFINITIONS_META,
      snoozedUntil: new Date(now + 2 * 24 * 60 * 60 * 1000).toISOString(),
    },
    now,
  );
  assert.equal(snoozed.status, 'never-updated');
  assert.equal(snoozed.shouldPrompt, false);

  const fresh = evaluateDefinitionFreshness(
    {
      ...EMPTY_DEFINITIONS_META,
      updatedAt: new Date(now - 10 * 24 * 60 * 60 * 1000).toISOString(),
      count: 50000,
    },
    now,
  );
  assert.equal(fresh.status, 'fresh');
  assert.equal(fresh.daysAgo, 10);
  assert.equal(fresh.daysRemaining, 20);
  assert.equal(fresh.shouldPrompt, false);

  const due = evaluateDefinitionFreshness(
    {
      ...EMPTY_DEFINITIONS_META,
      updatedAt: new Date(now - THIRTY_DAYS_MS - 60_000).toISOString(),
      count: 50000,
    },
    now,
  );
  assert.equal(due.status, 'due-monthly');
  assert.equal(due.shouldPrompt, true);
});
