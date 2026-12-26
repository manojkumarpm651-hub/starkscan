import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzeAndroidManifestBytes } from './apk-analyzer';

test('analyzeAndroidManifestBytes flags SMS exfiltration and dropper permission combos in text manifest', () => {
  const xml = `
    <manifest package="com.example.app" android:debuggable="true">
      <uses-permission android:name="android.permission.INTERNET"/>
      <uses-permission android:name="android.permission.READ_SMS"/>
      <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES"/>
      <application android:usesCleartextTraffic="true"/>
    </manifest>
  `;
  const res = analyzeAndroidManifestBytes(new TextEncoder().encode(xml));
  assert.equal(res.debuggable, true);
  assert.equal(res.cleartextTraffic, true);
  assert.equal(res.permissions.length, 3);
  assert.equal(res.highRiskCombinations.length, 2);
  assert.equal(res.highRiskCombinations[0].severity, 'CRITICAL');
});

test('analyzeAndroidManifestBytes extracts UTF-8 strings from binary AXML string pool', () => {
  // Construct minimal valid AXML header + UTF-8 string pool with 2 permission strings
  const s1 = new TextEncoder().encode('android.permission.INTERNET');
  const s2 = new TextEncoder().encode('android.permission.RECEIVE_SMS');
  const poolStrings = new Uint8Array(4 + s1.length + 1 + 4 + s2.length + 1);
  let p = 0;
  const off0 = 0;
  poolStrings[p++] = s1.length;
  poolStrings[p++] = s1.length;
  poolStrings.set(s1, p);
  p += s1.length;
  poolStrings[p++] = 0;

  const off1 = p;
  poolStrings[p++] = s2.length;
  poolStrings[p++] = s2.length;
  poolStrings.set(s2, p);
  p += s2.length;
  poolStrings[p++] = 0;

  const stringsStart = 28 + 8; // stringPoolHeader(28) + 2 offsets(8)
  const chunkSize = stringsStart + poolStrings.length;
  const buf = new Uint8Array(8 + chunkSize);
  const view = new DataView(buf.buffer);
  view.setUint16(0, 0x0003, true); // RES_XML_TYPE
  view.setUint16(2, 8, true);
  view.setUint32(4, buf.length, true);

  view.setUint16(8, 0x0001, true); // RES_STRING_POOL_TYPE
  view.setUint16(10, 28, true);
  view.setUint32(12, chunkSize, true);
  view.setUint32(16, 2, true); // stringCount
  view.setUint32(20, 0, true); // styleCount
  view.setUint32(24, 1 << 8, true); // UTF-8 flag
  view.setUint32(28, stringsStart, true);
  view.setUint32(36, off0, true);
  view.setUint32(40, off1, true);
  buf.set(poolStrings, 8 + stringsStart);

  const res = analyzeAndroidManifestBytes(buf);
  assert.deepEqual(res.permissions, ['INTERNET', 'RECEIVE_SMS']);
  assert.equal(res.highRiskCombinations.length, 1);
  assert.equal(res.highRiskCombinations[0].severity, 'CRITICAL');
});
