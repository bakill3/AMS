// Backup files. Version 2 is sealed with the post-quantum seal; version 1 files (sealed
// to the account X25519 key) still restore. A file must open only the way its first line
// says, so neither the server nor anyone holding a copy can relabel one.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { C, PqSeal, account } from './pq-core.mjs';

// backup.js imports mls.js, whose imports read the page's meta tags at load.
globalThis.document ??= { querySelector: () => null };
const B = await import('../../public/assets/backup.js');

const alice = account();
const mallory = account();
const me = { username: 'alice' };
const messages = { 101: { c: 7, p: { v: 2, text: 'kept' }, s: 'bob' } };

const json = (v, user = 'alice') => C.utf8(JSON.stringify({ v, user, server: 'test', created: 1, messages }));
const signed = (label, packed, signer = alice) => C.concat(C.signDetached(C.concat(C.utf8(label), packed), signer.signSecret), packed);
// A version 1 file exactly as clients wrote it before this change.
const fileV1 = (signer = alice, v = 1, label = 'ams:backup:v1:') => C.concat(C.utf8('AMS-BACKUP-1\n'), C.sealKey(signed(label, gzipSync(json(v)), signer), alice.boxPublic));
const sealV2 = (inner) => C.concat(C.utf8('AMS-BACKUP-2\n'), PqSeal.seal(alice, PqSeal.PURPOSE.backup, inner));

test('a new backup is version 2, post-quantum sealed, and restores', async () => {
  const bytes = await B.pack(messages, me, alice, 'test');
  assert.equal(new TextDecoder().decode(bytes.slice(0, 13)), 'AMS-BACKUP-2\n');
  assert.ok(PqSeal.labelledHybrid(bytes.slice(13)));
  const data = await B.unpack(bytes, me, alice);
  assert.equal(data.v, 2);
  assert.deepEqual(data.messages, messages);
});

test('a version 1 backup (X25519 only) still restores', async () => {
  const data = await B.unpack(fileV1(), me, alice);
  assert.equal(data.v, 1);
  assert.deepEqual(data.messages, messages);
});

test('a version 1 body relabelled as version 2 is refused', async () => {
  const v1 = fileV1();
  const relabelled = C.concat(C.utf8('AMS-BACKUP-2\n'), v1.slice(13));
  await assert.rejects(B.unpack(relabelled, me, alice), /says it is post-quantum sealed but is not/);
  // Even with the hybrid header bolted on in front of the classical box.
  const withHeader = C.concat(C.utf8('AMS-BACKUP-2\n'), C.utf8('AMS-PQ'), Uint8Array.of(1, 2), v1.slice(13));
  await assert.rejects(B.unpack(withHeader, me, alice), /another account, or the file is damaged/);
});

test('a version 2 body relabelled as version 1 is refused', async () => {
  const v2 = await B.pack(messages, me, alice, 'test');
  await assert.rejects(B.unpack(C.concat(C.utf8('AMS-BACKUP-1\n'), v2.slice(13)), me, alice), /another account, or the file is damaged/);
});

test('signature labels and JSON versions must match the format', async () => {
  // Hybrid seal, but signed under the v1 label, or the v2 label with v: 1 inside.
  await assert.rejects(B.unpack(sealV2(signed('ams:backup:v1:', gzipSync(json(2)))), me, alice), /not made by your account/);
  await assert.rejects(B.unpack(sealV2(signed('ams:backup:v2:', gzipSync(json(1)))), me, alice), /for another account/);
  // Classical box signed under the v2 label.
  await assert.rejects(B.unpack(fileV1(alice, 1, 'ams:backup:v2:'), me, alice), /not made by your account/);
});

test('a history blob cannot be restored as a backup', async () => {
  const inner = signed('ams:backup:v2:', gzipSync(json(2)));
  const asHistory = C.concat(C.utf8('AMS-BACKUP-2\n'), PqSeal.seal(alice, PqSeal.PURPOSE.history, inner));
  await assert.rejects(B.unpack(asHistory, me, alice), /another account, or the file is damaged/);
});

test('another account cannot make or read a backup for this one', async () => {
  const byMallory = await B.pack(messages, me, mallory, 'test');
  await assert.rejects(B.unpack(byMallory, me, alice), /another account, or the file is damaged/);
  await assert.rejects(B.unpack(fileV1(mallory), me, alice), /not made by your account/);
  const mine = await B.pack(messages, me, alice, 'test');
  await assert.rejects(B.unpack(mine, { username: 'bob' }, alice), /for another account/);
});

test('any changed byte in a version 2 file is refused', async () => {
  const bytes = await B.pack(messages, me, alice, 'test');
  for (const i of [0, 12, 13, 19, 20, 21, 600, 1140, bytes.length >> 1, bytes.length - 1].filter((i) => i < bytes.length)) {
    const bad = bytes.slice();
    bad[i] ^= 1;
    await assert.rejects(B.unpack(bad, me, alice));
  }
});

test('an unknown format is refused', async () => {
  await assert.rejects(B.unpack(C.utf8('AMS-BACKUP-3\nwhatever'), me, alice), /not an AMS backup file/);
});
