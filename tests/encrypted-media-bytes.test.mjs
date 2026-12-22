import assert from 'node:assert/strict';
import test from 'node:test';
import {
  streamingDecrypt,
  streamingEncrypt,
  DEFAULT_SEGMENT_SIZE,
} from '../dist/files/index.js';

test('encrypted media bytes round-trip without exposing plaintext to storage', async () => {
  const key = new Uint8Array(32).fill(0x5a);
  const plaintext = new TextEncoder().encode(
    'BLUU encrypted media fixture: photo metadata and private content'
  );
  const encrypted = await streamingEncrypt(key, plaintext);

  assert.ok(encrypted.ciphertext instanceof Uint8Array);
  assert.equal(encrypted.segmentSize, DEFAULT_SEGMENT_SIZE);
  assert.notDeepEqual(encrypted.ciphertext, plaintext);

  const decrypted = await streamingDecrypt(
    key,
    encrypted.ciphertext,
    new Uint8Array(0),
    { segmentSize: encrypted.segmentSize }
  );
  assert.deepEqual(decrypted, plaintext);
});

test('encrypted media rejects modified ciphertext', async () => {
  const key = new Uint8Array(32).fill(0x2d);
  const plaintext = new Uint8Array(2048).fill(0xa7);
  const encrypted = await streamingEncrypt(key, plaintext);
  const tampered = new Uint8Array(encrypted.ciphertext);
  tampered[tampered.length - 1] ^= 0x01;

  await assert.rejects(
    streamingDecrypt(key, tampered, new Uint8Array(0), {
      segmentSize: encrypted.segmentSize,
    })
  );
});
