import assert from 'node:assert/strict';
import test from 'node:test';
import {
  distributeToEveryVerifiedMember,
  resolveVerifiedGroupMemberUserIds,
} from '../dist/client/group-sender-key-fanout.js';

const aci = (lastByte) => {
  const value = new Uint8Array(16);
  value[15] = lastByte;
  return value;
};
const hex = (value) => Array.from(value, (byte) => byte.toString(16).padStart(2, '0')).join('');

test('resolves every verified ACI and excludes only the local account', () => {
  const local = aci(1);
  const remote = aci(2);
  const recipients = resolveVerifiedGroupMemberUserIds(
    [local, remote],
    new Map([[hex(local), 'local-user'], [hex(remote), 'remote-user']]),
    'local-user'
  );
  assert.deepEqual(recipients, ['remote-user']);
});

test('fails closed when a verified ACI has no account mapping', () => {
  const local = aci(1);
  const remote = aci(2);
  assert.throws(
    () => resolveVerifiedGroupMemberUserIds(
      [local, remote],
      new Map([[hex(local), 'local-user']]),
      'local-user'
    ),
    /incomplete or ambiguous mapping/
  );
});

test('fails closed on duplicate account mappings', () => {
  const local = aci(1);
  const remote = aci(2);
  assert.throws(
    () => resolveVerifiedGroupMemberUserIds(
      [local, remote],
      new Map([[hex(local), 'same-user'], [hex(remote), 'same-user']]),
      'same-user'
    ),
    /Multiple ACIs resolve to the same account/
  );
});

test('fails closed when local account is absent from accepted group state', () => {
  const remote = aci(2);
  assert.throws(
    () => resolveVerifiedGroupMemberUserIds(
      [remote],
      new Map([[hex(remote), 'other-user']]),
      'local-user'
    ),
    /local account is absent/
  );
});

test('fails closed when any recipient delivery fails after partial success', async () => {
  const delivered = [];
  await assert.rejects(
    distributeToEveryVerifiedMember(['alice', 'bob', 'carol'], async (userId) => {
      if (userId === 'bob') throw new Error('simulated relay failure');
      delivered.push(userId);
    }),
    /1 of 3 verified recipients did not receive/
  );
  assert.deepEqual(delivered.sort(), ['alice', 'carol']);
});

test('completes only after every recipient delivery succeeds', async () => {
  const delivered = [];
  await distributeToEveryVerifiedMember(['alice', 'bob'], async (userId) => {
    delivered.push(userId);
  });
  assert.deepEqual(delivered.sort(), ['alice', 'bob']);
});
