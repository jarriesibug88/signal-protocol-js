import assert from 'node:assert/strict';
import test from 'node:test';
import { createSignalProtocolClient } from '../dist/client/compose.js';
import { inMemoryStore } from '../dist/local/store/memory/index.js';

class InMemoryRelay {
  constructor() {
    this.devices = new Map();
    this.identities = new Map();
    this.prekeys = new Map();
    this.subscribers = new Map();
    this.mailboxes = new Map();
    this.sentEnvelopes = [];
    this.relayConnectionState = 'stopped';
    this.connectionListeners = new Set();
  }

  key(userId, deviceId) {
    return `${userId}:${deviceId}`;
  }

  async registerDevice(userId, registration = {}) {
    const current = this.devices.get(userId) || [];
    const deviceId = registration.deviceId ?? (current.length ? Math.max(...current.map((x) => x.deviceId)) + 1 : 1);
    if (!current.some((x) => x.deviceId === deviceId)) {
      current.push({
        deviceId,
        encryptedDeviceName: registration.encryptedDeviceName,
        deviceType: registration.deviceType || 'mobile',
        registered: true,
        linked: deviceId !== 1,
        enabled: true,
      });
      this.devices.set(userId, current);
    }
    return deviceId;
  }

  async getDevices(userId) {
    return (this.devices.get(userId) || []).filter((device) => device.enabled);
  }

  async provisionIdentityKey(request) {
    const key = this.key(request.userId, request.deviceId);
    const existing = this.identities.get(request.userId);
    if (existing && JSON.stringify(existing.identity) !== JSON.stringify(request.identity)) {
      throw new Error('identity mismatch');
    }
    this.identities.set(request.userId, {
      identity: request.identity,
      registrationId: request.registrationId,
    });
    this.ensurePrekeys(key);
  }

  async rotateIdentityKey(request) {
    this.identities.set(request.userId, {
      identity: request.identity,
      registrationId: request.registrationId,
    });
  }

  async getIdentityKey(userId) {
    return this.identities.get(userId)?.identity || null;
  }

  ensurePrekeys(key) {
    if (!this.prekeys.has(key)) {
      this.prekeys.set(key, {
        ecPreKey: [],
        ecSignedPreKey: null,
        kemOneTimePreKey: [],
        kemLastResortPreKey: null,
      });
    }
    return this.prekeys.get(key);
  }

  async uploadPreKeys(userId, deviceId, uploads) {
    const keys = this.ensurePrekeys(this.key(userId, deviceId));
    for (const upload of uploads) {
      const record = {
        keyId: upload.keyId,
        publicKey: upload.publicKey,
        signature: upload.signature,
      };
      if (upload.type === 'ecPreKey') keys.ecPreKey.push(record);
      else if (upload.type === 'ecSignedPreKey') keys.ecSignedPreKey = record;
      else if (upload.type === 'kemOneTimePreKey') keys.kemOneTimePreKey.push(record);
      else if (upload.type === 'kemLastResortPreKey') keys.kemLastResortPreKey = record;
    }
  }

  metadata(record) {
    if (!record) return null;
    const now = Date.now();
    return {
      keyId: record.keyId,
      createdAt: now,
      expiresAt: now + 7 * 24 * 60 * 60 * 1000,
      publicKey: record.publicKey,
    };
  }

  async getPreKeyInventory(userId, deviceId) {
    const keys = this.ensurePrekeys(this.key(userId, deviceId));
    return {
      ecSignedPreKey: this.metadata(keys.ecSignedPreKey),
      kemLastResortPreKey: this.metadata(keys.kemLastResortPreKey),
      ecOneTimePreKeyCount: keys.ecPreKey.length,
      kemOneTimePreKeyCount: keys.kemOneTimePreKey.length,
    };
  }

  async getEcSignedPreKeyMetadata(userId, deviceId) {
    return this.metadata(this.ensurePrekeys(this.key(userId, deviceId)).ecSignedPreKey);
  }

  async getKemLastResortPreKeyMetadata(userId, deviceId) {
    return this.metadata(this.ensurePrekeys(this.key(userId, deviceId)).kemLastResortPreKey);
  }

  async getPreKeyCount(userId, deviceId, type) {
    const keys = this.ensurePrekeys(this.key(userId, deviceId));
    return type === 'ec' ? keys.ecPreKey.length : keys.kemOneTimePreKey.length;
  }

  async clearStaleKemPreKeys(userId, deviceId) {
    const keys = this.ensurePrekeys(this.key(userId, deviceId));
    const cleared = keys.kemOneTimePreKey.length;
    keys.kemOneTimePreKey = [];
    return { cleared };
  }

  async publishPlannedPreKeys(userId, deviceId, plan) {
    const inventory = await this.getPreKeyInventory(userId, deviceId);
    const uploads = await plan(inventory);
    if (uploads?.length) await this.uploadPreKeys(userId, deviceId, uploads);
  }

  async fetchPreKeyBundle(userId, deviceId) {
    const identity = this.identities.get(userId);
    const device = (this.devices.get(userId) || []).find((entry) => entry.deviceId === deviceId);
    if (!identity || !device) return null;
    const keys = this.ensurePrekeys(this.key(userId, deviceId));
    if (!keys.ecSignedPreKey || !keys.kemLastResortPreKey) return null;
    const ecOneTimePreKey = keys.ecPreKey.shift() || null;
    const kemOneTimePreKey = keys.kemOneTimePreKey.shift() || null;
    return {
      registrationId: identity.registrationId,
      deviceId,
      identity: identity.identity,
      ecSignedPreKey: keys.ecSignedPreKey,
      ecOneTimePreKey,
      ...(kemOneTimePreKey
        ? { kemOneTimePreKey }
        : { kemLastResortPreKey: keys.kemLastResortPreKey }),
    };
  }

  async getActiveDevices(userId) {
    return (this.devices.get(userId) || [])
      .filter((device) => device.enabled && device.registered)
      .map((device) => ({ userId, deviceId: device.deviceId }));
  }

  async send(envelope) {
    const messageId = envelope.id || `mem-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    const stored = { ...envelope, id: messageId, serverTimestamp: Date.now() };
    this.sentEnvelopes.push(stored);
    const key = this.key(envelope.targetUserId, envelope.targetDeviceId);
    console.log('[test-relay] send', {
      key,
      senderUserId: envelope.senderUserId,
      senderDeviceId: envelope.senderDeviceId,
      messageType: envelope.messageType,
      ciphertextLength: envelope.ciphertext?.byteLength,
    });
    const mailbox = this.mailboxes.get(key) || [];
    mailbox.push(stored);
    this.mailboxes.set(key, mailbox);

    const subscriber = this.subscribers.get(key);
    if (subscriber) {
      await subscriber(stored);
      console.log('[test-relay] envelope handler settled', key);
    } else {
      console.log('[test-relay] queued offline envelope', key);
    }

    return {
      messageId,
      serverTimestamp: stored.serverTimestamp,
      deviceSetChecked: true,
      needsSync: false,
    };
  }

  setConnectionState(state) {
    this.relayConnectionState = state;
    for (const listener of this.connectionListeners) listener(state);
  }

  subscribe(userId, deviceId, onEnvelope) {
    const key = this.key(userId, deviceId);
    this.subscribers.set(key, onEnvelope);
    console.log('[test-relay] subscribe', key);
    this.setConnectionState('connected');
    const mailbox = this.mailboxes.get(key) || [];
    console.log('[test-relay] replay mailbox', key, mailbox.length);
    void (async () => {
      for (const envelope of [...mailbox]) {
        try {
          await onEnvelope(envelope);
          console.log('[test-relay] replay handler settled', key);
        } catch (error) {
          console.error('[test-relay] replay handler failed', key, error?.message || error);
          throw error;
        }
      }
    })();
    return () => {
      if (this.subscribers.get(key) === onEnvelope) this.subscribers.delete(key);
      if (this.subscribers.size === 0) this.setConnectionState('stopped');
    };
  }

  async markDelivered(envelopeId) {
    for (const [key, mailbox] of this.mailboxes.entries()) {
      this.mailboxes.set(key, mailbox.filter((envelope) => envelope.id !== envelopeId));
    }
  }

  subscribeRelayConnectionState(listener) {
    this.connectionListeners.add(listener);
    return () => this.connectionListeners.delete(listener);
  }

  async removeDevice(userId, deviceId) {
    this.devices.set(
      userId,
      (this.devices.get(userId) || []).filter((device) => device.deviceId !== deviceId)
    );
    this.prekeys.delete(this.key(userId, deviceId));
  }
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function waitFor(promise) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('Timed out waiting for decrypted message')), 10000);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

test('direct encrypted receive and offline mailbox delivery round-trip', async () => {
  const relay = new InMemoryRelay();
  const aliceDeviceId = await relay.registerDevice('alice', {
    deviceId: 1,
    deviceType: 'mobile',
    encryptedDeviceName: new ArrayBuffer(0),
  });
  const bobDeviceId = await relay.registerDevice('bob', {
    deviceId: 1,
    deviceType: 'mobile',
    encryptedDeviceName: new ArrayBuffer(0),
  });

  const onlineMessage = deferred();
  const alice = await createSignalProtocolClient({
    identity: { userId: 'alice', deviceId: aliceDeviceId },
    adapters: { storage: inMemoryStore(), relay },
  });
  const bob = await createSignalProtocolClient({
    identity: { userId: 'bob', deviceId: bobDeviceId },
    adapters: { storage: inMemoryStore(), relay },
  });
  bob.registerHook('onMessageDecrypted', async (event) => {
    onlineMessage.resolve(event);
  });

  await alice.syncToServer();
  await bob.syncToServer();
  await bob.startRelaySubscription();
  assert.ok(relay.subscribers.has(relay.key('bob', bobDeviceId)));
  await alice.send('bob', 'hello over encrypted relay');
  assert.equal(relay.sentEnvelopes.length, 1);
  assert.equal((relay.mailboxes.get(relay.key('bob', bobDeviceId)) || []).length, 0);
  const first = await waitFor(onlineMessage.promise);
  assert.equal(first.content, 'hello over encrypted relay');
  assert.equal(first.senderId, 'alice');

  await bob.stopRelaySubscription();
  const offlineMessage = deferred();
  bob.registerHook('onMessageDecrypted', async (event) => {
    if (event.content === 'delivered after reconnect') offlineMessage.resolve(event);
  });
  await alice.send('bob', 'delivered after reconnect');
  assert.equal(
    (relay.mailboxes.get(relay.key('bob', bobDeviceId)) || []).length,
    1
  );

  await bob.startRelaySubscription();
  const second = await waitFor(offlineMessage.promise);
  assert.equal(second.content, 'delivered after reconnect');
  assert.equal((relay.mailboxes.get(relay.key('bob', bobDeviceId)) || []).length, 0);

  await bob.stopRelaySubscription();
  await alice.stopRelaySubscription();
});
