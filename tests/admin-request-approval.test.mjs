import test from 'node:test';
import assert from 'node:assert/strict';

import { GroupManager } from '../dist/internal/groups/manager.js';
import { createGroupId } from '../dist/internal/groups/group-id.js';
import {
  AccessRequired,
  EnabledState,
  MemberRole,
} from '../dist/internal/groups/types.js';

const groupId = createGroupId('admin-approval-unit-test');
const adminAci = new Uint8Array(16).fill(0x11);
const requesterAci = new Uint8Array(16).fill(0x22);
const nonAdminAci = new Uint8Array(16).fill(0x33);

function makeState({
  role = MemberRole.ADMINISTRATOR,
  requests = [{ aciBytes: requesterAci, profileKey: new Uint8Array(32), timestamp: 1 }],
} = {}) {
  return {
    title: 'Test group',
    avatar: '',
    disappearingMessagesTimer: { duration: 0 },
    accessControl: {
      attributes: AccessRequired.MEMBER,
      members: AccessRequired.MEMBER,
      addFromInviteLink: AccessRequired.UNSATISFIABLE,
      memberLabel: AccessRequired.ADMINISTRATOR,
    },
    revision: 7,
    members: [{ aciBytes: adminAci, role }],
    pendingMembers: [],
    requestingMembers: requests,
    inviteLinkPassword: new Uint8Array(),
    description: '',
    isAnnouncementGroup: EnabledState.DISABLED,
    bannedMembers: [],
    terminated: false,
  };
}

function makeManager(state) {
  const manager = Object.create(GroupManager.prototype);
  const submissions = [];
  manager.getGroupState = async () => state;
  manager.submitChange = async (...args) => {
    submissions.push(args);
  };
  return { manager, submissions };
}

test('admin approval submits a promotion at the next revision', async () => {
  const state = makeState();
  const { manager, submissions } = makeManager(state);

  await manager.approveRequestingMember(groupId, adminAci, requesterAci);

  assert.equal(submissions.length, 1);
  const [rawGroupId, submittedState, change] = submissions[0];
  assert.equal(rawGroupId, 'admin-approval-unit-test');
  assert.equal(submittedState, state);
  assert.equal(change.revision, state.revision + 1);
  assert.equal(change.promoteRequestingMembers.length, 1);
  assert.deepEqual(change.promoteRequestingMembers[0].aciBytes, requesterAci);
  assert.equal(change.promoteRequestingMembers[0].role, MemberRole.DEFAULT);
  assert.equal(change.deleteRequestingMembers.length, 0);
});

test('admin rejection submits deletion at the next revision', async () => {
  const state = makeState();
  const { manager, submissions } = makeManager(state);

  await manager.rejectRequestingMember(groupId, adminAci, requesterAci);

  assert.equal(submissions.length, 1);
  const change = submissions[0][2];
  assert.equal(change.revision, state.revision + 1);
  assert.equal(change.deleteRequestingMembers.length, 1);
  assert.deepEqual(change.deleteRequestingMembers[0], requesterAci);
  assert.equal(change.promoteRequestingMembers.length, 0);
});

test('non-admin cannot approve or reject a request', async () => {
  const state = makeState({ role: MemberRole.DEFAULT });
  const { manager, submissions } = makeManager(state);

  await assert.rejects(
    manager.approveRequestingMember(groupId, adminAci, requesterAci),
    /UNAUTHORIZED/
  );
  await assert.rejects(
    manager.rejectRequestingMember(groupId, adminAci, requesterAci),
    /UNAUTHORIZED/
  );
  assert.equal(submissions.length, 0);
});

test('approval and rejection reject unknown requests', async () => {
  const state = makeState({ requests: [] });
  const { manager, submissions } = makeManager(state);

  await assert.rejects(
    manager.approveRequestingMember(groupId, adminAci, requesterAci),
    /REQUEST_NOT_FOUND/
  );
  await assert.rejects(
    manager.rejectRequestingMember(groupId, adminAci, requesterAci),
    /REQUEST_NOT_FOUND/
  );
  assert.equal(submissions.length, 0);
});

test('approval and rejection reject malformed requester ACIs', async () => {
  const state = makeState();
  const { manager, submissions } = makeManager(state);
  const malformedAci = new Uint8Array(15);

  await assert.rejects(
    manager.approveRequestingMember(groupId, adminAci, malformedAci),
    /INVALID_ACI/
  );
  await assert.rejects(
    manager.rejectRequestingMember(groupId, adminAci, malformedAci),
    /INVALID_ACI/
  );
  assert.equal(submissions.length, 0);
});

test('quarantined requests cannot be approved or rejected', async () => {
  const state = makeState({
    requests: [{
      aciBytes: requesterAci,
      profileKey: new Uint8Array(32),
      timestamp: 1,
      quarantined: true,
    }],
  });
  const { manager, submissions } = makeManager(state);

  await assert.rejects(
    manager.approveRequestingMember(groupId, adminAci, requesterAci),
    /REQUEST_UNAVAILABLE/
  );
  await assert.rejects(
    manager.rejectRequestingMember(groupId, adminAci, requesterAci),
    /REQUEST_UNAVAILABLE/
  );
  assert.equal(submissions.length, 0);
});

test('a requester cannot use the public rejection operation to self-withdraw', async () => {
  const state = makeState({
    role: MemberRole.DEFAULT,
    requests: [{ aciBytes: nonAdminAci, profileKey: new Uint8Array(32), timestamp: 1 }],
  });
  state.members.push({ aciBytes: nonAdminAci, role: MemberRole.DEFAULT });
  const { manager, submissions } = makeManager(state);

  await assert.rejects(
    manager.rejectRequestingMember(groupId, nonAdminAci, nonAdminAci),
    /UNAUTHORIZED/
  );
  assert.equal(submissions.length, 0);
});
