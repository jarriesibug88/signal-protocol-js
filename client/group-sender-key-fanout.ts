import { bytesToHex } from '../encoding/hex';

/**
 * Resolve the complete recipient set from an SDK-verified group member list.
 * Map keys are lowercase ACI hex; callers must not pass a UI/Supabase roster
 * that was not derived from this accepted group state.
 */
export function resolveVerifiedGroupMemberUserIds(
  aciBytes: readonly Uint8Array[],
  resolved: ReadonlyMap<string, string>,
  ownUserId: string
): string[] {
  if (!Array.isArray(aciBytes) || aciBytes.length === 0) {
    throw new Error('GROUP_SENDER_KEY_DISTRIBUTION_BLOCKED: Verified group has no members');
  }
  const expected = new Set<string>();
  for (const aci of aciBytes) {
    if (!(aci instanceof Uint8Array) || aci.length !== 16) {
      throw new Error('GROUP_SENDER_KEY_DISTRIBUTION_BLOCKED: Invalid ACI in verified group state');
    }
    expected.add(bytesToHex(aci).toLowerCase());
  }
  if (expected.size !== aciBytes.length || resolved.size !== expected.size) {
    throw new Error('GROUP_SENDER_KEY_DISTRIBUTION_BLOCKED: ACI resolver returned an incomplete or ambiguous mapping');
  }

  const recipients: string[] = [];
  const seenUsers = new Set<string>();
  for (const aciHex of expected) {
    const userId = resolved.get(aciHex);
    if (
      typeof userId !== 'string' ||
      userId.length === 0 ||
      userId.trim() !== userId ||
      userId.length > 128 ||
      /[\\u0000-\\u001f\\u007f]/.test(userId)
    ) {
      throw new Error('GROUP_SENDER_KEY_DISTRIBUTION_BLOCKED: A verified group member has no valid account mapping');
    }
    if (seenUsers.has(userId)) {
      throw new Error('GROUP_SENDER_KEY_DISTRIBUTION_BLOCKED: Multiple ACIs resolve to the same account');
    }
    seenUsers.add(userId);
    if (userId !== ownUserId) recipients.push(userId);
  }
  if (!seenUsers.has(ownUserId)) {
    throw new Error('GROUP_SENDER_KEY_DISTRIBUTION_BLOCKED: The local account is absent from verified group state');
  }
  return recipients;
}

/** Reject if even one verified recipient failed to receive the rotated key. */
export async function distributeToEveryVerifiedMember(
  recipients: readonly string[],
  send: (userId: string) => Promise<unknown>
): Promise<void> {
  const results = await Promise.allSettled(recipients.map((userId) => send(userId)));
  const failed = results.filter((result) => result.status === 'rejected').length;
  if (failed > 0) {
    throw new Error(
      `GROUP_SENDER_KEY_DISTRIBUTION_INCOMPLETE: ${failed} of ${recipients.length} verified recipients did not receive the rotated key`
    );
  }
}
