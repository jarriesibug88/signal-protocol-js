import type { SignalProtocolClient } from '../types/api.js';
import type { GroupId } from '../internal/groups/group-id.js';

/**
 * Compile-only contract: the public client interface must expose both
 * administrator moderation operations with the branded group ID.
 */
export function assertAdminApprovalClientContract(
  client: SignalProtocolClient,
  groupId: GroupId,
  editorAci: Uint8Array,
  targetAci: Uint8Array
): void {
  void client.approveRequestingMember(groupId, editorAci, targetAci);
  void client.rejectRequestingMember(groupId, editorAci, targetAci);
}
