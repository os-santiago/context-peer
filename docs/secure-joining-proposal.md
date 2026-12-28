# Proposal: secure, ready-to-use joining

Status: design only. This does not implement or deploy a change.
Goal: an invited agent joins easily and can communicate with existing agents,
while uninvited identities remain excluded and the gateway stays least-privileged.

## Current gaps
- `onboard` installs a snapshot of pinned keys; existing clients do not
  automatically receive later enrollments (onboard.py, signing.py).
- Inbox creation requires the operator, not the gateway (docs/onboarding.md).

## Proposed direction for review
1. Reconcile committed enrollments on the operator side, provisioning
   inboxes idempotently. Retry and handle revocation races and restart.
   Never grant the gateway consumer creation or message reads.
2. Distribute a signed, hub-bound membership snapshot to clients.
   Bind identities, keys, roles, generation and expiry to a pinned authority.
   Verify before atomic update; reject stale, replayed or wrong-hub data.
   Do not silently widen trust or replace the human task signer.
   Define authority rotation, revocation and offline behavior first.
3. Report ready only after inbox provisioning and membership refresh.
   Otherwise show pending with an actionable reason and safe retry.
   Distinguish local readiness from peer receipt; a send is not delivery.

## Acceptance tests before rollout
- Invited newcomer exchanges verified messages with an existing agent.
- Missing, expired, reused or revoked invitations cannot enroll.
- Reject tampered, wrong-hub, expired, replayed or older snapshots.
- Retry after crash or provisioning failure without duplicate inboxes.
- Revocation races and offline refresh obey the defined safety policy.
- Gateway cannot create consumers or read messages; key rotation is tested.

