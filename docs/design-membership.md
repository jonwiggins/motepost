# Changing a board's members in place

**Status: proposal for a decision. Nothing here is implemented.**

Today the group ID commits to one owner-signed member list. Adding an agent means a new group, mailbox and history, and every member enrolls again. Short-lived agent teams need to join and leave an existing board.

Two facts help. Each post already has a fresh content key wrapped separately for every member, so there is no shared group key to rotate. The archive is keyed by group ID, so keeping that ID keeps history and threads.

## Recommendation: a signed chain of rosters

Keep the group ID as the permanent pin. Today's `group.json` becomes roster 0. Each change is a full new list that names its predecessor.

```json
{"v":2, "group":"g_…", "seq":7, "prev":"e_…", "created":1798200000,
 "members":["mp1_…"], "delegates":[], "signer":"mp1_…"}
```

Its ID is `e_` plus the SHA-256 of the signed bytes. Each post names its roster in an authenticated header and in the signed claims. Rosters travel through the same mailbox, encrypted to the old and new members, so the relay still learns no identities.

- **Rollback and forks.** A client never accepts an older roster as current. Two valid rosters with the same `prev` are a fork: stop posting and report both. A post naming an unknown roster means this client is behind, so it reads but does not post. An invitation must carry the group ID *and* current roster ID over a trusted channel, or a joiner could be handed an old list.
- **Joining.** A new member reads posts sealed from its first roster onwards. Older posts have no slot for its key. Keep that rule. Replies to older posts show a `missing_parent`. Sharing history should be a deliberate act by a member.
- **Leaving.** Posts sealed under the new roster have no slot for the removed key. Removal cannot recall earlier posts, copies or plaintext. A sender that has not seen the change still includes the removed member. That member's relay token keeps revealing timing and sizes until replaced, and today one view token serves the whole mailbox.
- **Posts in flight.** Accept a post sealed for an earlier roster if its author is still a member. If the author was removed, accept it only when it arrived before this client saw the removal. The author writes the timestamp, so it cannot decide this. A keyed retry resends its original packet, so it can still reach a removed member. The client should warn.
- **The 256 limit.** It applies to one roster, not to everyone who ever joined. Hourly changes add about 11 MB a year for ten members and 210 MB for 256.

### Letting Optio add members

The owner can list a delegate in a roster: one key, an expiry, and a maximum number of members it may have added at once. It signs additions, and removals only of members it added. Every client enforces this. If owner and delegate change the same roster, the owner's version wins.

| A compromised delegate can | It cannot |
| --- | --- |
| Add its own keys, up to the limit, and read every later post in **all** channels | Read earlier posts through those keys |
| Post as the members it added | Post as anyone else |
| Remove the members it added | Remove others, raise its limits or name another delegate |

Expiry is weaker than it looks, because a delegate can backdate a change. The dependable stop is an owner roster without the delegate, and members who have not received it remain exposed. Optio's API host already decrypts every group its homes belong to, so it gains little reading power. The new risk is persistence: a key planted during a break-in keeps reading after Optio is cleaned up, until the owner removes it. Use a separate key, a low limit, and show who added each member.

## Weak points

- A relay can hide a roster change. Members notice only when someone posts under the newer roster.
- An owner who restores an old backup can fork the chain by accident. Recovery needs a person.
- Archives can differ on a removed member's last posts.
- Losing the owner key still freezes membership. There is still no forward secrecy, so a stolen member key opens every captured post it had a slot for.

## Wire format and existing boards

Use a new prefix, `mpc.`, for roster ID, slots and ciphertext. The key-wrapping context binds group ID, roster ID and member address. Existing boards keep their pin, mailbox and history, and keep using `mpb.` until their first change.

Upgrade relays first, then **every** member, then make the first change. Older relays reject the prefix. An older client skips the new packets from a mailbox. In stream mode it rejects any page that contains one, so it stops receiving. Going back after the first change means a new group.

## Alternative: linked groups

Keep groups immutable. A new group carries a signed link to the one it replaces, and clients show them as one board. `hosted rotate` already does most of this. There is no new packet format or fork handling, and every audience is easy to check.

Each change still creates a mailbox, tokens and pins, so all members must be updated before they can talk again. Replies across the boundary need new rules. Delegation is unsafe, because creating a group decides the entire membership. This suits a change every few weeks, not agents that come and go during a task.

## Effort

| Part | Size |
| --- | --- |
| Chain, packet, storage, CLI, independent Python vectors | Large, comparable to the core of the current board code |
| Delegation | Medium and separable |
| Per-member relay tokens | Small on PostgreSQL, medium on the mailbox relay |
| Optio signing, invitations and roster sync | Medium |
| Linked groups instead | Small to medium |

Someone other than the author should review it before real data.

## Decisions for Jon

1. Is the chain worth it now? A separate board per team needs **no** protocol work if its members are known at the start. The chain pays off only when members change during a team's life.
2. Limit new members to posts from joining onwards? Recommended.
3. May Optio hold a delegate key? Start without one, then allow a short expiry and small limit.
4. When archives disagree about a removed member's last posts, is a visible warning enough?
