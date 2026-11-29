# Focalboard AuthN/AuthZ/IDOR leftover hunt — 2026-11-29

- Product AuthZ tree unchanged vs prior leftover hunts (`server/api|app|auth|ws|permissions|mattermostauthlayer` still at baseline `a84bbb65…`; HEAD only has agent report commits)
- Result: **NONE** — no NEW validated MEDIUM/HIGH/CRITICAL AuthZ/IDOR/priv-esc findings with a complete cross-trust attack chain

## Do-not-report (still present)

1. Open-board editor → SchemeAdmin via POST `/boards/{id}/members`
2. File IDOR via global `FileInfo.Path`
3. ChannelID set without channel membership (PATCH `/boards-and-blocks`, POST `/boards`; BAB create / import same class)
4. Team archive export dumps open-board content without ViewBoard

## Surfaces re-traced

Full `/api/v2` route map: `sessionRequired` vs `attachSession(false)`; share `read_token`; members/join; boards/BAB create+patch; blocks/cards/content_blocks; files; sharing; archive import/export; categories; subscriptions; users/teams; templates; onboarding; compliance; statistics; admin unix socket; WS standalone+plugin; mmpermissions synthetic membership; localpermissions ViewTeam-always-true; mention auto-add; CopyAndUpdateCardFiles.

## Near-misses (ruled out / already rejected)

- GetTeamUsersByID skip CanSeeUser/Sanitize: email `json:"-"`; MM list query does not select `roles`; Permissions flags only; below MEDIUM complete-chain bar
- BAB ViewTeam-only create: intentional; guests denied; ChannelID on create/import same as reported #3
- ChangePassword path userID needs oldPassword
- Signup token GET/regenerate: invite UX on standalone
- Last-admin TOCTOU griefing
- Cookie-over-Bearer CSRF blocked by `X-Requested-With`
- `/ping`, `/clientConfig`: no secrets
- Mention auto-add on open boards: intentional product rule
- CreateSubscription self-only; delivery re-checks ViewBoard
- WS CheckOrigin open; AUTH required for team subscribe; block subscribe needs valid read_token for owning board
- Empty share token needs enablePublicSharedBoards + admin footgun; empty query token rejected by `len(readToken) < 1`
- CopyAndUpdateCardFiles `sourceBoardID`: copies via global FileInfo then PatchBlocks on regenerated IDs fails (no readable dest filename)
- Category plant without ViewBoard: sidebar only (SQLi already reported elsewhere)
- Join MinimumRole=admin intentional floor
- handlePatchBlocks ignores URL boardID but auth still per `block.BoardID`
- Open-template ViewTeam read/duplicate intentional
- mmpermissions synthetic editor via ChannelMembers: part of ChannelID finding #3; guests excluded
- Team-admin elevation when already a member: intentional
- LocalOnly false + attachSession(false): 128-bit unguessable board IDs
- Mattermost-User-Id header only when authMode=mattermost
- ChannelID→GetFileReader path escape incomplete (boardID path component)
- ParentID cross-board MoveContentBlock fails contentOrder/ParentID match
- handleGetCard over-restricts to ManageBoardCards (not an IDOR)
- SearchBoardsForUser team URL without team filter: MM layer restricts open boards to caller’s TeamMembers; standalone single-team
- Admin set-password: unix socket only
