# Focalboard AuthN/AuthZ/IDOR leftover hunt — 2026-11-28

- Product commit: `a84bbb65e32edf972856b329417096ac413518e9` (AuthZ surfaces unchanged vs 2026-11-27 leftover hunt; HEAD may include later agent report commits)
- Result: **NONE** — no NEW validated MEDIUM/HIGH/CRITICAL AuthZ/IDOR/priv-esc findings with a complete cross-trust attack chain

## Already reported (skipped)

1. Open-board editors grant SchemeAdmin via POST `/boards/{id}/members` (`server/api/members.go`)
2. File IDOR: auth on URL `boardID`, serve via global `FileInfo.Path` (`server/api/files.go`, `server/app/files.go`)
3. Editors set `ChannelID` without channel membership via PATCH `/boards-and-blocks` / POST `/boards`
4. Team archive export dumps open-board content without ViewBoard (`server/api/archive.go`)

## Already rejected (not re-raised)

- `handleGetTeamUsersByID` skip CanSeeUser (email `json:"-"`)
- POST `/boards-and-blocks` ViewTeam-only create
- ChangePassword path userID (needs oldPassword)
- Signup token GET/regenerate (invite UX)
- last-admin TOCTOU griefing
- cookie-over-Bearer unused
- unauthenticated `/ping` fingerprint
- mention auto-add on open boards
- CreateSubscription self-only
- WS CheckOrigin true but AUTH token required
- empty share token blocked on HTTP

## Route / session map (verified)

| Surface | Session | AuthZ |
|---|---|---|
| Mutations (boards/blocks/members/sharing/archive/categories/cards/…) | `sessionRequired` | Board/team permission checks |
| GET board / blocks / files (+ `/info`) | `attachSession(false)` | Session+ViewBoard **or** valid `read_token` |
| Login/register/hello/ping/clientConfig | None | Standalone / public |
| Admin set-password | Unix socket (`adminRequired`) | Local only |
| Compliance `/admin/*` | Session | `manage_system` + compliance license |
| Statistics | Session | `get_analytics` (plugin) |
| WS `/ws` | Message AUTH / MM user id | Team ViewTeam; block subscribe needs read_token |

## Most interesting near-misses re-verified

### 1. Guest / cross-user directory via POST `/teams/{teamID}/users`
- Call chain: `handleGetTeamUsersByID` → ViewTeam only → `GetUsersList` with no `CanSeeUser` / no `SanitizeProfile`.
- Controls: Email/password/MFA are `json:"-"`; Mattermost query does not select `roles` into `Roles`.
- Incomplete: username/name/`manage_system` flag disclosure only — below MEDIUM complete-chain bar.

### 2. `CopyAndUpdateCardFiles(sourceBoardID)` without source ViewBoard
- Call chain: `handlePostBlocks` → `GenerateBlockIDs` → `CopyAndUpdateCardFiles` → `CopyCardFiles` (no source permission) → `PatchBlocks` on new IDs.
- Blocks: Patch on non-existent IDs fails; dest filenames are unguessable `NewID`s; no client-visible exfil handle.

### 3. PATCH `/boards-and-blocks` ChannelID without `ManageBoardRoles`
- API only requires `ManageBoardProperties` for board patches; ChannelID special-case exists on PATCH `/boards` but not BAB.
- Already covered by reported finding #3 (synthetic editor via `ChannelMembers`).

### 4. Category `boardID` plant without ViewBoard
- `handleUpdateCategoryBoard` → sidebar mapping for caller's categories only.
- Content impact requires already-reported reorder SQLi, not a new AuthZ chain.

### 5. Open-template synthetic viewer vs Join MinimumRole
- `GetMemberForBoard` synthesizes viewer for open templates; `handleJoinBoard` applies MinimumRole (can be editor).
- Treated as intentional open-board join floor (same as rejected MinimumRole=admin case).

## Verdict

Leftover AuthN/AuthZ/IDOR surfaces after excluding the four known AuthZ findings and the rejected list yield **no new complete MEDIUM+ cross-trust attack chains**.
