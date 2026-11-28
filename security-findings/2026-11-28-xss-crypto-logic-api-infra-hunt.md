# Focalboard XSS / crypto / logic / API / infra hunt — 2026-11-28

- Repo: `123oqwe/focalboard` at `/agent/repos/focalboard`
- Product commit scanned: `a84bbb65e32edf972856b329417096ac413518e9` (HEAD `eccef44f` only adds prior agent NONE reports / reverts)
- Scope: webapp XSS sinks, server crypto/secrets/CSRF/sessions, sharing/public boards/import/onboarding/registration/password/file-copy/board-type, workflows/docker/config/`enableLocalMode`/`enablePublicSharedBoards`
- Result: **NONE** — no NEW validated MEDIUM/HIGH/CRITICAL findings with a complete end-to-end attack chain beyond already-reported / already-rejected items

## Already reported (not re-reported)

1. CRITICAL category-reorder SQLi (`category.go` CASE WHEN client category IDs)
2. HIGH open-board editor grants SchemeAdmin via POST members
3. HIGH file IDOR via global FileInfo.Path
4. MEDIUM default Prometheus `:9092` unauthenticated (`config.json` / `docker/config.json`; production `docker/server_config.json` omits address)
5. HIGH ChannelID via PATCH boards-and-blocks / POST boards
6. HIGH stored XSS via `javascript:` markdown links (`webapp/src/utils.ts`)
7. HIGH template SaveFile teamId path traversal
8. HIGH team archive export without ViewBoard
9. CRITICAL category_boards reorder SQLi via URL boardID plant
10. HIGH arbitrary file read via client-controlled image/attachment `fileId` path traversal through archive export (`GetFilePath` Join + LocalFileBackend; concurrent 2026-11-28 hunt)

## Already rejected (user list + prior hunts; reconfirmed)

- blocksEditor HTML XSS (`newBoardsEditor` feature flag default off / server-config only)
- URL property `javascript://` + `target=_blank` `rel=noreferrer`
- setFavicon SVG data URI (favicon/`<img>` context)
- marked title attribute already escaped before custom renderer
- SVG/XHTML attachment + nosniff + DENY frame
- login/welcome `?r=` history.push/replace
- unauthenticated `/ping` version/DB fingerprint
- SignupToken returned on GET `/teams` (invite UX)
- docker.sock / POSTGRES_PASSWORD demo compose
- gitlab-ci includes external private.yml
- http.Server missing ReadHeaderTimeout (Slowloris)
- Linux LocalOnly false (128-bit board IDs)
- admin set-password unix socket only
- cookie-over-Bearer unused

## Surfaces re-traced this run

### XSS / markdown / HTML / tokens
- `Utils.htmlFromMarkdown` still allows `javascript:` / `data:` / `vbscript:` via custom link renderer (`encodeURI` only) → same root as reported HIGH XSS; sinks: `comment.tsx`, `markdownEditor.tsx`, blocksEditor text variants
- blocksEditor h1/h2/h3/quote/checkbox use raw `marked()` without `<` escape; gated by `clientConfig.featureFlags.newBoardsEditor` from server config (default empty map → falsy)
- Session token still `focalboardSessionId` in localStorage + Bearer (`octoClient.ts`); WS AUTH also accepts query `r` as token fallback (`withWebSockets.tsx`) — for share links `r` is read_token; invalid AUTH closes socket (product quirk, not new theft chain beyond known XSS)
- URL property `ensureProtocol` preserves custom schemes; noreferrer/_blank blocks in-origin session theft
- File serve: UnsafeContentTypes → text/plain; SVG not media → attachment; blob URLs only in `<img>`/`<video>`/`<a download>`
- Icons rendered as React text; Label color as CSS class name (not style injection XSS)

### Crypto / sessions / CSRF / secrets
- Passwords: bcrypt cost 10; RegisterRequest min length 8 (model); RegisterUser also runs IsPasswordValid with hardcoded MinimumLength 6 after IsValid
- Session/share tokens: `utils.NewID` (typed prefix + Mattermost zbase32 UUID)
- CSRF: `X-Requested-With: XMLHttpRequest` required on `/api/v2`; cookie `FOCALBOARDAUTHTOKEN` parsed but never Set-Cookie’d for browser sessions
- No JWT; no hardcoded AWS/JWT/private keys in product source
- MFA stubbed / unused
- `SecureCookie` config unused for Set-Cookie
- Admin `strings.Contains(password, "")` always true — unix-local admin socket only (`chmod 0600`)
- `enableLocalMode: true` in shipped `config.json` and Docker `server_config.json`; socket not network-exposed

### Sharing / public boards / logic / API
- Sharing: `EnablePublicSharedBoards` default false; HTTP empty `read_token` rejected; WS empty-token match still footgun if admin enables sharing with empty token (rejected previously)
- `POST /sharing` accepts client-chosen token (UI uses `createGuid`); feature-flagged
- Import archive regenerates board/block IDs; importer becomes admin; boardMembers filtered to existing users; template+evil teamID duplicates known SaveFile traversal
- `CopyAndUpdateCardFiles(sourceBoardID)`: no source ViewBoard check; FileInfo.Path global read side-effect; PatchBlocks on pre-insert IDs / no client-visible remapped IDs → incomplete vs known file IDOR
- CreateSubscription: no ViewBoard at create time; notifier skips non-members at delivery
- Mentions auto-add only on open boards; private requires membership
- ChangePassword: path userID + oldPassword (no session↔userID bind; still needs victim password)
- Regenerate signup token: any session (invite UX; token already on GET `/teams`)
- Join open board: default editor when MinimumRole empty/editor (feeds known SchemeAdmin add-member issue)
- GET open board metadata: ViewTeam only (discoverable by design); GET blocks still ViewBoard
- ChannelID → GetFileReader/MoveFile Join escape: forced server boardID + mux-cleaned filename → incomplete arbitrary read
- Onboarding: DuplicateBoard welcome template → PatchBoard private

### Infra / desktop / CI
- Prometheus: known MEDIUM on `config.json`/`docker/config.json`; Dockerfile EXPOSE 9092 but image copies `server_config.json` without `prometheusaddress` (viper default empty → metrics off)
- GHA: `pull_request` not `pull_request_target`; checkouts pinned SHAs; RUDDER secrets only in release workflow_dispatch sed
- Linux desktop: LocalOnly false, random port, single-user token; `xdg-open` on `_blank`/markdown hrefs overlaps known XSS class
- WebView `debug := true` local desktop only
- Webhook POSTs only to `config.WebhookUpdate`

## Near-misses (incomplete / duplicate / below MEDIUM)

1. Markdown `data:`/`vbscript:` — same unsafe-href class as reported `javascript:` XSS
2. blocksEditor raw marked XSS — feature flag off by default
3. CopyCardFiles unauthorized source copy — no usable client remapping; overlaps file IDOR
4. CreateSubscription without ViewBoard — delivery gated by ViewBoard
5. ChannelID `../` file path Join — incomplete for GET `/files` (mux CleanPath); the related **stored `fileId` → archive export** LFI is already reported as #10
6. Import template + evil `teamID` — duplicate of known SaveFile HIGH
7. WS empty share token — requires enablePublicSharedBoards + admin empty token
8. ChangePassword any userID — requires oldPassword
9. First-user registration TOCTOU — empty-DB deploy footgun; all users equal; invite token UX already rejected
10. Open-board GET metadata without membership — discoverable open-board design; blocks still gated
11. bcrypt 10 / SecureCookie unused / non-constant-time token compare / SQLite 0644 — below bar
12. `/ping` fingerprint; welcome/`login` `?r=` open-path; cookie-over-Bearer; LocalOnly false; admin unix set-password; demo compose docker.sock — rejected set

## Slack / flagged JSON

No new findings to append. `focalboard---flagged-vulnerabilities.json` not rewritten (9 active unchanged).
