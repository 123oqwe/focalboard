# Focalboard XSS / crypto / logic / API / infra hunt — 2026-11-29

- Repo: `123oqwe/focalboard` at `/agent/repos/focalboard`
- Product commit scanned: `a84bbb65e32edf972856b329417096ac413518e9` (HEAD only adds prior agent NONE / authz reports)
- Run: `bc-7eb00b49-01e9-5dfb-a969-1003c9020d66`
- Scope: webapp XSS sinks (dangerouslySetInnerHTML, href, src, markdown, SVG, postMessage); crypto (JWT/password/token/session cookies); race conditions; default credentials; hardcoded secrets; GitHub Actions; Docker; Electron/desktop (linux/, mac/, win-wpf/); CORS; cookie flags; rate limiting on login/register; open redirect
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
10. HIGH arbitrary file read via client-controlled image/attachment `fileId` path traversal through archive export

## Already rejected (user list + prior hunts; reconfirmed)

- blocksEditor flag default off; URL `javascript://` with `target=_blank` `rel=noreferrer`; favicon SVG; Slowloris; demo compose docker.sock; admin unix socket chmod 0600; bcrypt 10; NewID tokens; CSRF X-Requested-With; SecureCookie unused; Sharing empty HTTP token blocked; Docker image uses server_config without prometheusaddress; GHA pull_request only; CopyAndUpdateCardFiles incomplete

## Surfaces re-traced this run

### XSS / markdown / HTML / tokens
- `Utils.htmlFromMarkdown` still allows `javascript:` / `data:` / `vbscript:` via custom link renderer (`encodeURI` only) — same root as reported HIGH #6; sinks: `comment.tsx`, `markdownEditor.tsx`, blocksEditor text variants
- marked 4.0.12 escapes `"` in titles to `&#34;` before the custom renderer; HTML5 does not treat entity-decoded quotes as attribute terminators — title breakout incomplete
- blocksEditor h1/h2/h3/quote/checkbox call raw `marked()` without `<` escape → script HTML XSS if enabled; gated by `clientConfig.featureFlags.newBoardsEditor` from server config (viper default empty map → falsy)
- URL property `ensureProtocol` preserves custom schemes; `target=_blank` `rel=noreferrer` blocks in-origin session theft (rejected)
- Default marked image renderer still emits `<img src="javascript:...">` — browsers do not execute; same unsafe-href class as #6
- Session token still `focalboardSessionId` in localStorage + Bearer; WS AUTH also accepts query `r` as token fallback for share links
- File serve: UnsafeContentTypes → text/plain; SVG not media → attachment; nosniff + DENY frame; blob URLs only in `<img>`/`<video>`/`<a download>`
- Icons as React text; Label color allowlisted via `Constants.menuColors`; setFavicon SVG data URI in favicon/`<link>` context only
- Mac `NativeApp.settingsBlob` / `postMessage` nativeApp handler: blob is base64 JSON; no script execution sink

### Crypto / sessions / CSRF / secrets
- Passwords: bcrypt cost 10; RegisterRequest min length 8; RegisterUser also runs IsPasswordValid with hardcoded MinimumLength 6
- Session/share tokens: `utils.NewID` (typed prefix + Mattermost zbase32 UUID); no JWT
- CSRF: `X-Requested-With: XMLHttpRequest` required on `/api/v2`; cookie `FOCALBOARDAUTHTOKEN` parsed preferentially but never Set-Cookie’d for browser sessions
- No hardcoded AWS/JWT/private keys in product source; MFA stubbed (`// TODO: MFA verification`)
- `SecureCookie` config unused for Set-Cookie
- Admin `strings.Contains(password, "")` always true — unix-local admin socket only (`chmod 0600`)
- `enableLocalMode: true` in shipped configs; socket not network-exposed
- No login/register rate limiting / lockout — previously rejected alone below bar
- ChangePassword does not invalidate other sessions — requires prior session theft; below MEDIUM standalone
- WS `authenticateListener` Debug-logs full token — requires debug logging + log access

### Sharing / public boards / logic / API
- Sharing: `EnablePublicSharedBoards` default false; HTTP empty `read_token` rejected (`len < 1`); WS empty-token match still footgun if admin enables sharing with empty token
- Import archive regenerates board/block IDs; template+evil teamID duplicates known SaveFile traversal
- `CopyAndUpdateCardFiles(sourceBoardID)`: no source ViewBoard check; incomplete remapping vs known file IDOR
- CreateSubscription: delivery gated by ViewBoard
- Mentions auto-add only on open boards
- ChannelID → GetFileReader Join: forced server boardID + mux-cleaned filename → incomplete; stored fileId→export LFI already #10
- Registration first-user TOCTOU: empty-DB deploy footgun; all users equal
- Open redirect `?r=` uses `history.push`/`replace` (SPA path), not `window.location` for arbitrary URLs

### Infra / desktop / CI
- Prometheus: known MEDIUM on `config.json`/`docker/config.json`/`linux/config.json`; Dockerfile EXPOSE 9092 but image copies `server_config.json` without `prometheusaddress` (viper default empty → metrics off)
- GHA: `pull_request` not `pull_request_target`; checkouts pinned SHAs; RUDDER secrets only in release/dev-release sed (intentional public telemetry write keys)
- Linux desktop: hardcodes `LocalOnly: false` (binds `:port`); single-user forge without token on optional-session GETs; board IDs ~122-bit unguessable; `xdg-open` on `_blank`/markdown hrefs overlaps known XSS class
- Mac/Win: `app-config.json` `localOnly: true`; Mac copies config; Win StartServer reads `./config.json`
- WebView `debug := true` local desktop only; Mac `NSWorkspace.shared.open` for `_blank`
- Webhook POSTs only to `config.WebhookUpdate` (default empty)
- WS `CheckOrigin: true` without ambient cookie auth — CSRF incomplete
- `removeSecurityData` is a noop — config log has no live secrets in default JSON

## Near-misses (incomplete / duplicate / below MEDIUM)

1. Markdown `data:`/`vbscript:` / default `<img src="javascript:">` — same unsafe-href class as reported `javascript:` XSS #6
2. blocksEditor raw marked XSS — feature flag off by default
3. marked title `&#34;` / onmouseover — HTML5 attribute parsing does not break out
4. URL property custom protocols + desktop `xdg-open`/`NSWorkspace.open` — user-gesture link open; not in-origin XSS
5. Linux desktop LAN bind + single-user GET forge — needs ~122-bit board ID; no listing oracle
6. CopyCardFiles unauthorized source copy — no usable client remapping; overlaps file IDOR
7. CreateSubscription without ViewBoard at create — delivery gated
8. ChannelID `../` file path Join — incomplete for GET `/files`; fileId→export LFI already #10
9. WS empty share token — requires enablePublicSharedBoards + admin empty token
10. ChangePassword any userID — requires oldPassword; sessions not revoked on password change — incomplete without prior theft
11. No login/register rate limiting — alone below bar (prior reject)
12. Cookie-over-Bearer precedence — cookie never set by server for sessions
13. First-user registration TOCTOU; SignupToken on GET `/teams`; `/ping` fingerprint; welcome/login `?r=` SPA path; admin unix set-password; demo compose docker.sock/POSTGRES_PASSWORD; bcrypt 10; SecureCookie unused; non-constant-time token compare; SQLite 0644; Slowloris ReadHeaderTimeout; RUDDER GHA sed — rejected set
14. searchBoards `$."+term` / LIKE wildcards — bound parameters, not SQLi
15. WS Debug token logging — needs debug level + log access
16. Mac settingsBlob WKUserScript — base64 alphabet has no `"`; XSS-persistence only
