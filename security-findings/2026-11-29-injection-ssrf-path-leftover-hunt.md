# Focalboard leftover injection/SSRF/path hunt — 2026-11-29

## Result

**NONE** — no NEW validated MEDIUM/HIGH/CRITICAL complete attack chains in:
SQL injection, command injection, SSRF, path traversal, unsafe deserialization, zip slip, header injection, template injection.

Product commit base: `a84bbb65e32edf972856b329417096ac413518e9` (product files unchanged; HEAD may include prior agent report commits).

## Already reported (excluded; not rediscovered)

1. CRITICAL second-order SQLi — sidebar category reorder (`server/services/store/sqlstore/category.go` CASE WHEN)
2. CRITICAL second-order SQLi — category board reorder via planted URL `boardID` (`category_boards.go`)
3. HIGH template uploads write outside files root via attacker-controlled `teamId` (`server/app/files.go` SaveFile)
4. HIGH authenticated editors LFI via image/attachment `fileId` path traversal (`GetFilePath` Join fallback → export/duplicate)
5. HIGH file content IDOR — auth on URL `boardID`, lookup via global `FileInfo.Path`

## Re-traced sinks

### SQL
- Only raw `When("'"+id+"'")` concat sinks remain the two known category reorder paths
- `undeleteBlockChildren` / `deleteBlockChildren` sprintf uses DB board/block IDs after `NewID`/`GenerateBlockIDs`/`GenerateBoardsAndBlocksIDs`; `modifiedBy` is session user
- `JSON_EXTRACT` / Postgres `properties->?` / LIKE search: concatenated terms bound as `?`
- `data_retention` IN-list from server board IDs only
- Preferences / sharing / subscriptions: parameterized

### Command / SSRF
- `linux/main.go` `xdg-open`/`open`/`rundll32` with local URL; Bound `openInNewBrowser` needs XSS for abuse — not new server RCE
- `webhook.NotifyUpdate` posts only to `config.WebhookUpdate`
- Import CLIs (Nextcloud fetch, Jira) are offline tools

### Path / zip
- Template `teamId` write = known #3 (also via import URL `teamID` when archive board `isTemplate`)
- Multipart `FileName()` uses `filepath.Base`; non-template SaveFile regenerates ID+ext
- Import zip: `filepath.Split` basename; board/block IDs regenerated
- ChannelID → `GetFileReader`/`MoveFile`: relative `../` can leave files-prefix shape, but forced server `boardID` segment + mux-cleaned URL `filename` prevent arbitrary file read
- Absolute path as Join’s later elem: Go Join strips leading `/` into relative under prior segments
- Export zip entry `boardID+"/"+fileId`: zip-slip on client extract is secondary; server LFI content leak is known #4
- `CopyAndUpdateCardFiles(sourceBoardID)` on POST blocks: copies without source ViewBoard, but `PatchBlocks` fails on pre-insert IDs so new names are not returned (near-miss; overlaps #4/#5)

### Deser / template / headers / CI
- `json.Unmarshal` into typed structs / `Fields` map; no server yaml/xml gadget chain
- `index.html` `template.Execute` BaseURL from config `ServerRoot` path only
- Notify templates are fixed server strings; user data is Execute data, not template source
- Content-Disposition: serve path uses `url.PathEscape`; archive filenames server time-based
- GHA: `pull_request` not `pull_request_target`; secrets via `${{ secrets.* }}`

## Near-misses ruled out

1. `undeleteBlockChildren` sprintf — IDs from DB/session after server ID generation
2. JSON path / LIKE term concat — bound placeholders
3. Webhook SSRF — config-only URLs
4. Import zip basename / ID regeneration — no zip slip write; template teamId is known #3
5. mux CleanPath on GET `/files/.../..` — 301, no direct URL traversal
6. Pure `../` fileId — `getFileInfoID` panic (empty Split prefix); use `x/../...` for known #4
7. Absolute `/etc/passwd` as Join last elem — Go strips to relative under team/board
8. ChannelID `../` Join — still needs boardID segment; mux cleans URL filename
9. Export zip-slip entry names — secondary to known #4 LFI
10. `sourceBoardID` CopyCardFiles without ViewBoard — no client-visible new file IDs on POST blocks path
11. blocksEditor raw HTML — requires `featureFlags.newBoardsEditor` (default off)
12. URL property `javascript:` — `target=_blank` `rel=noreferrer`, not in-origin session theft
13. Admin `strings.Contains(password, "")` — unix-local admin socket only; not injection class
14. ParentID client-retain through GenerateBlockIDs — parameterized queries only
15. WS `CheckOrigin: true` — AUTH token still required; cookie not used for WS auth
