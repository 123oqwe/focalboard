# HIGH: Arbitrary file read via client-controlled image/attachment fileId path traversal

**Commit:** `a84bbb65e32edf972856b329417096ac413518e9`  
**Severity:** High  
**Component:** `server/app/files.go`, `server/app/export.go`, Mattermost `LocalFileBackend`

## Summary

Authenticated editors can set `Fields.fileId` on image/attachment blocks to a relative path containing `../`. Board archive export (and `CopyCardFiles` during board duplicate) pass that string into `GetFile` → `GetFilePath` → `filepath.Join(teamID, boardID, fileName)`. When no `FileInfo` row exists, the joined path is handed to the local files backend, which does `os.Open(filepath.Join(filespath, path))` with **no containment check**. Enough `../` segments cancel the team/board prefixes and read arbitrary files as the Focalboard process user (e.g. `/etc/passwd`).

This is distinct from the already-reported FileInfo.Path IDOR (cross-board attachment read) and the template `teamId` write traversal.

## Attacker

Any authenticated user who can create cards on a board they can view (board creator/admin/editor). Standalone Personal Server: any registered user on their own board.

## Attack chain

1. Authenticate (standalone: register/login).
2. Create a board (or use an owned board).
3. `POST /api/v2/boards/{boardID}/blocks` with an image (or attachment) block whose `fields.fileId` is a non-panicking traversal payload, e.g.  
   `x/../../../../../../../../../../etc/passwd`  
   (`GenerateBlockIDs` does not rewrite `fileId`; `IsValid` only size-checks Fields JSON.)
4. `GET /api/v2/boards/{boardID}/archive/export` (requires `PermissionViewBoard`).
5. Export calls `extractFilename` → `writeArchiveFile` → `GetFile(teamID, boardID, fileId)`.
6. `GetFilePath` fails FileInfo lookup (expected), then `filepath.Join(teamID, boardID, fileId)` escapes the files root.
7. `LocalFileBackend.Reader` opens the escaped path; file bytes are copied into the zip. Attacker reads `/etc/passwd` (or any other readable path) from the archive entry.

**Alternate retrieval:** `POST /boards/{boardID}/duplicate` → `CopyCardFiles` copies the escaped source into `./files/.../<newId>` via `CopyFile`, then the new attachment can be fetched through the normal files API.

## Why URL GET /files/... is not required

Gorilla mux `CleanPath` 301s `..` / `%2e%2e` / `%2f` in the `{filename}` segment, so direct file GETs cannot deliver this payload. Export and duplicate use the **stored block field**, bypassing the router.

## Payload constraint (getFileInfoID)

Pure `../...` payloads make `strings.Split(filename, ".")[0]` empty, and `getFileInfoID` panics on `[1:]` (DoS-shaped near-miss). Prefixing a non-dot character before the first `/` (e.g. `x/...`) avoids the panic and still escapes after `Join`.

## Evidence

| Step | Location |
|------|----------|
| Client fileId retained | `server/model/blockid.go` (no fileId remap); `server/model/block.go:141-161` |
| Insert blocks API | `server/api/blocks.go:229-305` |
| Export reads fileId | `server/app/export.go:94-99`, `241-254`, `201-223` |
| Join without sanitize | `server/app/files.go:99-113` |
| No path containment | Mattermost `LocalFileBackend.Reader` / `FileExists`: `filepath.Join(directory, path)` then `os.Open`/`Stat` |
| Default filespath | `config.json:11-12` (`./files`) |

## Local proof

Against a temp files root, `filepath.Join(filesRoot, filepath.Join("0", boardID, "x/../../../../../../../../../../etc/passwd"))` resolved to `/etc/passwd` and `os.ReadFile` returned the passwd contents (1069+ bytes). Same Join semantics as `GetFilePath` + `LocalFileBackend`.

## Impact

Arbitrary local file disclosure as the Focalboard OS user (often root in Docker). Secrets in config files, SQLite DB files (`./focalboard.db`), environment-accessible paths, and host files readable by the process UID are in scope.

## Remediation

1. Reject `fileId` values containing `..`, path separators, or failing a strict `[A-Za-z0-9._-]+` allowlist before insert/patch/export.
2. In `GetFilePath` / `GetFileReader` / `SaveFile` / `CopyFile` / `MoveFile`, resolve `filepath.Abs(Join(filespath, path))` and require the result to stay under `filespath`.
3. Harden `getFileInfoID` against short/empty prefixes (return error instead of panic).
