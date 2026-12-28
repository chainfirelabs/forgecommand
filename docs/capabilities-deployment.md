# Capability registry: what this deployment can do with attachments, images and skills

`GET /api/v1/capabilities/deployment` answers one question in one place: what can this deployment do with the files, pictures and skills a person brings to a request? The Work page reads it to build the **+ menu** in the message composer, and any signed-in client may read it too.

## The request

It is a read, nothing more. It calls no model, contacts no address, starts no program and writes nothing, so the same deployment gives the same answer to the same reader. It grants nothing: it describes what is possible, and every action is still judged by the controller when it is sent.

## Who may read it

Any signed-in reader except a blocked one (a hub token, the read-only loopback listener and a request with no sign-in are refused). It takes no option: a query string is a `400`. A reader who is not an administrator sees no skill and no tool connection that belongs to a project the reader may not read, exactly like the skills and tools page, and no adapter kind ids (only counts).

## The answer

```json
{
  "schema_version": "1.0",
  "attachments": {
    "available": true,
    "work_messages": {"available": true, "max_file_bytes": 10485760, "max_total_bytes": 26214400, "max_files": 20},
    "attachment_types": {"documents": ["text/plain", "text/markdown", "text/csv", "application/json", "application/pdf", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"],
                         "images": ["image/png", "image/jpeg", "image/webp", "image/gif"]},
    "start_view": {"available": true, "image_types": ["image/png", "image/jpeg", "image/webp", "image/gif"],
                   "document_types": ["text/plain", "text/markdown", "text/csv", "application/json", "application/pdf", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"],
                   "max_file_bytes": 10485760, "max_total_bytes": 26214400, "max_files": 20}
  },
  "parsers": {"available": true, "pdf_text": {"available": true}, "docx": {"available": true}, "plain_text": {"available": true}},
  "image_analysis": {"available": false, "local": {"available": false, "count": 0, "ids": [],
                                                    "reason": "No local model is set up to read pictures. A local model reads them only when its endpoint sets accepts_images, the Fleet's picture check passed for it, and it is on the planner list and qualified (forgecommand jobs show)."},
                     "cloud": "off",
                     "reason": "No local model here can read images, and cloud connections are off. Reading an image in the cloud needs your consent for each request, and an administrator must first turn cloud connections on. Continue without the image, or ask an administrator."},
  "cloud": {"available": true, "state": "off"},
  "adapters": {"available": true, "count": 1, "accepting_images": 0, "offline_capable": 0, "local": 0,
               "kinds": [{"kind": "example-tool", "profile_type": "assistant", "accepts_images": false, "offline_capable": false, "local": false}]},
  "skills": {"available": true, "truncated": false,
             "items": [{"id": "example-skill", "name": "Example skill", "scope": "deployment", "description": "Available to the whole deployment"}]},
  "tool_connections": {"available": true, "configured": 1, "enabled": 1},
  "directory_grants": {"available": false, "roots_configured": 0, "read_only": true, "roots": [],
                       "reason": "No directory can be shared with agents on this installation: the administrator has not allowed any folder for it (directory_grant_roots is empty). Agents can read only the project's own working copy. An administrator can allow a folder on the host with: forgecommand setup setting directory_grant_roots --add <folder>."},
  "writable_folders": {"available": false, "read_only": true, "folders_configured": 0, "folders": [],
                       "reason": "No folder is set aside for people to receive work in: the administrator has not allowed any (writable_folders is empty). Nothing can be written to a person's folder. An administrator can add one on the host with: forgecommand setup setting writable_folders --add <folder> --account <account id>."}
}
```

Every section can say `"available": false` with a `reason` in plain words when its source cannot be read (for example, the stored settings are damaged). The other sections are still answered: one unreadable source never fails the whole read.

## What each field means

| Section | Field | Meaning |
|---|---|---|
| `attachments` | `work_messages` | Whether this reader can attach files and pictures to a message in a project (FC-32.3). `available: true` comes with the limits the controller enforces (the largest file, the largest total for one message, the most files); `available: false` carries a `reason` in plain words (for example the sign-in cannot ask for work). |
| | `attachment_types` | The types accepted: `documents` (text, Markdown, CSV, JSON, PDF and word-processor `.docx` files) and `images` (PNG, JPEG, WebP and GIF). |
| | `start_view` | What the upload on the start view accepts. It is the same upload and the same limits. |
| `parsers` | `pdf_text` | Whether the text of a PDF can be read here. It needs the `pdftotext` program, installed under `/usr`, and the sandbox it runs in (`/usr/bin/bwrap`, `/usr/bin/prlimit`); when either is missing, the `reason` says which, and a PDF is listed by name only. The registry looks for the files and does not start the sandbox, so `available: true` does not show that the system lets the sandbox run. |
| | `docx` | Whether the text of a `.docx` can be read here. It needs `/usr/bin/python3` and the same sandbox (`bwrap`, `prlimit`); when either is missing, the `reason` says so, and a `.docx` is attached and listed by name only. As for PDF, the sandbox is not started. A `.docx` is never opened by the controller itself. |
| | `plain_text` | Always available. |
| `image_analysis` | `available` | True when a local model can read an image, or `cloud` is `available`. |
| | `local` | `available` is true when a usable, qualified, non-cloud route on the **planner list** reads pictures (FC-32.4): a local model whose endpoint sets `accepts_images` (`forgecommand setup endpoint pictures`), whose picture check (the Fleet role `vision`, suite version 4) passed, and that is qualified for the planner job. One helper decides this for the attachment hold, the intent check and this registry, under the air-gapped lock too. `count` is how many such routes there are; `ids` names their endpoints for an administrator or the workstation (a list; every other reader gets an empty list, only the `count`); `reason` says in words why there is none. An allowlisted kind marked `local: true` that takes images (FC-32.3) counts only when a connection of that kind is a usable non-cloud planner route; a flag on a kind that is not a route no longer skips the cloud question. The attachment hold applies the same helper to the request: it is readable locally only when every eligible picture fits the largest `max_pictures` of those routes, otherwise the cloud question is still asked. |
| | `cloud` | One of `locked` (the air-gapped lock is on), `off` (cloud connections are off), `not_configured` (connections are on, but neither list starts with a cloud route), `available` (the first entry of the planner list or of the reviewer list is a cloud route; this does not show that the route takes pictures, and a hosted API connection does not), or `unreadable` (the settings could not be read). |
| | `reason` | A sentence when neither a local nor a cloud reader exists, otherwise `null`. Reading an image in the cloud always needs the person's consent for each request; under the air-gapped lock the only choice is to continue without the image. |
| `cloud` | `state` | The stored settings state: `unreadable`, `locked`, `on` or `off`. |
| `adapters` | `count`, `accepting_images`, `offline_capable`, `local` | How many adapter kinds the allowlist loads (`config/adapters.json`), how many can take pictures as files, how many can run with no network, and how many the allowlist marks `local`. Every reader gets these counts. |
| | `kinds` | The kind ids, each with `accepts_images`, `offline_capable` and `local`, for an administrator or the workstation only. Every other reader gets `null`, so a kind id (which can name a tool) is not shown to them. Never a command, path, host, key or version. |
| `skills` | `items` | The enabled skills the reader may see: `id`, `name`, `scope` (`deployment` or `project:<repository>`) and a short `description` of where it applies. At most 200; `truncated` says when there were more. |
| `tool_connections` | `configured`, `enabled` | How many tool connections exist and how many are enabled, counted over what the reader may see. No name, address or credential is ever sent. |
| `directory_grants` | `available`, `roots_configured`, `read_only` | Whether a work project's owner can allow agents to read a directory (FC-32.2), and how many folders the host allows for it (`directory_grant_roots` in `controller.json`). `read_only` is always true: no read-write grant exists. With no folder, `available` is false and `reason` says why in plain words. |
| | `roots` | The folders themselves, for an administrator or the workstation only; every other reader gets `null`. |
| `writable_folders` | `available`, `read_only`, `folders_configured`, `folders` | The folders the administrator has set aside where a person may later receive an approved result (FC-37.13a; `writable_folders` in `controller.json`, empty by default, set on the host only). An administrator or the workstation sees every entry as `{path, account}` (`account` is the account id, or `null` for the workstation only). Any other reader sees the count and the `{path}` of only the entries that name their own account, so no one learns that another person has a folder. `read_only` is always true. With none to show, `available` is false and `reason` says why in plain words. This list has no effect yet beyond being shown and checked: no step writes to a folder. An unreadable list is `available: false` with a `reason`, never an empty one. |

Directory grants let a step read a folder from the controller's own sandbox on this machine. When the project's owner has also approved the folder for remote use, a step on a managed machine that reports folders reads a read-only copy instead; the copy is removed when the agent ends and the controller records the removal. A step on any other machine, in the pane-based runtime or in an environment preview is refused when its project has a granted directory. See the security model (`docs/security-model/README.md`) and the operations document (`docs/operations/README.md`).

## The + menu on the Work page

The page reads the registry once when a project opens, and again after at most five minutes. The + button in the composer opens a small menu (arrow keys move, Escape closes it and returns focus to the button):

- **Files** and **Images** open the file picker when `attachments.work_messages.available` is true (Files lists the document types, Images the picture types). When it is false they are disabled with `work_messages.reason` as visible text. Images also shows `image_analysis.reason` when no reader of pictures exists (no local route, and cloud reading is off, locked or not set up): the picture can still be attached, and the controller then asks once whether to allow cloud reading for the request or to continue without analysis. See the user guide, "Files and pictures in a project's messages".
- **Skills** lists the enabled skills the reader may see. Choosing one inserts the plain text `Use the skill "<name>".` at the cursor. That is only text in the message: it assigns nothing and approves nothing, and the skill rules and approvals are unchanged. With no skills, the entry is disabled and says "No skills are available to you".
- The + button stays available to a reader who cannot send in the project (for example a viewer), so the reasons for Files and Images can still be read; Skills is then disabled and says "You cannot send messages in this project."
- If the registry cannot be read, every entry is disabled and the menu says "Capabilities could not be read; try again shortly".

## Errors

| Status | When | What to do |
|---|---|---|
| `400` | A query string was sent. | Ask without options. |
| `401` | No sign-in. | Sign in. |
| `403` | A hub token, or a blocked viewer. | Use a signed-in account that is not blocked. |
