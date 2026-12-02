---
created: 2026-12-02T02:31:44Z
branch: codex/runtime-92-session-compat
author: Codex runtime_lane
status: draft
---

# Session request compatibility

`POST /sessions` rejects unknown JSON fields. This is intentional: a misspelled
restriction such as `toolsets` must not create a session with broader tool
access. The request definition is `CreateSessionReq` in `src/sessions.rs`; keep
that struct as the source of truth for accepted fields.

Clients must negotiate support before adding an optional session field. Query
the authenticated `GET /status` endpoint and check the specific capability
advertised under `capabilities`. For example, send `toolSets` only when
`sessionToolSets` reports the required set names, and send `promptSnapshot`
only when `sessionPromptSnapshot` is true. Citrate Core implements this check
for those two fields in `src-tauri/src/hermes.rs`.

A future field needs its own explicit capability and client-side gate before
the client sends it to an older sidecar. If status is unavailable or the
capability is absent, omit that field or refuse the feature; do not retry a
rejected request after stripping security constraints. Tests should cover an
older-status response, a partial capability response, and a sidecar that
rejects the new field. This compatibility rule does not permit unknown fields
on the server.
