---
created: 2026-12-01T23:34:00Z
branch: codex/runtime-92-known-keys
author: Larry Klosowski
status: active
---

# Sidecar session request compatibility

`POST /sessions` accepts the `CreateSessionReq` fields defined in
[`src/sessions.rs`](src/sessions.rs). It rejects unknown JSON keys. This protects
safety settings such as `toolSets` from being silently ignored when misspelled.

A client must check `GET /status` capabilities before sending a field added by
a newer client. For example, send `toolSets` only when `sessionToolSets` is
advertised, and send `promptSnapshot` only when `sessionPromptSnapshot` is
advertised. If a required capability is absent, the client should stop the
session request and report that the sidecar is too old. Omitting an unknown
safety field and opening a broader session is not a compatible fallback.

The exhaustive wire-key regression is
[`src/host_sets_session_tests.rs`](src/host_sets_session_tests.rs),
`every_known_key_is_accepted`. Adding a field to `CreateSessionReq` requires
updating that test and the client's capability gate together.
