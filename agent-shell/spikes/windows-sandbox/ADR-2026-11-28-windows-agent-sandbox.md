---
created: 2026-11-28
branch: feat/v60-l2-wp11a-windows-spike
author: Larry Klosowski
status: proposed
wp: L2-WP11a
planset: v060
supersedes: none
---

# ADR-2026-11-28: Windows agent sandbox (AppContainer plus Job Object)

## Status

Proposed. Accepted when the owner or the L2 lead signs it off in review. Once accepted this file
is not edited (Rule 3); corrections go in a dated follow-up that links here.

## Context

- On macOS and Linux every sandboxed run already gets an OS sandbox: Seatbelt `(deny default)`
  with no network, and bubblewrap `--unshare-all`. On Windows the runner only has a Job Object,
  which bounds process cleanup and nothing else, so `SandboxMode::Required` refuses every run
  (`agent-shell/src/sandbox.rs`, module docs; lane evidence E-12).
- HIC-3 (sandboxed autonomy) is only offered where Core can enforce the sandbox (L2-WP09).
- The owner answered L2-Q5 with **full parity**: Windows gets HIC-3 and every gate tool natively
  before 0.6.0 ships (`10_OWNER_QUESTIONS.md`, L2-Q5; `08_OWNER_FEEDBACK_2026-11-26.md`, F-28).
  So the question is how, not whether.

What the sandbox must give an agent process (L2-WP09 design, the same on all three systems):
writes only in the session worktree, a scratch HOME and the harness's state folder; no reads of
the member's other files, keychain, wallet vault, node data or Citrate app data; no network
except the egress proxy (L2-WP10); the whole process tree contained and killable. Inside the
worktree, the same protections the macOS and Linux backends enforce (`agent-shell/src/sandbox.rs`):
no hook file other than git's own `*.sample` files can be written in `.git/hooks`, the hooks
folder cannot be removed, moved or replaced by a link (a planted hook would later run outside the
sandbox), and `.env*` files are neither readable nor writable except `.env.example` and
`.env.sample`.

## Options

- **A. AppContainer plus Job Object.** A per-session AppContainer profile with no capabilities
  (no `internetClient`, `internetClientServer` or `privateNetworkClientServer`), the container
  SID granted access only to the session's folders, the process created suspended, put in a Job
  Object with `KILL_ON_JOB_CLOSE`, then resumed.
- **B. Restricted token plus Low integrity.** The member's own token with its mandatory label
  lowered to Low (optionally with restricting SIDs), in the same Job Object.
- **C. WSL2.** Run the agent in a Linux VM and reuse the bubblewrap backend there.

## Method

Spike crate `agent-shell/spikes/windows-sandbox` (workspace member, `publish = false`, linked by
no production crate). A probe binary (`src/bin/wsb-probe.rs`) does one operation per run and
reports through its exit code only: `0` success, otherwise the raw Win32 or Winsock error, or a
probe code for a connect that never completes. Each denial is paired with a **control**: the same
probe, operation and Job Object with the caller's token must succeed first, so a denial comes from
the candidate, not from the machine.

Machine: GitHub-hosted `windows-latest`, image `windows-2025-vs2026` version `20261123.321.1`
(Windows Server 2025), job runs as an elevated administrator.

- Red run (attribute list built, `EXTENDED_STARTUPINFO_PRESENT` missing, so the probe ran with
  the caller's token): the three denial tests failed.
  https://github.com/CitrateNetwork/citrate-agent-runtime/actions/runs/46112954094/job/140880334035
- Green runs (probe inside the AppContainer): all spike tests pass. First green run, and the run
  with the final probe whose log holds every number below:
  https://github.com/CitrateNetwork/citrate-agent-runtime/actions/runs/46113580828/job/140882359755
  https://github.com/CitrateNetwork/citrate-agent-runtime/actions/runs/46117204333/job/140893584002

## Measured results

The table comes from the green runs above. A review round after them tightened the tests
without changing a measured value: the container gets an allowlisted environment instead of the
parent's; the network test drains the loopback control connection, checks that no connection
from the sandbox was queued and that the listener still answers, and counts only `WSAEACCES` as a
public-egress denial (a connectivity failure after the first outside control connected is
reported as inconclusive, never as a denial; if that first control cannot connect, the test fails,
which also never reports a denial); the toolchain test checks the exit code and the output file of each case recorded as
working, with a fresh output per pass (Git stays a labelled diagnostic); the relay's wait is
bounded. The run that checks these is linked in the PR.

| Probe | Control (caller's token) | A: AppContainer, no capabilities | B: Low integrity |
|---|---|---|---|
| Write a file in the granted worktree | 0 | **0** (allowed) | not measured |
| Write a file in a sibling folder | 0 | **5** `ERROR_ACCESS_DENIED` | **5** `ERROR_ACCESS_DENIED` |
| Read a file in a sibling folder | 0 | **5** `ERROR_ACCESS_DENIED` | **0** (allowed) |
| TCP connect to a loopback listener | 0 | **no connection**: the connect times out (5 s) and no connection is queued at the listener (inferred: the SYN is dropped) | **0** (connected) |
| TCP connect to `1.1.1.1:443` | 0 | **10013** `WSAEACCES` (refused at once) | not measured |
| Named pipe with the container SID in its DACL and a Low label | n/a | **0**, ping and pong in 26 to 28 ms | n/a |
| Start a child with `std::process::Command` from inside the container (no inherited stdio) | n/a | **refused**: `failed to open NUL device for child stdin: Access is denied (os error 5)`, with or without pipes | n/a |
| `node -e` writing into the worktree (`C:\Program Files\nodejs`) | 0 | **0** with no extra grant | n/a |
| `python -c` writing into the worktree (hosted tool cache) | 0 | `0xC0000135` `STATUS_DLL_NOT_FOUND` with no grant; **0** after read and execute on its folder | n/a |
| `git init` in the worktree (`C:\Program Files\Git`) | 0 | 128 with no grant, with the folder granted, and with a scratch HOME (see below) | n/a |
| Grant read and execute on a tool folder (inherited ACE propagation) | n/a | 0.9 to 1.3 s (Node), 2.6 to 4.1 s (Python), 3.0 to 4.6 s (Git) over four runs | n/a |

Git diagnosis: Git's own message could not be captured, because the probe could not start any
child from inside the container: the Rust runtime opens the `NUL` device for a child's standard
handles when the parent has none, and a capability-less AppContainer is denied access to `NUL`
(error 5). The probe was itself started with no inherited handles. Git for Windows starts a second
`git.exe` and its runtime also opens `NUL` for missing standard handles, so the same denial is the
likely cause of the 128 exits. That is an inference, not a measurement; L2-WP11b checks it with
real standard handles.

Three findings the measurements forced:

1. **A dropped attribute list fails open.** With `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`
   set but `EXTENDED_STARTUPINFO_PRESENT` missing, `CreateProcessW` succeeds and silently runs the
   child with the caller's full token (the red run). The spike now checks `TokenIsAppContainer` on
   the suspended child and kills it before it runs if the check fails; the backend must do the
   same.
2. **Loopback is dropped, not refused.** A capability-less AppContainer cannot reach a loopback
   TCP proxy without an administrator loopback exemption (`CheckNetIsolation`), and the failure is
   a silent drop. A named pipe works without any exemption.
3. **No `NUL` device inside the container.** A sandboxed program that has no standard handles,
   or that redirects a child's to `NUL`, fails. The backend must give the agent process real
   standard handles (pipes handed over through `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, which the
   runner needs anyway to capture output), and L2-WP11b must check that harnesses which redirect
   their tools to `NUL` still work.

## Decision

Use **option A, AppContainer plus Job Object**, as the Windows backend (L2-WP11b):

1. One AppContainer profile per session, no capabilities. The container SID gets full access on
   the session worktree (less the protections below), the scratch HOME and the harness state folder, and read and execute on
   the toolchain folders it needs. Nothing else is granted by Citrate. That alone does **not**
   prove the member's profile, the wallet vault, node data and Citrate app data are unreadable:
   a normal AppContainer still reads any location whose existing ACL grants `ALL APPLICATION
   PACKAGES` (the Node result above shows this for Program Files), and this spike measured
   denial only for a sibling folder in a temporary directory. Denial of those locations is a
   **requirement L2-WP11b must verify before the backend is enabled**: probe each of them
   (member profile, wallet vault, node data, Citrate app data) under a standard Windows account,
   check their ACLs for broad package grants, and evaluate LPAC (below) where one is found.
   The worktree protections of the macOS and Linux backends are also a **requirement L2-WP11b
   must build and test**, not measured by this spike: deny ACEs for the container SID on writes
   in `.git\hooks` (other than `*.sample`), on deleting, renaming or replacing that folder, and on
   reading or writing the top-level `.env*` files other than `.env.example` and `.env.sample`;
   and the hook and `.env` cases of `agent-shell/tests/sandbox.rs` ported to the Windows e2e.
2. The child is created suspended with the security-capabilities attribute, **verified before it
   is resumed** (fail closed: `TokenIsAppContainer`, and in the backend also that the token's
   AppContainer SID equals the session's, which the spike does not check), put in a Job Object with
   `KILL_ON_JOB_CLOSE`, then resumed. Its environment is scrubbed as the runner already does on
   every system. The spike already never passes the parent's environment into the container: it
   gives an allowlist of start-up variables (system names and folder paths: `SystemRoot`,
   `windir`, `SystemDrive`, `ComSpec`, `PATH`, `PATHEXT`, `OS`, `NUMBER_OF_PROCESSORS`,
   `PROCESSOR_ARCHITECTURE` and the profile and program folders, which an AppContainer launch
   needs: without them `CreateProcessW` fails with `ERROR_ENVVAR_NOT_FOUND`, 203) plus explicit
   overrides, checked with a sentinel variable with and without overrides. The child also gets
   real standard handles (finding 3). If profile creation, granting or verification fails,
   detection reports the backend unavailable with the reason and `SandboxMode::Required` keeps
   refusing (today's behavior).
3. The egress proxy channel on Windows is a **named pipe**, not loopback TCP: created with
   `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS`, a DACL naming the container
   SID and a Low mandatory label. The DACL also admits the member's own other processes, so the
   relay must check the per-session token on every connection (L2-WP10
   `token_bound_to_session`). An in-container forwarder (or `HTTPS_PROXY` support for pipes in the
   harness) turns it into the proxy the tools expect; that is L2-WP10 and L2-WP11b work.

## Why not B or C

- **B is not a sandbox.** Measured: a Low-integrity process still reads the member's files and
  still has the network. It only stops writes to Medium objects (no write-up). It fails two of the
  three requirements.
- **C is not measurable here and does not meet the requirement as stated.** Hosted runners do not
  offer nested virtualization, so WSL2 could not be measured. It needs the Virtual Machine
  Platform feature (administrator install, a reboot), a Linux distribution per member, and the
  Linux side sees the member's Windows drives through `/mnt/c` unless that is reconfigured. It
  would also make "Windows parity" mean "Linux in a VM", which is not the owner's answer to L2-Q5.
  It stays a possible fallback for single tools with no Windows build (Aderyn, L2-WP11c), decided
  there.

## Consequences and work handed on

- **L2-WP11b** implements `agent-shell/src/sandbox_windows.rs` per the decision, with the WP09 and
  WP10 cases on the Windows runner. It must also:
  - revoke the container SID's ACEs when a session ends (deleting the profile does not remove
    them) and decide how grants on large worktrees are applied, since inherited-ACE propagation
    took seconds on tool folders;
  - grant toolchain folders once at install time (component store) instead of per session, and
    never change ACLs on folders Citrate does not own; the spike's opt-in measurement
    (`CITRATE_WSB_MEASURE=1`) changes ACLs on the runner's tool folders and is for throwaway
    machines only;
  - evaluate a Less Privileged AppContainer (`PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY`)
    as hardening: a normal AppContainer can read every folder that grants `ALL APPLICATION
    PACKAGES` (Program Files, Windows), which is why Node ran with no extra grant;
  - prove Git works inside the container once it has real standard handles and a scratch HOME
    (see the Git diagnosis above).
- **L2-WP10** uses a named pipe on Windows as its proxy channel, as above.
- **L2-WP11c** measures Foundry (`forge.exe`, `anvil.exe`) and the gate tools inside the
  container once they come from the component store; they are not installed on hosted runners.

## Not verified by this spike

- Windows 11 client editions and a **standard (non-administrator) member account**: the runner is
  Windows Server 2025 with an elevated administrator. `CreateAppContainerProfile` is documented to
  work for standard users; L2-WP11b proves it on its e2e.
- Foundry, Medusa, Slither and Aderyn inside the container (not on the runner; L2-WP11c).
- Interaction with Defender or third-party antivirus scanning sandboxed writes.
- Whether every harness (Codex, Claude Code and the rest of F-2) starts inside the container; that
  is L2-WP08 plus L2-WP11b.

## Privacy of results

The spike found no way out of the AppContainer, so its results are public. The fail-open launch in
finding 1 is a property of the Windows API, not a bypass of shipped code: no production crate uses
this spike.
