//! CIT-AGENT-9c-shell-wire-prep — `CapsuleDispatch` helper.
//!
//! Encapsulates the production wire-up for a fleet of capsules:
//! load capsule archives from a directory at startup, build their
//! per-capsule linkers eagerly, and expose a single `call_raw`
//! method that invokes a named export on a named capsule.
//!
//! The defense_prime-shell consumes this through a per-tool adapter that
//! translates the chat tool's JSON args into the capsule's WIT
//! types + formats the returned `Val` into a chat-displayable
//! string. Adapter code stays in the consumer crate — this struct
//! is the library boundary.

use crate::capsule::dispatcher::{ApprovalGate, EthCallDispatcher, EthSendDispatcher};
use crate::capsule::manifest::Manifest;
use crate::capsule::wasm::EngineFactory;
use crate::capsule::allowlist::FleetAllowlist;
use crate::capsule::sandbox::{SandboxPlan, SandboxProvider};
use crate::capsule::tiers::PublicKeyRegistry;
use crate::capsule::{archive, bundled_key, Capsule};
use crate::error::AgentError;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Interval between `engine.increment_epoch()` advances. With the per-call
/// `set_epoch_deadline(600)` armed in `call_raw`, this gives a ~30 s
/// wall-clock compute budget per capsule call (600 × 50 ms).
const EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(50);

/// RM-E.2 / AGENT_RUNTIME-002: the background epoch ticker.
///
/// `EngineFactory::build` enables `Config::epoch_interruption(true)` and
/// `call_raw` arms `set_epoch_deadline(600)`, but that deadline is INERT
/// unless something advances the engine's epoch counter — otherwise a
/// capsule that enters `(loop (br 0))` runs forever on the worker thread
/// (fuel is disabled), a persistent DoS. This ticker advances the counter
/// on a fixed interval for the lifetime of the owning `CapsuleDispatch`,
/// so the armed deadline actually traps. Stops cleanly on `Drop`.
struct EpochTicker {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl EpochTicker {
    fn spawn(engine: &wasmtime::Engine) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_for_thread = Arc::clone(&stop);
        // `Engine` is `Arc`-backed and `Send + Sync`; the clone shares the
        // same epoch counter the call path observes.
        let engine = engine.clone();
        let handle = std::thread::Builder::new()
            .name("capsule-epoch-ticker".to_string())
            .spawn(move || {
                while !stop_for_thread.load(Ordering::Relaxed) {
                    std::thread::sleep(EPOCH_TICK_INTERVAL);
                    engine.increment_epoch();
                }
            })
            .ok();
        if handle.is_none() {
            // Fail loud (not closed-but-silent): if the OS refuses the
            // thread, the compute-DoS bound is NOT in effect. Operators
            // must see this rather than discover an inert deadline later.
            eprintln!(
                "[citrate-agent-core] WARNING: failed to spawn capsule epoch ticker; \
                 per-call compute-time bound (AGENT_RUNTIME-002) is INACTIVE"
            );
        }
        Self { stop, handle }
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            // Joins within one tick interval; bounded and cheap.
            let _ = handle.join();
        }
    }
}

// prior-001 (SECREM-02): the former `capsule_body_verified` / `is_placeholder_
// content_hash` helpers were REMOVED. They recomputed a content_hash over a body
// whose inputs (wasm + the declared hash) are fully controlled by whoever wrote
// the loose dir, so they could never authorize execution — keeping them invited
// the integrity-downgrade reading the audit flagged. Loose-dir capsules are now
// unconditionally `unverified` and only the signed `.cps` path can run.

/// Pre-loaded fleet of capsules sharing one engine + one set of
/// production dispatchers + one approval gate. Build once at
/// startup; call `call_raw(name, ...)` per tool invocation.
pub struct CapsuleDispatch {
    engine: wasmtime::Engine,
    capsules: HashMap<String, Capsule>,
    /// Names of loose-dir capsules that FAILED integrity verification at load
    /// (placeholder or mismatched content_hash, and no signed `.cps`). `call_raw`
    /// refuses to instantiate these — fail-closed, with no override (CIT-AGENT-3e).
    unverified: HashSet<String>,
    /// PBA-L6b-015: signed capsules the fleet allowlist refused (unknown name,
    /// version below the floor, or an unpinned build), with the reason. Never
    /// instantiated.
    refused: HashMap<String, String>,
    eth_call_dispatcher: Option<Arc<dyn EthCallDispatcher>>,
    eth_send_dispatcher: Option<Arc<dyn EthSendDispatcher>>,
    approval_gate: Option<Arc<dyn ApprovalGate>>,
    /// HUP-S2.5: supplies each call's filesystem mounts and socket policy.
    /// `None` = no preopens at all (the manifest's socket allowlist still
    /// applies).
    sandbox: Option<Arc<dyn SandboxProvider>>,
    // RM-E.2 / AGENT_RUNTIME-002: keeps the epoch ticker alive for the
    // dispatch's lifetime so the per-call `set_epoch_deadline` traps
    // runaway capsules. Dropped (stopping the thread) with the dispatch.
    _epoch_ticker: EpochTicker,
}

impl CapsuleDispatch {
    /// Scan `dir` for `<capsule-name>/{manifest.toml,capsule.wasm}`
    /// pairs and load each into the dispatch fleet. Subdirectories
    /// without both files are silently skipped (allows the
    /// directory to coexist with non-capsule scaffolding like the
    /// `wit/` and `gherkin/` companion dirs documented in
    /// planset 03).
    ///
    /// PBA-L6b-015: a signed capsule runs only if the compiled-in
    /// [`FleetAllowlist::bundled`] admits its (name, version, content_hash).
    pub fn load_from_dir(
        dir: &Path,
        eth_call_dispatcher: Option<Arc<dyn EthCallDispatcher>>,
        eth_send_dispatcher: Option<Arc<dyn EthSendDispatcher>>,
        approval_gate: Option<Arc<dyn ApprovalGate>>,
    ) -> Result<Self, AgentError> {
        Self::load_from_dir_with_allowlist(
            dir,
            &FleetAllowlist::bundled(),
            eth_call_dispatcher,
            eth_send_dispatcher,
            approval_gate,
        )
    }

    /// [`Self::load_from_dir`] against an explicit allowlist (test fixtures;
    /// the signature check is unchanged — only bundled-key-signed archives
    /// can load either way).
    pub fn load_from_dir_with_allowlist(
        dir: &Path,
        allowlist: &FleetAllowlist,
        eth_call_dispatcher: Option<Arc<dyn EthCallDispatcher>>,
        eth_send_dispatcher: Option<Arc<dyn EthSendDispatcher>>,
        approval_gate: Option<Arc<dyn ApprovalGate>>,
    ) -> Result<Self, AgentError> {
        Self::load_verified(
            dir,
            allowlist,
            &bundled_key::dual_registry(),
            eth_call_dispatcher,
            eth_send_dispatcher,
            approval_gate,
        )
    }

    /// CAPSULE-PQ test fixture path: [`Self::load_from_dir_with_allowlist`] under an explicit
    /// key registry (the throwaway keys of `capsule::test_fleet`). Unit tests only: every
    /// non-test caller loads under the compiled-in keys of [`bundled_key::dual_registry`].
    #[cfg(test)]
    pub(crate) fn load_from_dir_with_keys(
        dir: &Path,
        allowlist: &FleetAllowlist,
        registry: &dyn PublicKeyRegistry,
        eth_call_dispatcher: Option<Arc<dyn EthCallDispatcher>>,
        eth_send_dispatcher: Option<Arc<dyn EthSendDispatcher>>,
        approval_gate: Option<Arc<dyn ApprovalGate>>,
    ) -> Result<Self, AgentError> {
        Self::load_verified(
            dir,
            allowlist,
            registry,
            eth_call_dispatcher,
            eth_send_dispatcher,
            approval_gate,
        )
    }

    fn load_verified(
        dir: &Path,
        allowlist: &FleetAllowlist,
        registry: &dyn PublicKeyRegistry,
        eth_call_dispatcher: Option<Arc<dyn EthCallDispatcher>>,
        eth_send_dispatcher: Option<Arc<dyn EthSendDispatcher>>,
        approval_gate: Option<Arc<dyn ApprovalGate>>,
    ) -> Result<Self, AgentError> {
        let engine = EngineFactory::build()?;
        // RM-E.2 / AGENT_RUNTIME-002: arm the background epoch ticker so the
        // per-call deadline in `call_raw` is no longer inert.
        let _epoch_ticker = EpochTicker::spawn(&engine);
        let mut capsules = HashMap::new();
        let mut unverified = HashSet::new();
        let mut refused = HashMap::new();
        let entries = std::fs::read_dir(dir)
            .map_err(|e| AgentError::Capsule(format!("read capsule dir {dir:?}: {e}")))?;
        for entry in entries {
            let entry = entry.map_err(|e| AgentError::Capsule(format!("read_dir entry: {e}")))?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            // CIT-AGENT-3e: prefer the signed `.cps` archive. It loads through the FULL
            // verified path — content_hash + ed25519 publisher signature under the
            // bundled-tier key + WIT/capability cross-check — with NO env override. A
            // present-but-invalid archive refuses that capsule (HUP-S2.5, see below), never
            // a silent downgrade to the loose-dir path (that would be an integrity-downgrade
            // attack).
            let dir_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let cps_path = path.join(format!("{dir_name}.cps"));
            if cps_path.exists() {
                // HUP-S2.5: a signed archive that fails verification (unsigned,
                // signed by another key, or a body that does not match its
                // signed content_hash) is refused on its own, with the reason,
                // and never falls back to the loose files beside it. The rest
                // of the fleet still loads.
                let verified = std::fs::File::open(&cps_path)
                    .map_err(|e| AgentError::Capsule(format!("open {cps_path:?}: {e}")))
                    .and_then(|file| Capsule::from_archive_verified(file, registry));
                let capsule = match verified {
                    Ok(c) => c,
                    Err(e) => {
                        let reason = format!(
                            "failed load verification (signature, content hash or manifest \
                             checks), so it will not load: {e}"
                        );
                        eprintln!("[capsule-dispatch] refusing {cps_path:?}: {reason}");
                        refused.insert(dir_name, reason);
                        continue;
                    }
                };
                // PBA-L6b-015: a valid signature is necessary, not sufficient.
                // The (name, version, content_hash) must be allowlisted, so an
                // older signed release or a signed test capsule cannot run.
                if let Err(reason) = allowlist.check(&capsule.manifest) {
                    eprintln!("[capsule-dispatch] refusing {cps_path:?}: {reason}");
                    refused.insert(capsule.manifest.capsule.name.clone(), reason);
                    continue;
                }
                capsules.insert(capsule.manifest.capsule.name.clone(), capsule);
                continue;
            }
            // Loose-dir fallback (development only): manifest + wasm, NO signature.
            // prior-001 (CRITICAL, SECREM-02): a loose dir carries no publisher
            // signature, and the `content_hash` it declares is computed by — and
            // fully under the control of — whoever wrote the dir, so it can NEVER
            // authorize execution. Load the capsule for listing/introspection but
            // ALWAYS mark it unverified; `call_raw` refuses to instantiate an
            // unverified capsule, with no override. Only the signed `.cps` path
            // (above) produces a runnable capsule.
            let manifest_path = path.join("manifest.toml");
            let wasm_path = path.join("capsule.wasm");
            if !manifest_path.exists() || !wasm_path.exists() {
                continue;
            }
            let manifest_str = std::fs::read_to_string(&manifest_path)
                .map_err(|e| AgentError::Capsule(format!("read manifest: {e}")))?;
            // HUP-S2.5: a manifest that does not parse or validate (for
            // example an egress list naming a private address, M-6) refuses
            // that capsule only, with the reason; the rest of the fleet
            // still loads.
            let manifest = match Manifest::parse(&manifest_str) {
                Ok(m) => m,
                Err(e) => {
                    let reason = format!("its manifest was refused, so it will not load: {e}");
                    eprintln!("[capsule-dispatch] refusing {manifest_path:?}: {reason}");
                    refused.insert(dir_name, reason);
                    continue;
                }
            };
            let wasm = std::fs::read(&wasm_path)
                .map_err(|e| AgentError::Capsule(format!("read wasm: {e}")))?;
            unverified.insert(manifest.capsule.name.clone());
            let capsule = Capsule {
                manifest: manifest.clone(),
                archive: archive::ArchiveContents {
                    wasm,
                    ..Default::default()
                },
            };
            capsules.insert(manifest.capsule.name.clone(), capsule);
        }
        Ok(Self {
            engine,
            capsules,
            unverified,
            refused,
            eth_call_dispatcher,
            eth_send_dispatcher,
            approval_gate,
            sandbox: None,
            _epoch_ticker,
        })
    }

    /// HUP-S2.5: resolve each call's sandbox (folder mounts scoped to the
    /// member's live grants) through `provider`. Without one, capsules get
    /// no preopened folder.
    pub fn with_sandbox(mut self, provider: Arc<dyn SandboxProvider>) -> Self {
        self.sandbox = Some(provider);
        self
    }

    /// The sandbox plan a call to `capsule` runs under, resolved now: the
    /// caller's provider when given, else the dispatch default.
    fn sandbox_plan(
        &self,
        capsule: &Capsule,
        provider: Option<&dyn SandboxProvider>,
    ) -> Result<SandboxPlan, AgentError> {
        match provider.or(self.sandbox.as_deref()) {
            Some(p) => p.plan_for(&capsule.manifest),
            None => SandboxPlan::without_grants(&capsule.manifest),
        }
    }

    /// Whether a call to `capsule_name` can run at all: loaded through the
    /// verified path and not refused. A loose (unsigned) capsule is loaded
    /// for listing only and is not runnable.
    pub fn is_runnable(&self, capsule_name: &str) -> bool {
        self.capsules.contains_key(capsule_name) && !self.unverified.contains(capsule_name)
    }

    /// Names of every loaded capsule, alphabetized. Used by the
    /// defense_prime-shell startup smoke ("the fleet has all 7 capsules
    /// I expect") + by the doctor pre-flight check.
    pub fn capsule_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.capsules.keys().cloned().collect();
        names.sort();
        names
    }

    /// PBA-L6b-015: signed capsules the allowlist refused, with the reason.
    pub fn refused_capsules(&self) -> &HashMap<String, String> {
        &self.refused
    }

    /// Error for a name that is not runnable: says why when the allowlist
    /// refused it.
    fn not_loaded(&self, capsule_name: &str) -> AgentError {
        match self.refused.get(capsule_name) {
            Some(reason) => AgentError::Capsule(format!(
                "capsule {capsule_name:?} refused by the fleet allowlist: {reason}"
            )),
            None => AgentError::Capsule(format!("capsule {capsule_name:?} not loaded")),
        }
    }

    /// Whether `capsule_name` is in the fleet.
    pub fn has(&self, capsule_name: &str) -> bool {
        self.capsules.contains_key(capsule_name)
    }

    /// Low-level invocation: instantiate the named capsule, look
    /// up `iface.func`, call with the given Vals, return the
    /// single result Val. The defense_prime-shell adapter does the JSON
    /// → Val + Val → chat-string translation per-tool.
    pub fn call_raw(
        &self,
        capsule_name: &str,
        iface_name: &str,
        func_name: &str,
        args: &[wasmtime::component::Val],
    ) -> Result<wasmtime::component::Val, AgentError> {
        self.call_raw_in(capsule_name, iface_name, func_name, args, None)
    }

    /// [`Self::call_raw`] under `provider` (a session's own grants) instead
    /// of the dispatch default, when one is given.
    fn call_raw_in(
        &self,
        capsule_name: &str,
        iface_name: &str,
        func_name: &str,
        args: &[wasmtime::component::Val],
        provider: Option<&dyn SandboxProvider>,
    ) -> Result<wasmtime::component::Val, AgentError> {
        let capsule = self
            .capsules
            .get(capsule_name)
            .ok_or_else(|| self.not_loaded(capsule_name))?;

        // CIT-AGENT-3e (closes RM-A WP-AGENT_RUNTIME-2026-05-31-001): fail-closed
        // integrity gate with NO escape hatch. A loose-dir capsule that is not bound to
        // a valid manifest content_hash is refused outright. The shipped fleet now loads
        // through the verified `.cps` path (signed content_hash), so the interim
        // CITRATE_ALLOW_UNVERIFIED_CAPSULES opt-in has been REMOVED.
        if self.unverified.contains(capsule_name) {
            return Err(AgentError::Capsule(format!(
                "refusing to instantiate unverified capsule {capsule_name:?}: it is not bound to a \
                 valid manifest content_hash + publisher signature. Pack and sign it with \
                 cit-capsule-pack (CIT-AGENT-3e)."
            )));
        }

        // HUP-S2.5: resolved per call, so a revoked or expired grant stops
        // applying on the next call. A plan that cannot be satisfied refuses
        // the call with the reason before any capsule code runs.
        let plan = self.sandbox_plan(capsule, provider)?;
        let linker = capsule.prepare_linker(&self.engine)?.into_linker();
        let (mut store, instance) = capsule.instantiate_sandboxed(
            &self.engine,
            &linker,
            self.eth_call_dispatcher.clone(),
            self.eth_send_dispatcher.clone(),
            self.approval_gate.clone(),
            &plan,
        )?;
        // REM-12 (wasmtime 26 → 45): `Instance::get_export` now returns
        // `(ComponentItem, ComponentExportIndex)`. The second `get_export`
        // call (looking up a func within an iface) takes only the index,
        // not the tuple — so we pluck `.1` from the iface lookup before
        // passing it through. `Instance::get_func` likewise wants the
        // index alone now (the `InstanceExportLookup` trait is impl'd
        // for `ComponentExportIndex`, not the tuple).
        let iface = instance
            .get_export(&mut store, None, iface_name)
            .ok_or_else(|| {
                AgentError::Capsule(format!(
                    "capsule {capsule_name:?} missing interface {iface_name:?}"
                ))
            })?;
        let (_, iface_idx) = iface;
        let func_export = instance
            .get_export(&mut store, Some(&iface_idx), func_name)
            .ok_or_else(|| {
                AgentError::Capsule(format!(
                    "capsule {capsule_name:?} interface {iface_name:?} missing func {func_name:?}"
                ))
            })?;
        let (_, func_idx) = func_export;
        let func = instance.get_func(&mut store, func_idx).ok_or_else(|| {
            AgentError::Capsule(format!(
                "capsule {capsule_name:?} func {func_name:?} resolve failed"
            ))
        })?;

        // REM-12b (2026-05-20): arm the per-call epoch deadline.
        // EngineFactory::build set Config::epoch_interruption(true)
        // (REM-12a); this is the per-call deadline. After N epoch
        // ticks the call traps (caller sees Err). The background
        // ticker that advances the engine's epoch counter must be
        // wired separately (TODO: spawn a tokio task per Dispatch
        // that ticks the engine.increment_epoch() every 50ms).
        // Until the ticker is wired this deadline is inert; the
        // deadline is set here so wiring the ticker is a one-line
        // change. See REM-12a in 06_REMEDIATION_PLAN.md.
        store.set_epoch_deadline(/* ticks */ 600); // 600 * 50ms = 30s budget when ticker is on

        // REM-12b CLOSED (2026-05-23, wasmtime-45 bump): bound capsule
        // resource appetite per call. The previous (wasmtime-26)
        // OnceLock<StoreLimits> placeholder returned a `&StoreLimits`
        // where the `Store::limiter` API expects `&mut dyn
        // ResourceLimiter`; that was a documented "doc-only intent"
        // gap waiting for the wasmtime bump.
        //
        // The bump lands the real binding by hoisting StoreLimits to
        // a `HostCtx::store_limits` field. The limiter closure now
        // returns `&mut state.store_limits` where `state: &mut HostCtx`
        // is the closure's per-call argument — which lives as long as
        // the Store and is independently borrow-checkable. This is the
        // canonical wasmtime pattern (see wasmtime::Store::limiter
        // docs).
        //
        // Numbers chosen conservatively for the current capsule set
        // (largest in-tree capsule ~16 MiB heap, single table, single
        // instance per call). Revisit when capsule diversity grows.
        // AR-B-004: 64 MiB heap is the DoS-relevant cap; the structural caps
        // are generous headroom for legitimate component-model capsules (a
        // single core module already needs 2 instances). Kept in sync with
        // `HostCtx::empty` so `instantiate_*` (which arms the limiter from
        // `store_limits`) and `call_raw` agree.
        // PBA-L6b-014: keep the budget the store has ALREADY spent at
        // instantiate time (`arm_instantiate_bounds` armed the same limiter), so
        // the aggregate cap covers instantiate + call together. Replacing it
        // with a fresh limiter here would reset the running total.
        store.limiter(|state| &mut state.store_limits);

        let mut results = [wasmtime::component::Val::Bool(false)];

        // REM-12c (2026-05-20): catch_unwind around func.call.
        // F-04 RUSTSEC-2026-0085 + 2026-0092 panic during host-side
        // lift / transcode. Without catch_unwind, the panic propagates
        // through the dispatcher and aborts the entire agent-runtime
        // process. Wrapping degrades it to a per-call AgentError so
        // a single hostile capsule cannot kill the runtime. See
        // F-04_FP_CHECK.md §8 and REM-12c.
        //
        // NOTE: this catches host-Rust panics. WASM-level traps come
        // back as Err from func.call (already handled below) and
        // don't unwind, so catch_unwind is a no-op for them.
        let call_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            func.call(&mut store, args, &mut results)
        }));
        match call_result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(AgentError::Capsule(format!("capsule call: {e}"))),
            Err(panic_payload) => {
                let msg = panic_payload
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| panic_payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "<non-string panic payload>".to_string());
                return Err(AgentError::Capsule(format!(
                    "capsule call panicked (host-side lift/transcode panic; \
                     see RUSTSEC-2026-0085, 2026-0092 and F-04 in the audit): {msg}"
                )));
            }
        }
        // REM-12 (wasmtime 26 → 45): `Func::post_return` is now a
        // documented no-op (per the v45 deprecation notice on the
        // method: "no longer needs to be called; this function has
        // no effect"). The component-model runtime handles the
        // post-return state internally. Removing the call eliminates
        // the deprecation warning without behavior change.
        Ok(std::mem::replace(
            &mut results[0],
            wasmtime::component::Val::Bool(false),
        ))
    }

    fn verified_capsule(&self, capsule_name: &str) -> Result<&Capsule, AgentError> {
        let capsule = self
            .capsules
            .get(capsule_name)
            .ok_or_else(|| self.not_loaded(capsule_name))?;
        if self.unverified.contains(capsule_name) {
            return Err(AgentError::Capsule(format!(
                "refusing to instantiate unverified capsule {capsule_name:?}: it is not bound to a \
                 valid manifest content_hash + publisher signature. Pack and sign it with \
                 cit-capsule-pack (CIT-AGENT-3e)."
            )));
        }
        Ok(capsule)
    }

    /// Return the manifest from the exact verified, allowlisted capsule snapshot
    /// held by this dispatch. Hosts that audit or apply additional policy to a
    /// call must use this accessor rather than reopening the capsule archive.
    pub fn verified_manifest(&self, capsule_name: &str) -> Result<&Manifest, AgentError> {
        Ok(&self.verified_capsule(capsule_name)?.manifest)
    }

    /// Invoke a capsule from JSON — the Hermes-sidecar (agent-sidecar) entry point (ADR-001,
    /// Option A). The caller passes only the capsule name + a JSON object of args; this discovers the
    /// capsule's single exported interface + function and its param types **from the component itself**
    /// (the WIT is the type source of truth — no hand-maintained schema to drift), maps the JSON args
    /// to typed `Val`s in signature order, calls through the vetted [`Self::call_raw`] (so the
    /// integrity gate, resource limits, epoch deadline, panic guard, and the **ApprovalGate** all
    /// apply — every chain effect still surfaces for human approval), and maps the result back to
    /// JSON. Fail-closed: a missing arg, a type this mapper does not cover, or a capsule that does not
    /// export exactly one interface-function is a typed error, never a wrong call.
    pub fn call_json(
        &self,
        capsule_name: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, AgentError> {
        self.call_json_in(capsule_name, args, None)
    }

    /// HUP-S2.5: [`Self::call_json`] under `provider`, resolved for this
    /// call only. The agent sidecar passes each session's provider (the
    /// member's live grants, the session's mount bindings and egress
    /// consent), so a grant revoked mid-session stops applying at the next
    /// call.
    pub fn call_json_sandboxed(
        &self,
        capsule_name: &str,
        args: &serde_json::Value,
        provider: &dyn SandboxProvider,
    ) -> Result<serde_json::Value, AgentError> {
        self.call_json_in(capsule_name, args, Some(provider))
    }

    fn call_json_in(
        &self,
        capsule_name: &str,
        args: &serde_json::Value,
        provider: Option<&dyn SandboxProvider>,
    ) -> Result<serde_json::Value, AgentError> {
        let capsule = self.verified_capsule(capsule_name)?;
        // AR-B-008: refuse an unverified capsule BEFORE any of its bytes reach
        // `Component::from_binary` (full Cranelift compilation — the largest
        // untrusted-parsing surface in the crate). RFC §4.5 requires manifest
        // signature verification to succeed before WASM parsing begins. The gate
        // in `call_raw` runs too late: `discover_single_entry` below already
        // compiled the component. Mirror the `call_raw` gate here at the top.
        // Discover the single (interface, function, params) from the component's own type.
        let component =
            wasmtime::component::Component::from_binary(&self.engine, &capsule.archive.wasm)
                .map_err(|e| AgentError::Capsule(format!("component parse: {e}")))?;
        let (iface, func, params) = discover_single_entry(&self.engine, &component, capsule_name)?;
        // Map JSON (an object keyed by the WIT param names) to Vals in signature order.
        let obj = args.as_object().ok_or_else(|| {
            AgentError::Capsule(format!("args for {capsule_name} must be a JSON object"))
        })?;
        let mut vals = Vec::with_capacity(params.len());
        for (name, ty) in &params {
            let v = obj.get(name).ok_or_else(|| {
                AgentError::Capsule(format!("missing arg {name:?} for {capsule_name}"))
            })?;
            vals.push(json_to_val(ty, v, name)?);
        }
        // Reuse the vetted call path (integrity gate + limits + epoch + panic guard + ApprovalGate).
        let result = self.call_raw_in(capsule_name, &iface, &func, &vals, provider)?;
        Ok(val_to_json(&result))
    }

    /// Inspection accessor for the host context history (audit +
    /// tests). Note: each call to `call_raw` creates a fresh store,
    /// so the history is per-invocation; the defense_prime-shell adapter
    /// should drain the history via the linker's post-call inspection
    /// if it wants to retain it.
    pub fn engine(&self) -> &wasmtime::Engine {
        &self.engine
    }
}

// ── call_json helpers (ADR-001, Option A) — WIT is the type source of truth ──────────────────────

/// Discover a capsule's single exported interface + function + typed params from the component type.
/// Skills export exactly one interface with one function (verified across the catalog); if a capsule
/// exports none, that is a fail-closed error (never guess a call).
#[allow(clippy::type_complexity)]
fn discover_single_entry(
    engine: &wasmtime::Engine,
    component: &wasmtime::component::Component,
    capsule_name: &str,
) -> Result<
    (
        String,
        String,
        Vec<(String, wasmtime::component::types::Type)>,
    ),
    AgentError,
> {
    use wasmtime::component::types::ComponentItem;
    // wasmtime 46: `exports()` now yields `ComponentExtern` values whose
    // component-type is on the `.ty` field (previously the iterator
    // yielded `ComponentItem` directly).
    for (iface_name, item) in component.component_type().exports(engine) {
        if let ComponentItem::ComponentInstance(inst) = item.ty {
            for (func_name, fitem) in inst.exports(engine) {
                if let ComponentItem::ComponentFunc(cf) = fitem.ty {
                    let params = cf.params().map(|(n, t)| (n.to_string(), t)).collect();
                    return Ok((iface_name.to_string(), func_name.to_string(), params));
                }
            }
        }
    }
    Err(AgentError::Capsule(format!(
        "capsule {capsule_name:?} exports no interface function — call_json needs one exported \
         interface with a function"
    )))
}

/// Map one JSON value to a typed `Val` by the WIT param type. Fail-closed: a shape mismatch or a
/// type this mapper does not cover is an error, never a coerced/wrong value. Covers the types the
/// skill catalog uses (string / bool / u8 / u16 / u32 / u64 / `list<u8>` as a hex string or byte array).
fn json_to_val(
    ty: &wasmtime::component::types::Type,
    v: &serde_json::Value,
    name: &str,
) -> Result<wasmtime::component::Val, AgentError> {
    use wasmtime::component::types::Type;
    use wasmtime::component::Val;
    let err = |want: &str| AgentError::Capsule(format!("arg {name:?}: expected {want}"));
    // PBA-L6b-011: narrow with `try_from`, never `as`. An out-of-range value is a typed error;
    // a silent wrap would make the effect queued for approval differ from the one requested.
    let narrow = |want: &str| {
        let want = want.to_string();
        move |n: u64| {
            AgentError::Capsule(format!("arg {name:?}: {n} is out of range for {want}"))
        }
    };
    match ty {
        Type::String => v
            .as_str()
            .map(|s| Val::String(s.to_string()))
            .ok_or_else(|| err("string")),
        Type::Bool => v.as_bool().map(Val::Bool).ok_or_else(|| err("bool")),
        Type::U8 => {
            let n = v.as_u64().ok_or_else(|| err("u8"))?;
            u8::try_from(n).map(Val::U8).map_err(|_| narrow("u8")(n))
        }
        Type::U16 => {
            let n = v.as_u64().ok_or_else(|| err("u16"))?;
            u16::try_from(n).map(Val::U16).map_err(|_| narrow("u16")(n))
        }
        Type::U32 => {
            let n = v.as_u64().ok_or_else(|| err("u32"))?;
            u32::try_from(n).map(Val::U32).map_err(|_| narrow("u32")(n))
        }
        Type::U64 => v.as_u64().map(Val::U64).ok_or_else(|| err("u64")),
        Type::List(list) if matches!(list.ty(), Type::U8) => {
            let bytes: Vec<u8> = if let Some(s) = v.as_str() {
                hex::decode(s.trim_start_matches("0x")).map_err(|_| err("hex byte string"))?
            } else if let Some(arr) = v.as_array() {
                arr.iter()
                    .map(|x| {
                        let n = x.as_u64().ok_or_else(|| err("byte array"))?;
                        u8::try_from(n).map_err(|_| narrow("a byte (u8) array element")(n))
                    })
                    .collect::<Result<Vec<u8>, _>>()?
            } else {
                return Err(err("hex string or byte array"));
            };
            Ok(Val::List(bytes.into_iter().map(Val::U8).collect()))
        }
        other => Err(AgentError::Capsule(format!(
            "arg {name:?}: WIT type {other:?} not supported by call_json (skills use \
             string/bool/uN/list<u8>)"
        ))),
    }
}

/// Map a `Val` result back to JSON. `list<u8>` → a `0x` hex string; `result<_, e>` → `{ok}`/`{err}`;
/// records → objects. Unmapped variants degrade to their debug string rather than failing (the
/// result is informational to the caller; the effect already happened through the gate).
fn val_to_json(v: &wasmtime::component::Val) -> serde_json::Value {
    use serde_json::Value;
    use wasmtime::component::Val;
    match v {
        Val::Bool(b) => Value::from(*b),
        Val::S8(n) => Value::from(*n),
        Val::U8(n) => Value::from(*n),
        Val::S16(n) => Value::from(*n),
        Val::U16(n) => Value::from(*n),
        Val::S32(n) => Value::from(*n),
        Val::U32(n) => Value::from(*n),
        Val::S64(n) => Value::from(*n),
        Val::U64(n) => Value::from(*n),
        Val::Float32(f) => Value::from(*f),
        Val::Float64(f) => Value::from(*f),
        Val::Char(c) => Value::from(c.to_string()),
        Val::String(s) => Value::from(s.clone()),
        Val::List(items) => {
            if !items.is_empty() && items.iter().all(|x| matches!(x, Val::U8(_))) {
                let bytes: Vec<u8> = items
                    .iter()
                    .filter_map(|x| if let Val::U8(b) = x { Some(*b) } else { None })
                    .collect();
                Value::from(format!("0x{}", hex::encode(bytes)))
            } else {
                Value::Array(items.iter().map(val_to_json).collect())
            }
        }
        Val::Record(fields) => Value::Object(
            fields
                .iter()
                .map(|(k, v)| (k.clone(), val_to_json(v)))
                .collect(),
        ),
        Val::Tuple(items) => Value::Array(items.iter().map(val_to_json).collect()),
        Val::Result(r) => match r {
            Ok(inner) => {
                serde_json::json!({ "ok": inner.as_deref().map(val_to_json).unwrap_or(Value::Null) })
            }
            Err(inner) => {
                serde_json::json!({ "err": inner.as_deref().map(val_to_json).unwrap_or(Value::Null) })
            }
        },
        Val::Option(o) => o.as_deref().map(val_to_json).unwrap_or(Value::Null),
        Val::Enum(name) => Value::from(name.clone()),
        Val::Flags(flags) => Value::from(flags.clone()),
        Val::Variant(name, payload) => serde_json::json!({
            "variant": name,
            "value": payload.as_deref().map(val_to_json).unwrap_or(Value::Null),
        }),
        other => Value::from(format!("{other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capsule::test_fleet;
    use std::path::PathBuf;

    fn capsules_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("walk up to citrate_v0.01.1/")
            .join("capsules")
    }

    /// RM-E.2 / AGENT_RUNTIME-002 tripwire: a CapsuleDispatch built via the
    /// production constructor MUST have a live background epoch ticker, so
    /// the per-call `set_epoch_deadline(600)` armed in `call_raw` actually
    /// traps a runaway guest. We prove the mechanism on the dispatch's OWN
    /// engine: a `(loop (br 0))` module with a tiny deadline must trap within
    /// a few ticker intervals. Pre-fix (deadline armed but no ticker) the
    /// call never returns and this test fails on the 5s timeout.
    #[test]
    fn tripwire_002_dispatch_epoch_ticker_bounds_busy_loop() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dispatch = CapsuleDispatch::load_from_dir(&capsules_root(), None, None, None)
            .expect("dispatch loads");
        let engine = dispatch.engine().clone();

        let wasm = wat::parse_str(r#"(module (func (export "spin") (loop (br 0))))"#)
            .expect("wat compiles");
        let module = wasmtime::Module::new(&engine, &wasm).expect("module builds");

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut store = wasmtime::Store::new(&engine, ());
            // Tiny deadline — a couple of ticker intervals (~100ms at 50ms/tick).
            store.set_epoch_deadline(2);
            let instance = match wasmtime::Instance::new(&mut store, &module, &[]) {
                Ok(i) => i,
                Err(e) => {
                    let _ = tx.send(Err(format!("instantiate: {e}")));
                    return;
                }
            };
            let spin = instance
                .get_typed_func::<(), ()>(&mut store, "spin")
                .expect("typed func");
            let _ = tx.send(Ok(spin.call(&mut store, ()).is_err()));
        });

        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(true)) => {} // trapped — the dispatch's ticker advanced the epoch
            Ok(Ok(false)) => panic!("busy loop returned Ok — epoch deadline never tripped"),
            Ok(Err(e)) => panic!("tripwire setup failed: {e}"),
            Err(_) => panic!(
                "busy loop never returned within 5s — epoch ticker not wired (AGENT_RUNTIME-002)"
            ),
        }
    }

    // ── HUP-S2.5: every shipped capsule is verified before load ──

    /// Re-tar `contents` exactly as given (no re-hash, no re-sign), the way
    /// someone editing an archive by hand would.
    fn write_cps(contents: &archive::ArchiveContents) -> Vec<u8> {
        let mut entries: Vec<(String, Vec<u8>)> = vec![
            ("manifest.toml".into(), contents.manifest.clone()),
            ("capsule.wit".into(), contents.wit.clone()),
            ("capsule.wasm".into(), contents.wasm.clone()),
            ("procedure.md".into(), contents.procedure.clone()),
        ];
        for (p, b) in contents.gherkin.iter().chain(contents.specs.iter()) {
            entries.push((p.clone(), b.clone()));
        }
        for (name, b) in &contents.signatures {
            entries.push((format!("SIGNATURES/{name}"), b.clone()));
        }
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (path, bytes) in &entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(bytes.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, path, bytes.as_slice())
                    .expect("tar append");
            }
            builder.finish().expect("tar finish");
        }
        zstd::encode_all(&tar_buf[..], 3).expect("zstd")
    }

    // ── CAPSULE-PQ: behaviour tests run on the test fleet ──
    //
    // `capsule::test_fleet` re-signs the shipped archives (same bodies, manifests and
    // content hashes, so the compiled-in allowlist admits them) with throwaway Ed25519 +
    // ML-DSA-65 keys, and its registry pins both, so every load below runs the full
    // RequireBoth path without any production seed. Whether the SHIPPED archives verify
    // under the compiled-in keys is the one gate test,
    // `shipped_fleet_loads_verified_no_override`.

    /// Load `dir` under the test fleet's keys and the compiled-in allowlist.
    fn load_test_fleet(dir: &Path) -> Result<CapsuleDispatch, AgentError> {
        load_test_fleet_with(dir, &FleetAllowlist::bundled())
    }

    fn load_test_fleet_with(
        dir: &Path,
        allowlist: &FleetAllowlist,
    ) -> Result<CapsuleDispatch, AgentError> {
        CapsuleDispatch::load_from_dir_with_keys(
            dir,
            allowlist,
            &test_fleet::registry(),
            None,
            None,
            None,
        )
    }

    /// The test fleet's `hello`: the shipped archive re-signed by the throwaway keys.
    fn test_hello_cps() -> Vec<u8> {
        test_fleet::resigned(&capsules_root().join("hello").join("hello.cps"))
    }

    /// A fleet dir with `hello` replaced by `hello_cps` and a good (test-fleet) copy of
    /// `echo-chain`.
    fn fleet_with_hello(hello_cps: &[u8]) -> tempfile::TempDir {
        let tmp = test_fleet::fleet_copy(&capsules_root(), Some(&["hello", "echo-chain"]));
        std::fs::write(tmp.path().join("hello").join("hello.cps"), hello_cps).expect("write");
        tmp
    }

    fn shipped_hello() -> archive::ArchiveContents {
        archive::read_archive(&test_hello_cps()[..]).expect("test hello reads")
    }

    fn assert_hello_refused(hello_cps: &[u8], why: &str) {
        let tmp = fleet_with_hello(hello_cps);
        let dispatch =
            load_test_fleet(tmp.path()).expect("one bad archive does not take down the fleet");
        assert!(
            dispatch.has("echo-chain"),
            "{why}: the good capsule still loads"
        );
        assert!(
            !dispatch.has("hello"),
            "{why}: no fallback to the loose files"
        );
        let reason = dispatch
            .refused_capsules()
            .get("hello")
            .unwrap_or_else(|| panic!("{why}: hello must be listed as refused"));
        assert!(reason.contains("verification"), "{why}: {reason}");
        let err = dispatch
            .call_raw("hello", "citrate:hello/greet@0.1.0", "greet", &[])
            .expect_err("a refused capsule never runs");
        assert!(err.to_string().contains("verification"), "{why}: {err}");
    }

    #[test]
    fn shipped_capsules_load_verified_hup_s2_5() {
        let tmp = fleet_with_hello(&test_hello_cps());
        let dispatch = load_test_fleet(tmp.path()).expect("loads");
        assert!(dispatch.has("hello") && dispatch.has("echo-chain"));
        assert!(dispatch.refused_capsules().is_empty());
    }

    /// CAPSULE-PQ: the test fleet really runs the pinned path. Its registry pins an
    /// ML-DSA-65 key, and its archives carry `SIGNATURES/publisher.dual`.
    #[test]
    fn the_test_fleet_pins_a_throwaway_pq_key_capsule_pq() {
        use crate::capsule::manifest::SigningTier;
        let registry = test_fleet::registry();
        assert!(registry
            .pq_publisher_key_for(SigningTier::Bundled)
            .is_some());
        assert_ne!(
            registry.publisher_key_for(SigningTier::Bundled),
            Some(&bundled_key::BUNDLED_PUBLISHER_KEY),
            "throwaway keys, never the compiled-in publisher key"
        );
        assert!(shipped_hello()
            .signatures
            .contains_key(crate::capsule::pq_sig::CAPSULE_DUAL_SIG_FILE));
    }

    /// CAPSULE-PQ: with the PQ key pinned, an archive that carries only the classical
    /// signature (by the right Ed25519 key) is refused and named; the rest of the fleet
    /// loads. This is what the shipped fleet looks like to a runtime that pins the
    /// ceremony key before the fleet is re-signed.
    #[test]
    fn a_classical_only_capsule_is_refused_once_the_pq_key_is_pinned_capsule_pq() {
        let hello = shipped_hello();
        let source = crate::capsule::pack::CapsuleSource {
            manifest_toml: String::from_utf8(hello.manifest.clone()).expect("utf8"),
            wit: hello.wit.clone(),
            wasm: hello.wasm.clone(),
            procedure: hello.procedure.clone(),
            gherkin: hello.gherkin.clone(),
            specs: hello.specs.clone(),
        };
        let classical_only = test_fleet::sign_classical_only(&source);
        assert_hello_refused(&classical_only, "classical only");
        let tmp = fleet_with_hello(&classical_only);
        let dispatch = load_test_fleet(tmp.path()).expect("loads");
        let reason = &dispatch.refused_capsules()["hello"];
        assert!(reason.contains("pq signature required"), "{reason}");
    }

    #[test]
    fn a_tampered_capsule_body_is_refused_hup_s2_5() {
        let mut hello = shipped_hello();
        hello.wasm.push(0); // body no longer matches the signed content_hash
        assert_hello_refused(&write_cps(&hello), "tampered body");
    }

    #[test]
    fn a_tampered_capsule_manifest_is_refused_hup_s2_5() {
        let mut hello = shipped_hello();
        let manifest = String::from_utf8(hello.manifest.clone()).expect("utf8");
        hello.manifest = manifest.replace("0.1.0", "0.1.1").into_bytes();
        assert_hello_refused(&write_cps(&hello), "tampered manifest");
    }

    #[test]
    fn an_unsigned_capsule_is_refused_hup_s2_5() {
        let mut hello = shipped_hello();
        hello.signatures.clear();
        assert_hello_refused(&write_cps(&hello), "unsigned");
    }

    #[test]
    fn a_capsule_signed_by_another_key_is_refused_hup_s2_5() {
        let hello = shipped_hello();
        let source = crate::capsule::pack::CapsuleSource {
            manifest_toml: String::from_utf8(hello.manifest.clone()).expect("utf8"),
            wit: hello.wit.clone(),
            wasm: hello.wasm.clone(),
            procedure: hello.procedure.clone(),
            gherkin: hello.gherkin.clone(),
            specs: hello.specs.clone(),
        };
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[0x5a; 32]);
        let cps = crate::capsule::pack::pack(&source, &other_key).expect("pack");
        assert_hello_refused(&cps, "foreign signer");
    }

    #[test]
    fn a_corrupt_archive_is_refused_hup_s2_5() {
        assert_hello_refused(b"not a capsule archive", "corrupt");
    }

    /// The sandbox provider is consulted on every call, before any capsule
    /// code runs: a plan that cannot be satisfied refuses the call.
    #[test]
    fn call_raw_runs_under_the_sandbox_plan_hup_s2_5() {
        struct Refuse;
        impl SandboxProvider for Refuse {
            fn plan_for(
                &self,
                manifest: &crate::capsule::manifest::Manifest,
            ) -> Result<SandboxPlan, AgentError> {
                Err(AgentError::Capsule(format!(
                    "no grant covers the mount for {}",
                    manifest.capsule.name
                )))
            }
        }
        let fleet = test_fleet::fleet_copy(&capsules_root(), None);
        let dispatch = load_test_fleet(fleet.path())
            .expect("loads")
            .with_sandbox(Arc::new(Refuse));
        let err = dispatch
            .call_json("hello", &serde_json::json!({ "name": "member" }))
            .expect_err("plan refused");
        assert!(
            err.to_string()
                .contains("no grant covers the mount for hello"),
            "{err}"
        );
    }

    /// HUP-S2.5 wiring: a session passes its own provider per call (its
    /// member's live grants), which replaces the dispatch default for that
    /// call only.
    #[test]
    fn call_json_sandboxed_uses_the_callers_provider_hup_s2_5() {
        struct Refuse(&'static str);
        impl SandboxProvider for Refuse {
            fn plan_for(
                &self,
                _manifest: &crate::capsule::manifest::Manifest,
            ) -> Result<SandboxPlan, AgentError> {
                Err(AgentError::Capsule(self.0.to_string()))
            }
        }
        struct Nothing;
        impl SandboxProvider for Nothing {
            fn plan_for(
                &self,
                _manifest: &crate::capsule::manifest::Manifest,
            ) -> Result<SandboxPlan, AgentError> {
                Ok(SandboxPlan::deny_all())
            }
        }
        let fleet = test_fleet::fleet_copy(&capsules_root(), None);
        let dispatch = load_test_fleet(fleet.path())
            .expect("loads")
            .with_sandbox(Arc::new(Refuse("dispatch default")));
        let args = serde_json::json!({ "name": "member" });
        let out = dispatch
            .call_json_sandboxed("hello", &args, &Nothing)
            .expect("the session's plan admits the call");
        assert_eq!(out, serde_json::json!("Hello, member"));
        let err = dispatch
            .call_json_sandboxed("hello", &args, &Refuse("session grants refused"))
            .expect_err("the session's plan refuses");
        assert!(err.to_string().contains("session grants refused"), "{err}");
        let err = dispatch
            .call_json("hello", &args)
            .expect_err("the default still applies elsewhere");
        assert!(err.to_string().contains("dispatch default"), "{err}");
    }

    /// Only a capsule the dispatch will actually run counts as runnable: a
    /// loose (unsigned) dir is loaded for listing but is never runnable.
    #[test]
    fn is_runnable_excludes_unverified_and_refused_capsules_hup_s2_5() {
        let tmp = fleet_with_hello(b"not a capsule archive");
        let loose = tmp.path().join("loosecap");
        std::fs::create_dir_all(&loose).expect("mkdir");
        std::fs::write(
            loose.join("manifest.toml"),
            loose_manifest("loosecap", r#"network = "none""#),
        )
        .expect("write");
        std::fs::write(loose.join("capsule.wasm"), b"\x00asm\x01\x00\x00\x00").expect("write");
        let dispatch = load_test_fleet(tmp.path()).expect("loads");
        assert!(dispatch.is_runnable("echo-chain"));
        assert!(dispatch.has("loosecap") && !dispatch.is_runnable("loosecap"));
        assert!(!dispatch.is_runnable("hello"), "refused at load");
        assert!(!dispatch.is_runnable("never-installed"));
    }

    /// M-6: a manifest whose egress allowlist names a loopback, link-local
    /// or private address is refused at load with the reason, before any
    /// member could be asked to consent to it.
    #[test]
    fn a_capsule_declaring_private_egress_is_refused_at_load_hup_s2_5() {
        let tmp = fleet_with_hello(&test_hello_cps());
        let cap = tmp.path().join("metadata-reader");
        std::fs::create_dir_all(&cap).expect("mkdir");
        std::fs::write(
            cap.join("manifest.toml"),
            loose_manifest(
                "metadata-reader",
                "network = \"egress-allowed\"\nnetwork_allow = [\"169.254.169.254:80\"]",
            ),
        )
        .expect("write");
        std::fs::write(cap.join("capsule.wasm"), b"\x00asm\x01\x00\x00\x00").expect("write");
        let dispatch = load_test_fleet(tmp.path()).expect("loads");
        assert!(dispatch.has("hello"), "the rest of the fleet still loads");
        assert!(!dispatch.has("metadata-reader"));
        let reason = dispatch
            .refused_capsules()
            .get("metadata-reader")
            .expect("listed as refused");
        assert!(reason.contains("not a public address"), "{reason}");
    }

    fn loose_manifest(name: &str, network: &str) -> String {
        format!(
            r#"[capsule]
name = "{name}"
version = "0.1.0"
content_hash = "sha256:{zeros}"
[capability]
{network}
subagent_spawn = false
[data_class]
[risk]
tier = "low"
break_glass_eligible = false
[overlay]
[provenance]
publisher = "did:citrate:test"
build_reproducible = true
agentile_sprint = "hup-s2.5"
[signing]
tier = "bundled"
"#,
            zeros = "0".repeat(64)
        )
    }

    /// Loading the full BFR-INT-12 fleet (the test fleet: the shipped archives
    /// re-signed by the throwaway keys): all 7 tool capsules present + correctly named.
    #[test]
    fn load_full_fleet() {
        let fleet = test_fleet::fleet_copy(&capsules_root(), None);
        let dispatch = load_test_fleet(fleet.path()).expect("loads cleanly");
        let names = dispatch.capsule_names();
        // 7 BFR-INT-12 tool capsules + 2 supporting capsules
        // (hello, echo-chain). PBA-L6b-015: the eth-sender-test capsule
        // moved to test-fixtures/ and is not part of the shipped fleet.
        for expected in &[
            "list-compliance-posture",
            "query-decisions-by-tenant",
            "query-supplier-status",
            "verify-provenance-chain",
            "provision-user",
            "revoke-role",
            "anchor-session",
        ] {
            assert!(
                dispatch.has(expected),
                "fleet must include {expected}; loaded: {names:?}"
            );
        }
    }

    // ── RM-A WP-AGENT_RUNTIME-001 tripwires (red on the unfixed dispatch) ──

    const PLACEHOLDER_HASH: &str =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn loose_dir_with_matching_hash_is_still_unverified() {
        // prior-001 (CRITICAL, SECREM-02): the old loose-dir path treated a
        // capsule whose declared content_hash matched its own (writer-supplied)
        // wasm as "verified" — i.e. it RAN UNSIGNED WASM. A loose dir carries no
        // publisher signature, so it must NEVER run, even with a self-consistent
        // hash. It is loaded (for listing) but always unverified + refused.
        let root = std::env::temp_dir().join(format!("cit-cap-matchhash-{}", std::process::id()));
        let cap = root.join("matchcap");
        std::fs::create_dir_all(&cap).expect("mkdir");
        let wasm = b"\x00asm\x01\x00\x00\x00".to_vec();
        // The attacker computes a content_hash that matches their own body.
        let real = archive::compute_content_hash(&archive::ArchiveContents {
            wasm: wasm.clone(),
            ..Default::default()
        });
        let manifest = format!(
            r#"[capsule]
name = "matchcap"
version = "0.1.0"
content_hash = "{real}"
[capability]
network = "none"
subagent_spawn = false
[data_class]
[risk]
tier = "low"
break_glass_eligible = false
[overlay]
[provenance]
publisher = "did:citrate:test"
build_reproducible = true
agentile_sprint = "cit-agent-3e"
[signing]
tier = "bundled"
"#
        );
        std::fs::write(cap.join("manifest.toml"), manifest).expect("write manifest");
        std::fs::write(cap.join("capsule.wasm"), &wasm).expect("write wasm");

        let dispatch = CapsuleDispatch::load_from_dir(&root, None, None, None).expect("loads");
        assert!(
            dispatch.unverified.contains("matchcap"),
            "a loose dir with a matching hash must STILL be unverified (no signature)"
        );
        assert!(
            dispatch.call_raw("matchcap", "iface", "func", &[]).is_err(),
            "an unverified loose-dir capsule must be refused fail-closed"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// PBA-L6b-015 regression: a capsule signed with the bundled key is NOT
    /// runnable just because the signature verifies. `eth-sender-test` (a
    /// signed test capsule with an eth-send capability) sat in the shipped
    /// fleet and loaded; it must not be part of the runnable fleet.
    #[test]
    fn shipped_fleet_does_not_run_the_test_capsule_pba_l6b_015() {
        let dispatch = CapsuleDispatch::load_from_dir(&capsules_root(), None, None, None)
            .expect("fleet loads");
        assert!(
            !dispatch.has("eth-sender-test"),
            "eth-sender-test must not be in the runnable fleet: {:?}",
            dispatch.capsule_names()
        );
        assert!(dispatch.call_json("eth-sender-test", &serde_json::json!({})).is_err());
    }

    /// PBA-L6b-015 tripwire: the compiled-in allowlist and the shipped
    /// `capsules/` fleet agree exactly. Every shipped signed capsule is
    /// admitted (nothing refused), every allowlisted name ships, and no
    /// test-only capsule sits in the fleet dir. Re-packing a capsule without
    /// updating the allowlist (or vice versa) fails here.
    ///
    /// CAPSULE-PQ: checked on the test fleet, which carries the shipped archives' exact
    /// bodies, manifests and content hashes (only the signatures differ), so a body or
    /// allowlist drift fails here whatever key signed the shipped fleet.
    #[test]
    fn bundled_allowlist_matches_the_shipped_fleet_pba_l6b_015() {
        let fleet = test_fleet::fleet_copy(&capsules_root(), None);
        let dispatch = load_test_fleet(fleet.path()).expect("fleet loads");
        assert!(
            dispatch.refused_capsules().is_empty(),
            "shipped capsules refused by the allowlist: {:?}",
            dispatch.refused_capsules()
        );
        let mut allowed: Vec<String> = FleetAllowlist::bundled()
            .names()
            .into_iter()
            .map(str::to_string)
            .collect();
        allowed.sort();
        assert_eq!(dispatch.capsule_names(), allowed);
        for entry in std::fs::read_dir(capsules_root()).expect("read capsules/") {
            let name = entry.expect("entry").file_name().to_string_lossy().into_owned();
            assert!(!name.contains("test"), "test capsule {name:?} in the shipped fleet dir");
        }
    }

    /// PBA-L6b-015: a signed capsule that is not allowlisted is refused with
    /// a reason, and an explicit allowlist can admit it (fixture path).
    #[test]
    fn refused_capsule_reports_the_allowlist_reason_pba_l6b_015() {
        // CAPSULE-PQ: the test-fixtures capsule, re-signed by the test fleet's keys (a test
        // capsule is never signed with a release key).
        let fixture_fleet = test_fleet::fleet_copy(&test_fleet::fixtures_root(), None);
        let fixtures = fixture_fleet.path();
        let dispatch = load_test_fleet(fixtures).expect("fixtures load");
        assert!(!dispatch.has("eth-sender-test"));
        let err = dispatch
            .call_json("eth-sender-test", &serde_json::json!({}))
            .expect_err("refused");
        assert!(err.to_string().contains("fleet allowlist"), "{err}");

        let fixture_list =
            FleetAllowlist::from_entries(vec![crate::capsule::allowlist::AllowEntry {
                name: "eth-sender-test".into(),
                min_version: "0.1.0".into(),
                content_hashes: vec![
                    "sha256:f6364f40f252d5212a3bc3f203ccf4019dfb8850ce96bfb5c67ecedcbffd8086".into(),
                ],
            }]);
        let dispatch = load_test_fleet_with(fixtures, &fixture_list).expect("fixtures load");
        assert!(dispatch.has("eth-sender-test"));
        // Same build, but the floor raised above it: rollback refused.
        let raised = FleetAllowlist::from_entries(vec![crate::capsule::allowlist::AllowEntry {
            name: "eth-sender-test".into(),
            min_version: "0.2.0".into(),
            content_hashes: vec![
                "sha256:f6364f40f252d5212a3bc3f203ccf4019dfb8850ce96bfb5c67ecedcbffd8086".into(),
            ],
        }]);
        let dispatch = load_test_fleet_with(fixtures, &raised).expect("fixtures load");
        assert!(!dispatch.has("eth-sender-test"));
        assert!(dispatch.refused_capsules()["eth-sender-test"].contains("below the allowlist floor"));
    }

    /// THE GATE for the shipped fleet. CIT-AGENT-3e: the in-tree fleet is packed + signed
    /// (.cps), so it loads through the verified path with an EMPTY unverified set and no env
    /// override. CAPSULE-PQ: it loads under the compiled-in keys (`bundled_key::dual_registry`,
    /// the production loader), so once `BUNDLED_PUBLISHER_PQ_KEY` pins a key this passes only
    /// after the fleet is re-signed with that key's seed (`scripts/repack-capsule-fleet.sh`,
    /// an owner step). Every allowlisted capsule must be runnable; nothing may be refused.
    #[test]
    fn shipped_fleet_loads_verified_no_override() {
        let dispatch = CapsuleDispatch::load_from_dir(&capsules_root(), None, None, None)
            .expect("signed fleet loads cleanly");
        assert!(
            dispatch.refused_capsules().is_empty(),
            "the shipped .cps fleet does not verify under the compiled-in publisher keys \
             (re-sign it with scripts/repack-capsule-fleet.sh after a key pin): {:?}",
            dispatch.refused_capsules()
        );
        assert!(
            dispatch.unverified.is_empty(),
            "the signed .cps fleet must load fully verified; unverified: {:?}",
            dispatch.unverified
        );
        for name in FleetAllowlist::bundled().names() {
            assert!(
                dispatch.is_runnable(name),
                "{name} must load via the verified .cps path"
            );
        }
    }

    #[test]
    fn unverified_loose_dir_capsule_refused_fail_closed() {
        // A loose-dir capsule with a placeholder hash and NO signed .cps is refused
        // with no escape hatch (the CITRATE_ALLOW_UNVERIFIED_CAPSULES opt-in is gone).
        let root = std::env::temp_dir().join(format!("cit-cap-unverified-{}", std::process::id()));
        let cap = root.join("placeholdercap");
        std::fs::create_dir_all(&cap).expect("mkdir");
        let manifest = format!(
            r#"[capsule]
name = "placeholdercap"
version = "0.1.0"
content_hash = "{PLACEHOLDER_HASH}"
[capability]
network = "none"
subagent_spawn = false
[data_class]
[risk]
tier = "low"
break_glass_eligible = false
[overlay]
[provenance]
publisher = "did:citrate:test"
build_reproducible = true
agentile_sprint = "cit-agent-3e"
[signing]
tier = "bundled"
"#
        );
        std::fs::write(cap.join("manifest.toml"), manifest).expect("write manifest");
        std::fs::write(cap.join("capsule.wasm"), b"\x00asm\x01\x00\x00\x00").expect("write wasm");

        let dispatch = CapsuleDispatch::load_from_dir(&root, None, None, None).expect("loads");
        assert!(
            dispatch.unverified.contains("placeholdercap"),
            "placeholder loose-dir capsule must be flagged unverified"
        );
        let err = dispatch
            .call_raw("placeholdercap", "iface", "func", &[])
            .expect_err("unverified capsule must be refused, fail-closed");
        assert!(
            err.to_string().to_lowercase().contains("unverified"),
            "refusal must cite the missing integrity proof, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn call_json_refuses_unverified_before_wasm_parse() {
        // AR-B-008: `call_json` must reject an unverified loose-dir capsule at
        // the TOP — before its bytes reach `Component::from_binary` (Cranelift
        // compilation). Pre-fix, `call_json` compiled the component first, so an
        // unverified capsule with parseable-looking bytes reached the largest
        // untrusted-parsing surface in the crate; the error surfaced as
        // "component parse", not "unverified".
        let root = std::env::temp_dir().join(format!("cit-cap-cj-unverified-{}", std::process::id()));
        let cap = root.join("placeholdercap");
        std::fs::create_dir_all(&cap).expect("mkdir");
        let manifest = format!(
            r#"[capsule]
name = "placeholdercap"
version = "0.1.0"
content_hash = "{PLACEHOLDER_HASH}"
[capability]
network = "none"
subagent_spawn = false
[data_class]
[risk]
tier = "low"
break_glass_eligible = false
[overlay]
[provenance]
publisher = "did:citrate:test"
build_reproducible = true
agentile_sprint = "cit-agent-3e"
[signing]
tier = "bundled"
"#
        );
        std::fs::write(cap.join("manifest.toml"), manifest).expect("write manifest");
        std::fs::write(cap.join("capsule.wasm"), b"\x00asm\x01\x00\x00\x00").expect("write wasm");

        let dispatch = CapsuleDispatch::load_from_dir(&root, None, None, None).expect("loads");
        assert!(dispatch.unverified.contains("placeholdercap"));
        let err = dispatch
            .call_json("placeholdercap", &serde_json::json!({}))
            .expect_err("call_json on an unverified capsule must be refused");
        let msg = err.to_string().to_lowercase();
        assert!(
            msg.contains("unverified"),
            "must fail the integrity gate, not the wasm parser; got: {err}"
        );
        assert!(
            !msg.contains("component parse"),
            "unverified bytes must NOT reach Component::from_binary; got: {err}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    // ── call_json mapping (ADR-001, Option A) ──────────────────────────────────────────────

    #[test]
    fn json_to_val_maps_scalars_and_fails_closed_on_mismatch() {
        use wasmtime::component::types::Type;
        use wasmtime::component::Val;
        assert!(
            matches!(json_to_val(&Type::String, &serde_json::json!("hi"), "a"), Ok(Val::String(s)) if s == "hi")
        );
        assert!(matches!(
            json_to_val(&Type::Bool, &serde_json::json!(true), "a"),
            Ok(Val::Bool(true))
        ));
        assert!(matches!(
            json_to_val(&Type::U8, &serde_json::json!(7), "a"),
            Ok(Val::U8(7))
        ));
        assert!(matches!(
            json_to_val(&Type::U32, &serde_json::json!(9000), "a"),
            Ok(Val::U32(9000))
        ));
        assert!(matches!(
            json_to_val(&Type::U64, &serde_json::json!(1u64 << 40), "a"),
            Ok(Val::U64(_))
        ));
        // fail-closed: wrong JSON shape for the declared type is an error, never a coerced value.
        assert!(json_to_val(&Type::U8, &serde_json::json!("not-a-number"), "a").is_err());
        assert!(json_to_val(&Type::String, &serde_json::json!(5), "a").is_err());
    }

    /// PBA-L6b-011 regression (PoC `poc_shell_truncate_panic.rs` variant 2):
    /// out-of-range integers must be refused, never narrowed. Pre-fix
    /// `n as u32` turned 4294967297 into U32(1) and a byte-array element 256
    /// into U8(0).
    #[test]
    fn json_to_val_refuses_out_of_range_integers_pba_l6b_011() {
        use wasmtime::component::types::Type;
        let j = |v: serde_json::Value| v;
        assert!(json_to_val(&Type::U8, &j(serde_json::json!(256)), "a").is_err());
        assert!(json_to_val(&Type::U16, &j(serde_json::json!(65_536)), "a").is_err());
        assert!(json_to_val(&Type::U32, &j(serde_json::json!(4_294_967_297u64)), "a").is_err());
        // Boundaries still map exactly.
        assert!(matches!(
            json_to_val(&Type::U8, &serde_json::json!(255), "a"),
            Ok(wasmtime::component::Val::U8(255))
        ));
        assert!(matches!(
            json_to_val(&Type::U16, &serde_json::json!(65_535), "a"),
            Ok(wasmtime::component::Val::U16(65_535))
        ));
        assert!(matches!(
            json_to_val(&Type::U32, &serde_json::json!(4_294_967_295u64), "a"),
            Ok(wasmtime::component::Val::U32(4_294_967_295))
        ));
        let err = json_to_val(&Type::U32, &serde_json::json!(4_294_967_297u64), "amount")
            .expect_err("out of range");
        assert!(
            err.to_string().contains("amount") && err.to_string().contains("out of range"),
            "typed error names the arg and the reason: {err}"
        );
    }

    /// PBA-L6b-011 at the real entry point: `call_json` (what /run_skill
    /// calls) with a byte-array element > 255 must fail BEFORE any chain
    /// dispatch, so the effect a human is asked about is exactly the effect
    /// that was requested. Pre-fix the `echo-chain` capsule forwarded
    /// `[0x01, 0x01]` for a requested `[1, 257]`.
    #[test]
    fn call_json_refuses_a_wrapping_byte_array_pba_l6b_011() {
        use crate::capsule::dispatcher::EthCallDispatcher;
        use std::sync::Mutex;
        #[derive(Default)]
        struct Recorder(Mutex<Vec<Vec<u8>>>);
        impl EthCallDispatcher for Recorder {
            fn eth_call(&self, _to: &crate::capsule::wasm::Address, data: &[u8]) -> Result<Vec<u8>, String> {
                self.0.lock().map_err(|e| e.to_string())?.push(data.to_vec());
                Ok(vec![])
            }
        }
        let rec = Arc::new(Recorder::default());
        let fleet = test_fleet::fleet_copy(&capsules_root(), Some(&["echo-chain"]));
        let dispatch = CapsuleDispatch::load_from_dir_with_keys(
            fleet.path(),
            &FleetAllowlist::bundled(),
            &test_fleet::registry(),
            Some(rec.clone()),
            None,
            None,
        )
        .expect("fleet loads");
        let to: Vec<u64> = hex::decode("4a86659BDab24dc444C72fbbaD4cd83491820E40")
            .expect("hex")
            .into_iter()
            .map(u64::from)
            .collect();
        let res = dispatch.call_json(
            "echo-chain",
            &serde_json::json!({ "to": to, "data": [1, 257] }),
        );
        assert!(res.is_err(), "a wrapping byte must be refused, got {res:?}");
        assert!(
            rec.0.lock().expect("lock").is_empty(),
            "nothing may reach the chain dispatcher: {:?}",
            rec.0.lock().expect("lock")
        );
        // The in-range request still goes through, byte-exact.
        dispatch
            .call_json("echo-chain", &serde_json::json!({ "to": to, "data": [1, 255] }))
            .expect("in-range call runs");
        assert_eq!(rec.0.lock().expect("lock").as_slice(), &[vec![1u8, 255]]);
    }

    /// PBA-L6b-011 tripwire (class: silent integer narrowing of caller JSON).
    /// `json_to_val` must not use an `as` cast to a narrower integer type.
    #[test]
    fn tripwire_json_to_val_has_no_narrowing_casts_pba_l6b_011() {
        let src = include_str!("dispatch.rs");
        let start = src.find("fn json_to_val(").expect("json_to_val present");
        let end = start + src[start..].find("\nfn val_to_json(").expect("val_to_json follows");
        let body = &src[start..end];
        for cast in [" as u8", " as u16", " as u32", " as usize", " as i8", " as i16", " as i32"] {
            assert!(!body.contains(cast), "json_to_val narrows with `{cast}` (use try_from)");
        }
    }

    #[test]
    fn val_to_json_maps_bytes_to_hex_and_result_records() {
        use wasmtime::component::Val;
        // list<u8> → 0x hex
        let bytes = Val::List(vec![Val::U8(0xde), Val::U8(0xad)]);
        assert_eq!(val_to_json(&bytes), serde_json::json!("0xdead"));
        // result<record, string> Ok
        let rec = Val::Record(vec![
            ("posture".into(), Val::U8(3)),
            ("expired".into(), Val::Bool(false)),
        ]);
        let ok = Val::Result(Ok(Some(Box::new(rec))));
        assert_eq!(
            val_to_json(&ok),
            serde_json::json!({ "ok": { "posture": 3, "expired": false } })
        );
        // result Err(string)
        let err = Val::Result(Err(Some(Box::new(Val::String("nope".into())))));
        assert_eq!(val_to_json(&err), serde_json::json!({ "err": "nope" }));
        // plain scalars
        assert_eq!(val_to_json(&Val::U64(42)), serde_json::json!(42));
        assert_eq!(
            val_to_json(&Val::String("x".into())),
            serde_json::json!("x")
        );
    }
}
