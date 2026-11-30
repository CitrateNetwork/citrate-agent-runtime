//! L2-WP07: core's session policy document (`hicPolicy` in `POST /sessions`, beside `grants`).
//!
//! Core's HIC engine (citrate-core `lanes/l2/hic`) decides what an agent may do at the session's
//! HIC level. The sidecar keeps holding every `shell_run` call until a decision arrives; this
//! document tells it the level so that its own auto-approve list ([`crate::auto_approve`]) is
//! applied only at HIC-1, exactly as before, and never at any other level, where Core decides
//! every command: HIC-0 observes, HIC-2 and HIC-3 go through the engine's envelope and sandbox
//! checks, and X is quarantined.
//!
//! **The document only takes autonomy away from the sidecar.** No value makes the sidecar run
//! anything it would not run at HIC-1 without a document. An absent document is HIC-1 (today's
//! request). A document the sidecar does not understand (unknown version, level or field)
//! refuses the session; it is never read as a level.
//!
//! Format, version 1: `{ "v": 1, "level": "0" | "1" | "2" | "3" | "X", "envelopeId"?: string | null }`.

use serde::Deserialize;

/// The levels of the HIC model, as core serializes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionHic {
    Observe,
    ApproveEach,
    Envelope,
    Sandboxed,
    Quarantined,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyDoc {
    v: u32,
    level: String,
    #[serde(default)]
    envelope_id: Option<String>,
}

const VERSION: u32 = 1;

impl SessionHic {
    /// The session's level from `hicPolicy`. `None` (no document) is HIC-1.
    pub fn from_doc(doc: Option<&serde_json::Value>) -> Result<Self, String> {
        let Some(doc) = doc else {
            return Ok(SessionHic::ApproveEach);
        };
        let bad = |why: &str| format!("hicPolicy was refused: {why}");
        let d: PolicyDoc =
            serde_json::from_value(doc.clone()).map_err(|_| bad("not a version 1 document"))?;
        if d.v != VERSION {
            return Err(bad("unknown version"));
        }
        if d.envelope_id
            .as_deref()
            .is_some_and(|e| e.is_empty() || e.len() > 128)
        {
            return Err(bad("the envelope id is empty or too long"));
        }
        match d.level.as_str() {
            "0" => Ok(SessionHic::Observe),
            "1" => Ok(SessionHic::ApproveEach),
            "2" => Ok(SessionHic::Envelope),
            "3" => Ok(SessionHic::Sandboxed),
            "X" => Ok(SessionHic::Quarantined),
            _ => Err(bad("unknown level")),
        }
    }

    /// Whether the sidecar's own auto-approve list may release a command: only at HIC-1.
    pub fn sidecar_auto_approve(self) -> bool {
        self == SessionHic::ApproveEach
    }
}
