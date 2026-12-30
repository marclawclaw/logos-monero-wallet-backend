//! The coordinator's pure core: amount formatting, the wallet registry, history
//! normalisation and the send state machine. No Logos deps; `cargo test --no-default-features`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const NETWORKS: &[&str] = &["mainnet", "stagenet", "testnet", "regtest"];
pub const ATOMIC_PER_XMR: u64 = 1_000_000_000_000;

pub fn is_network(n: &str) -> bool { NETWORKS.contains(&n) }

/// An open wallet owns the session's network. The picker only selects the next wallet.
pub fn effective_network<'a>(status: &'a Value, selected: &'a str) -> &'a str {
    if status.get("wallet").and_then(Value::as_str).is_some_and(|w| !w.is_empty()) {
        if let Some(network) = status.get("network").and_then(Value::as_str).filter(|n| is_network(n)) {
            return network;
        }
    }
    selected
}

/// Failed opens leave no wallet, so the user can select the correct network and try again.
/// An unavailable or opening engine cannot prove that changing networks is safe.
pub fn can_change_network(status: &Value) -> bool {
    matches!(status.get("state").and_then(Value::as_str), Some("no_wallet" | "failed"))
        && status.get("wallet").and_then(Value::as_str).unwrap_or("").is_empty()
}

/// Atomic units (decimal string, u64) → "1.234567890000" XMR. Exact: no floating point.
pub fn format_xmr(atomic: &str) -> Option<String> {
    let v: u64 = atomic.parse().ok()?;
    let whole = v / ATOMIC_PER_XMR;
    let frac = v % ATOMIC_PER_XMR;
    Some(format!("{whole}.{frac:012}"))
}

/// "1.5" / "0.000000000001" / "12" XMR → atomic units as a decimal string. Refuses more than
/// 12 fractional digits rather than rounding: a wallet must not silently move value.
pub fn parse_xmr(xmr: &str) -> Option<String> {
    let s = xmr.trim();
    if s.is_empty() || s.starts_with('-') { return None; }
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if frac.len() > 12 || !whole.chars().all(|c| c.is_ascii_digit()) || !frac.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let whole: u64 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
    let mut frac_s = frac.to_string();
    while frac_s.len() < 12 { frac_s.push('0'); }
    let frac: u64 = if frac_s.is_empty() { 0 } else { frac_s.parse().ok()? };
    let total = whole.checked_mul(ATOMIC_PER_XMR)?.checked_add(frac)?;
    Some(total.to_string())
}

/// What the registry remembers about a wallet. NEVER a password, NEVER a key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletMeta {
    pub network: String,
    #[serde(default)]
    pub label: String,
    #[serde(default, rename = "viewOnly")]
    pub view_only: bool,
    #[serde(default, rename = "restoreHeight")]
    pub restore_height: u64,
    #[serde(default)]
    pub address: String,
}

pub struct Registry {
    wallets: BTreeMap<String, WalletMeta>,
    path: Option<PathBuf>,
}

impl Registry {
    pub fn new(path: Option<PathBuf>) -> Self {
        let wallets = path.as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self { wallets, path }
    }

    fn persist(&self) -> Result<(), String> {
        let Some(p) = self.path.as_ref() else { return Ok(()) };
        let body = serde_json::to_string_pretty(&self.wallets).map_err(|e| e.to_string())?;
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, body).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, p).map_err(|e| e.to_string())
    }

    pub fn get(&self, name: &str) -> Option<&WalletMeta> { self.wallets.get(name) }
    pub fn names(&self) -> Vec<String> { self.wallets.keys().cloned().collect() }

    /// A filename cannot tell us its network. Clear legacy guesses until an open verifies it.
    pub fn discover_wallet(&mut self, name: &str) -> Result<(), String> {
        match self.get(name).cloned() {
            Some(mut meta) if meta.address.is_empty() && !meta.network.is_empty() => {
                meta.network.clear();
                self.upsert(name, meta)
            }
            None => self.upsert(name, WalletMeta::default()),
            _ => Ok(()),
        }
    }

    pub fn network_for_open(&self, name: &str, selected: &str) -> Result<String, String> {
        if let Some(meta) = self.get(name) {
            if !meta.address.is_empty() && !meta.network.is_empty() && meta.network != selected {
                return Err(format!("This wallet belongs to {}. Select {} before opening it.", meta.network, meta.network));
            }
        }
        Ok(selected.into())
    }

    pub fn upsert(&mut self, name: &str, meta: WalletMeta) -> Result<(), String> {
        self.wallets.insert(name.into(), meta);
        self.persist()
    }

    pub fn remove(&mut self, name: &str) -> Result<bool, String> {
        let r = self.wallets.remove(name).is_some();
        if r { self.persist()?; }
        Ok(r)
    }

    pub fn list_json(&self) -> Value {
        self.wallets.iter().map(|(n, m)| {
            let mut v = serde_json::to_value(m).unwrap_or(json!({}));
            v["name"] = json!(n);
            v
        }).collect()
    }
}

/// One row of the core's history, restated for a UI: amounts also as XMR strings.
/// Job kinds that create, open or close a wallet file. `wallet` on such a tracked job is its name.
pub const LIFECYCLE_KINDS: &[&str] = &["open_wallet", "create_wallet", "restore_from_seed", "restore_from_keys", "close_wallet"];

/// A name that is not a plain wallet file name.
pub fn bad_wallet_name(name: &str) -> bool {
    name.is_empty() || name.contains('/') || name.contains('\\') || name.contains(':') || name.contains("..")
}

/// Why `name` may not be forgotten now, or `None` when it may. `status` is the engine's status
/// (Null when the engine did not answer, which refuses: fail closed); `in_flight` is the
/// `(kind, wallet)` of every queued or running tracked job. The engine checks again, atomically,
/// when it deletes; this answers the common cases with a reason before anything is attempted.
pub fn forget_refusal(name: &str, status: &Value, in_flight: &[(String, String)]) -> Option<String> {
    if bad_wallet_name(name) {
        return Some("bad wallet name".into());
    }
    let state = status.get("state").and_then(Value::as_str).unwrap_or("");
    if state.is_empty() || state == "unavailable" { return Some("the wallet engine did not answer".into()); }
    let open = status.get("wallet").and_then(Value::as_str).unwrap_or("");
    if state != "no_wallet" && open == name { return Some("close the wallet first".into()); }
    for (kind, wallet) in in_flight {
        if !LIFECYCLE_KINDS.contains(&kind.as_str()) { continue; }
        // A close names no wallet: it is the open one's, caught above while the engine reports it.
        if wallet == name || (kind == "close_wallet" && open == name) {
            return Some(format!("the wallet is busy: {kind} is in progress"));
        }
    }
    None
}

pub fn normalize_history(rows: &Value) -> Value {
    let Some(arr) = rows.as_array() else { return json!([]) };
    let mut out: Vec<Value> = arr.iter().map(|r| {
        let amount = r.get("amount").and_then(Value::as_str).unwrap_or("0").to_string();
        let fee = r.get("fee").and_then(Value::as_str).unwrap_or("0").to_string();
        json!({
            "txid": r.get("txid").cloned().unwrap_or(json!("")),
            "direction": r.get("direction").cloned().unwrap_or(json!("in")),
            "amount": amount, "amountXmr": format_xmr(&amount).unwrap_or_default(),
            "fee": fee, "feeXmr": format_xmr(&fee).unwrap_or_default(),
            "height": r.get("height").cloned().unwrap_or(json!(0)),
            "confirmations": r.get("confirmations").cloned().unwrap_or(json!(0)),
            "timestamp": r.get("timestamp").cloned().unwrap_or(json!(0)),
            "pending": r.get("pending").cloned().unwrap_or(json!(false)),
            "failed": r.get("failed").cloned().unwrap_or(json!(false)),
            "unlockTime": r.get("unlockTime").cloned().unwrap_or(json!(0)),
            "account": r.get("account").cloned().unwrap_or(json!(0)),
            // Detail the row does not show but the expanded view does. `destinations` is empty
            // for an incoming transfer — wallet2 records them only for transfers we made — and
            // the view must say "not recorded" rather than implying the sender is unknown.
            "paymentId": r.get("paymentId").cloned().unwrap_or(json!("")),
            "description": r.get("description").cloned().unwrap_or(json!("")),
            "subaddrIndex": r.get("subaddrIndex").cloned().unwrap_or(json!("")),
            "coinbase": r.get("coinbase").cloned().unwrap_or(json!(false)),
            "destinations": r.get("destinations").cloned().unwrap_or(json!([])),
        })
    }).collect();
    // Newest first; a pending row (height 0) sorts to the top.
    out.sort_by(|a, b| {
        let ha = a["height"].as_u64().unwrap_or(0); let hb = b["height"].as_u64().unwrap_or(0);
        let ka = if ha == 0 { u64::MAX } else { ha }; let kb = if hb == 0 { u64::MAX } else { hb };
        kb.cmp(&ka)
    });
    Value::Array(out)
}

/// The send state machine. At most ONE prepared-but-uncommitted transaction per wallet:
/// a `PendingTransaction` reserves nothing, so a second build can spend the same outputs
/// and the second commit then fails. A prepared tx also expires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendState {
    Preparing,
    Previewed,
    Committing,
    Sent,
    Failed(String),
    Cancelled,
    /// The engine stopped while broadcasting. Whether the transaction reached the network is
    /// genuinely not knowable from here — "failed" would claim nothing was sent, and that is a
    /// claim this module cannot make about someone's money.
    Unknown(String),
}

impl SendState {
    pub fn name(&self) -> &'static str {
        match self {
            SendState::Preparing => "preparing",
            SendState::Previewed => "previewed",
            SendState::Committing => "committing",
            SendState::Sent => "sent",
            SendState::Failed(_) => "failed",
            SendState::Cancelled => "cancelled",
            SendState::Unknown(_) => "unknown",
        }
    }
    pub fn terminal(&self) -> bool {
        matches!(self, SendState::Sent | SendState::Failed(_) | SendState::Cancelled | SendState::Unknown(_))
    }
}

#[derive(Clone, Debug)]
pub struct SendRequest {
    pub request_id: String,
    /// The module that called `prepare_send`, as the gate authenticated it. Only a plainly-named
    /// module may request a send, so this is never empty. Reported by `send_status` and
    /// `list_sends`, so an approver can say who prepared what it is asked to broadcast, and
    /// checked by `cancel_send`: only the requester or an approver may withdraw it.
    pub requester: String,
    pub state: SendState,
    pub request: Value,
    pub preview: Option<Value>,
    pub tx_handle: Option<String>,
    pub txids: Option<String>,
    pub core_job: Option<(String, String)>,
    pub prepared_at: Option<Instant>,
    /// Set for a payout (`prepare_payout`): the wallet it is bound to and what it must pay. Only
    /// a payout may be confirmed by an automation grant, and only by its requester.
    pub payout: Option<Payout>,
}

/// What a payout must be: exactly one transaction from `wallet`, paying exactly `amount` (atomic
/// units, decimal string) to `address`. Change goes back to the same wallet by construction:
/// wallet2 sends it to the spending account's primary address, and the engine takes no change
/// address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payout {
    pub wallet: String,
    pub address: String,
    pub amount: String,
}

/// Why a built transaction is not the payout that was asked for, or `None` when it is. `built` is
/// the engine's create_transaction result: `{ txCount, amount, destination, txids, ... }`. wallet2
/// SPLITS a transfer into several transactions when one would be too large (many small inputs),
/// so the count is checked, not assumed. A missing field refuses: fail closed.
pub fn payout_refusal(p: &Payout, built: &Value) -> Option<String> {
    match built.get("txCount").and_then(Value::as_u64) {
        Some(1) => {}
        Some(n) => return Some(format!(
            "this payout would take {n} transactions; a payout is exactly one. Consolidate the wallet's outputs and try again")),
        None => return Some("the engine did not say how many transactions it built".into()),
    }
    let amount = built.get("amount").and_then(Value::as_str).unwrap_or("");
    if amount != p.amount { return Some(format!("the engine built a payout of {amount}, not {}", p.amount)); }
    let destination = built.get("destination").and_then(Value::as_str).unwrap_or("");
    if destination != p.address { return Some("the engine built a payout to another address".into()); }
    let txids = built.get("txids").and_then(Value::as_str).unwrap_or("");
    if txids.contains(',') { return Some("the engine built more than one transaction".into()); }
    None
}

pub const PREVIEW_TTL: Duration = Duration::from_secs(120);

pub struct Sends {
    reqs: BTreeMap<String, SendRequest>,
    next: u64,
}

impl Default for Sends { fn default() -> Self { Self { reqs: BTreeMap::new(), next: 1 } } }

impl Sends {
    /// Refuses while another request is not terminal. `requester` is the authenticated caller.
    pub fn begin(&mut self, request: Value, requester: &str) -> Result<String, String> {
        if requester.is_empty() { return Err("a send needs a named requester".into()); }
        if let Some(open) = self.reqs.values().find(|r| !r.state.terminal()) {
            return Err(format!("a send is already in flight ({}: {})", open.request_id, open.state.name()));
        }
        let id = format!("s{}", self.next); self.next += 1;
        self.reqs.insert(id.clone(), SendRequest {
            request_id: id.clone(), requester: requester.to_string(), state: SendState::Preparing, request, preview: None,
            tx_handle: None, txids: None, core_job: None, prepared_at: None, payout: None,
        });
        Ok(id)
    }

    /// [`Sends::begin`] for a payout bound to `payout.wallet`. The same one-in-flight rule.
    pub fn begin_payout(&mut self, request: Value, requester: &str, payout: Payout) -> Result<String, String> {
        if payout.wallet.is_empty() { return Err("a payout names its wallet".into()); }
        let id = self.begin(request, requester)?;
        if let Some(r) = self.reqs.get_mut(&id) { r.payout = Some(payout); }
        Ok(id)
    }

    pub fn get(&self, id: &str) -> Option<&SendRequest> { self.reqs.get(id) }
    pub fn get_mut(&mut self, id: &str) -> Option<&mut SendRequest> { self.reqs.get_mut(id) }

    pub fn open_requests(&mut self) -> Vec<String> {
        self.reqs.values().filter(|r| !r.state.terminal()).map(|r| r.request_id.clone()).collect()
    }

    /// A preview older than PREVIEW_TTL is cancelled rather than committed with stale decoys.
    pub fn expire(&mut self, now: Instant) -> Vec<String> {
        let mut expired = Vec::new();
        for r in self.reqs.values_mut() {
            if r.state == SendState::Previewed {
                if let Some(t) = r.prepared_at {
                    if now.duration_since(t) > PREVIEW_TTL { r.state = SendState::Failed("preview expired".into()); expired.push(r.request_id.clone()); }
                }
            }
        }
        expired
    }

    /// Cancel the payouts from `wallet` that `module` requested (any module's, when empty) and
    /// that have not reached broadcast: a revoked or expired grant stops at once. A payout
    /// committing is left alone — it may already be on the network. Returns each cancelled
    /// request with the transaction handle to dispose.
    pub fn cancel_payouts(&mut self, wallet: &str, module: &str) -> Vec<(String, Option<String>)> {
        let mut out = Vec::new();
        for r in self.reqs.values_mut() {
            let Some(p) = r.payout.as_ref() else { continue };
            if p.wallet != wallet || (!module.is_empty() && r.requester != module) { continue; }
            if !matches!(r.state, SendState::Preparing | SendState::Previewed) { continue; }
            r.state = SendState::Cancelled;
            out.push((r.request_id.clone(), r.tx_handle.take()));
        }
        out
    }

    pub fn all_json(&self) -> Value {
        self.reqs.values().map(|r| json!({ "requestId": r.request_id, "requester": r.requester, "state": r.state.name(),
                                           "payout": r.payout.is_some(), "wallet": r.payout.as_ref().map(|p| p.wallet.clone()) })).collect()
    }

    pub fn status_json(&self, id: &str) -> Value {
        match self.reqs.get(id) {
            None => json!({ "ok": false, "error": "unknown requestId" }),
            Some(r) => json!({
                "ok": true, "requestId": r.request_id, "requester": r.requester, "state": r.state.name(),
                "payout": r.payout.is_some(), "wallet": r.payout.as_ref().map(|p| p.wallet.clone()),
                "preview": r.preview, "txids": r.txids,
                "error": match &r.state {
                    SendState::Failed(e) | SendState::Unknown(e) => Some(e.clone()),
                    _ => None,
                },
            }),
        }
    }
}

/// Per network, the "Use Tor for" mode the person kept although the node module would not let this
/// wallet store it.
pub type TorKept = std::collections::BTreeMap<String, String>;

/// Whether the node module refused the caller, rather than the value or the moment.
pub fn node_refused(reply: &str) -> bool {
    serde_json::from_str::<Value>(reply)
        .is_ok_and(|v| v["ok"] == json!(false) && v["error"] == json!("not authorized"))
}

/// The node module's `tor_use` reply, marked chosen and fixed where the person kept that very mode.
/// A mode another app has changed since is asked about again.
pub fn with_kept_tor_use(reply: &str, kept: &TorKept) -> String {
    let Ok(mut v) = serde_json::from_str::<Value>(reply) else { return reply.into() };
    let same = v["ok"] == json!(true) && v["torUseChosen"] == json!(false)
        && v["network"].as_str().and_then(|n| kept.get(n)).is_some_and(|m| v["torUse"] == json!(m));
    if !same { return reply.into(); }
    (v["torUseChosen"], v["torUseFixed"]) = (json!(true), json!(true));
    v.to_string()
}

/// Whether `mode` can be kept, given the node module's `tor_use` reply: only the mode in use.
pub fn keep_tor_use(now: &str, mode: &str) -> Result<(), String> {
    let v: Value = serde_json::from_str(now).unwrap_or(Value::Null);
    let in_use = match v["torUse"].as_str() {
        Some(m) if m == mode => return Ok(()),
        Some("all") => "Everything",
        Some("identifying") => "Only what identifies you",
        Some("none") => "Nothing",
        _ => return Err("The node module did not say what Tor is used for.".into()),
    };
    Err(format!("Logos's Monero node module doesn't let this wallet change Use Tor for. It stays on \"{in_use}\"."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_is_exact_to_twelve_places() {
        assert_eq!(format_xmr("1000000000000").unwrap(), "1.000000000000");
        assert_eq!(format_xmr("1").unwrap(), "0.000000000001");
        assert_eq!(format_xmr("1234567890123").unwrap(), "1.234567890123");
        assert_eq!(format_xmr("18446744073709551615").unwrap(), "18446744.073709551615");
        assert!(format_xmr("x").is_none());
    }

    #[test]
    fn parse_round_trips_and_refuses_precision_loss() {
        assert_eq!(parse_xmr("1.5").unwrap(), "1500000000000");
        assert_eq!(parse_xmr("0.000000000001").unwrap(), "1");
        assert_eq!(parse_xmr("12").unwrap(), "12000000000000");
        assert_eq!(parse_xmr(".5").unwrap(), "500000000000");
        assert!(parse_xmr("0.0000000000001").is_none(), "13 fractional digits must be refused, not rounded");
        assert!(parse_xmr("-1").is_none());
        assert!(parse_xmr("1e3").is_none());
        for a in ["0", "1", "999999999999", "1000000000000", "123456789012345"] {
            assert_eq!(parse_xmr(&format_xmr(a).unwrap()).unwrap(), a);
        }
    }

    #[test]
    fn registry_round_trips_and_never_holds_a_secret() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("wallets.json");
        {
            let mut r = Registry::new(Some(p.clone()));
            r.upsert("main", WalletMeta { network: "stagenet".into(), label: "Main".into(), ..Default::default() }).unwrap();
        }
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("password") && !text.contains("seed"));
        let r = Registry::new(Some(p));
        assert_eq!(r.get("main").unwrap().network, "stagenet");
    }

    #[test]
    fn selected_mainnet_cannot_open_a_registered_stagenet_wallet() {
        let mut r = Registry::new(None);
        r.upsert("stage", WalletMeta { network: "stagenet".into(), address: "stage-address".into(), ..Default::default() }).unwrap();
        assert!(r.network_for_open("stage", "mainnet").unwrap_err().contains("Select stagenet"));
        assert_eq!(r.network_for_open("stage", "stagenet").unwrap(), "stagenet");
        assert_eq!(r.network_for_open("new", "mainnet").unwrap(), "mainnet");
    }

    #[test]
    fn discovering_a_file_never_assigns_the_selected_network() {
        let mut r = Registry::new(None);
        r.discover_wallet("unknown").unwrap();
        assert_eq!(r.get("unknown").unwrap().network, "");
        r.upsert("legacy-guess", WalletMeta { network: "mainnet".into(), ..Default::default() }).unwrap();
        r.discover_wallet("legacy-guess").unwrap();
        assert_eq!(r.get("legacy-guess").unwrap().network, "");
        r.upsert("verified", WalletMeta { network: "stagenet".into(), address: "stage-address".into(), ..Default::default() }).unwrap();
        r.discover_wallet("verified").unwrap();
        assert_eq!(r.get("verified").unwrap().network, "stagenet");
    }

    #[test]
    fn open_wallet_network_overrides_the_picker_including_busy_status() {
        let status = json!({ "wallet": "stage", "network": "stagenet", "state": "ready", "busy": true });
        assert_eq!(effective_network(&status, "mainnet"), "stagenet");
        assert_eq!(effective_network(&json!({ "wallet": "", "network": "stagenet", "state": "no_wallet" }), "mainnet"), "mainnet");
    }

    #[test]
    fn failed_open_can_recover_by_switching_network_but_active_sessions_cannot() {
        assert!(can_change_network(&json!({ "wallet": "", "state": "failed" })));
        assert!(can_change_network(&json!({ "wallet": "", "state": "no_wallet" })));
        for state in ["ready", "syncing", "opening", "closing", "unavailable"] {
            assert!(!can_change_network(&json!({ "wallet": "", "state": state })));
        }
        assert!(!can_change_network(&json!({ "wallet": "stage", "state": "failed" })));
        assert!(!can_change_network(&Value::Null));
    }

    #[test]
    fn history_carries_every_detail_the_expanded_row_shows() {
        // The engine reports these; normalize_history used to drop them on the floor, so the
        // Activity detail had nothing to render. An incoming transfer has NO destinations —
        // wallet2 records them only for transfers this wallet made — and that must survive as
        // an empty list rather than becoming null.
        let rows = json!([{
            "txid": "a1", "direction": "in", "amount": "100000000000", "fee": "0",
            "height": 10, "confirmations": 2, "timestamp": 1788900000,
            "paymentId": "pid7", "description": "rent", "subaddrIndex": "1",
            "coinbase": false, "destinations": []
        }, {
            "txid": "b2", "direction": "out", "amount": "50000000000", "fee": "30000000",
            "height": 11, "confirmations": 1, "timestamp": 1788900100,
            "destinations": [{ "address": "58hpB", "amount": "50000000000" }]
        }]);
        let out = normalize_history(&rows);
        let a = out.as_array().unwrap();
        let incoming = a.iter().find(|r| r["txid"] == "a1").unwrap();
        assert_eq!(incoming["paymentId"], "pid7");
        assert_eq!(incoming["description"], "rent");
        assert_eq!(incoming["subaddrIndex"], "1");
        assert_eq!(incoming["amountXmr"], "0.100000000000");
        assert!(incoming["destinations"].as_array().unwrap().is_empty(), "an incoming transfer records no destination");
        let outgoing = a.iter().find(|r| r["txid"] == "b2").unwrap();
        assert_eq!(outgoing["destinations"][0]["address"], "58hpB");
        assert_eq!(outgoing["feeXmr"], "0.000030000000", "30000000 atomic units is 0.00003 XMR — 1 XMR is 1e12");
        // Absent fields become empty, never null: the view renders "—" from an empty string.
        assert_eq!(outgoing["paymentId"], "");
        assert_eq!(outgoing["description"], "");
        assert_eq!(outgoing["coinbase"], false);
    }

    #[test]
    fn history_sorts_newest_first_with_pending_on_top() {
        let rows = json!([
            {"txid":"a","height":100,"amount":"1","fee":"0"},
            {"txid":"b","height":0,"amount":"2","fee":"0","pending":true},
            {"txid":"c","height":200,"amount":"3","fee":"0"}
        ]);
        let out = normalize_history(&rows);
        let ids: Vec<&str> = out.as_array().unwrap().iter().map(|r| r["txid"].as_str().unwrap()).collect();
        assert_eq!(ids, ["b", "c", "a"]);
        assert_eq!(out[0]["amountXmr"], "0.000000000002");
    }

    #[test]
    fn only_one_send_in_flight_at_a_time() {
        let mut s = Sends::default();
        let a = s.begin(json!({}), "phi_monero_wallet_ui").unwrap();
        assert!(s.begin(json!({}), "phi_monero_wallet_ui").is_err(), "second prepare must be refused while the first is open");
        s.get_mut(&a).unwrap().state = SendState::Cancelled;
        assert!(s.begin(json!({}), "phi_monero_wallet_ui").is_ok());
    }

    #[test]
    fn an_engine_that_dies_mid_broadcast_is_unknown_not_failed() {
        // The distinction is the whole point: "failed" tells the user nothing was sent, which
        // is a claim nobody can make once commit() has been entered and the process is gone.
        let mut s = Sends::default();
        let rid = s.begin(json!({ "address": "5B", "amount": "1" }), "phi_monero_wallet_ui").unwrap();
        s.get_mut(&rid).unwrap().state = SendState::Unknown("engine stopped while broadcasting".into());
        let st = s.status_json(&rid);
        assert_eq!(st["state"], "unknown");
        assert_eq!(st["error"], "engine stopped while broadcasting", "the reason must reach the surface");
        assert!(s.get(&rid).unwrap().state.terminal(), "it is settled: nothing will move it now");
        // And it does not read as either success or failure.
        assert_ne!(st["state"], "sent");
        assert_ne!(st["state"], "failed");
    }

    #[test]
    fn a_stale_preview_expires_instead_of_committing() {
        let mut s = Sends::default();
        let a = s.begin(json!({}), "phi_monero_wallet_ui").unwrap();
        let r = s.get_mut(&a).unwrap();
        r.state = SendState::Previewed;
        r.prepared_at = Some(Instant::now() - PREVIEW_TTL - Duration::from_secs(1));
        let expired = s.expire(Instant::now());
        assert_eq!(expired, vec![a.clone()]);
        assert_eq!(s.status_json(&a)["state"], "failed");
    }

    #[test]
    fn a_wallet_is_forgotten_only_when_nothing_holds_it() {
        let none: Vec<(String, String)> = vec![];
        let idle = json!({ "state": "no_wallet", "wallet": "" });
        assert_eq!(forget_refusal("w", &idle, &none), None, "closed and idle: it may go");
        for state in ["opening", "syncing", "ready", "closing"] {
            let st = json!({ "state": state, "wallet": "w" });
            assert_eq!(forget_refusal("w", &st, &none).as_deref(), Some("close the wallet first"), "{state}");
            assert_eq!(forget_refusal("other", &st, &none), None, "another wallet open does not hold this one ({state})");
        }
        // Opening reports no name until it has opened: the job is what holds it.
        let opening = vec![("open_wallet".to_string(), "w".to_string())];
        assert!(forget_refusal("w", &idle, &opening).unwrap().contains("open_wallet is in progress"));
        let creating = vec![("create_wallet".to_string(), "w".to_string())];
        assert!(forget_refusal("w", &idle, &creating).is_some());
        // A send's request id rides in `wallet` too; it is not a wallet name.
        let send = vec![("create_transaction".to_string(), "w".to_string())];
        assert_eq!(forget_refusal("w", &idle, &send), None);
        assert_eq!(forget_refusal("w", &Value::Null, &none).as_deref(), Some("the wallet engine did not answer"), "fail closed");
        for bad in ["", "../w", "a/b", "a\\b", "C:w"] {
            assert_eq!(forget_refusal(bad, &idle, &none).as_deref(), Some("bad wallet name"), "{bad:?}");
        }
    }

    fn payout() -> Payout { Payout { wallet: "reserve".into(), address: "5B".into(), amount: "1000".into() } }

    #[test]
    fn a_payout_is_exactly_one_transaction_for_the_exact_amount() {
        let p = payout();
        let one = json!({ "txCount": 1, "amount": "1000", "fee": "30", "destination": "5B", "txids": "aa" });
        assert_eq!(payout_refusal(&p, &one), None);
        let split = json!({ "txCount": 2, "amount": "1000", "destination": "5B", "txids": "aa,bb" });
        assert!(payout_refusal(&p, &split).unwrap().contains("2 transactions"), "wallet2 split it: refused");
        let mut v = one.clone(); v["amount"] = json!("999");
        assert!(payout_refusal(&p, &v).is_some(), "not the exact amount");
        let mut v = one.clone(); v["destination"] = json!("5C");
        assert!(payout_refusal(&p, &v).is_some(), "not the address asked for");
        let mut v = one.clone(); v["txids"] = json!("aa,bb");
        assert!(payout_refusal(&p, &v).is_some(), "two txids is two transactions whatever txCount says");
        let mut v = one.clone(); v.as_object_mut().unwrap().remove("txCount");
        assert!(payout_refusal(&p, &v).is_some(), "an unstated count refuses: fail closed");
        assert!(payout_refusal(&p, &json!({})).is_some());
    }

    #[test]
    fn a_payout_records_its_wallet_and_requester() {
        let mut s = Sends::default();
        let rid = s.begin_payout(json!({}), "zxmr_module", payout()).unwrap();
        let r = s.get(&rid).unwrap();
        assert_eq!(r.requester, "zxmr_module");
        assert_eq!(r.payout.as_ref().unwrap().wallet, "reserve");
        assert_eq!(s.status_json(&rid)["payout"], true);
        assert_eq!(s.status_json(&rid)["wallet"], "reserve");
        assert_eq!(s.all_json()[0]["wallet"], "reserve");
        assert!(s.begin(json!({}), "phi_monero_wallet_ui_backend").is_err(), "a payout holds the one send slot like any send");
        s.get_mut(&rid).unwrap().state = SendState::Cancelled;
        let plain = s.begin(json!({}), "phi_monero_wallet_ui_backend").unwrap();
        assert_eq!(s.status_json(&plain)["payout"], false, "a plain send is not a payout");
        assert_eq!(s.status_json(&plain)["wallet"], Value::Null);
        s.get_mut(&plain).unwrap().state = SendState::Cancelled;
        assert!(s.begin_payout(json!({}), "zxmr_module", Payout { wallet: String::new(), ..payout() }).is_err(), "a payout names its wallet");
    }

    #[test]
    fn revoking_cancels_the_modules_payouts_not_yet_broadcast() {
        let mut s = Sends::default();
        let rid = s.begin_payout(json!({}), "zxmr_module", payout()).unwrap();
        { let r = s.get_mut(&rid).unwrap(); r.state = SendState::Previewed; r.tx_handle = Some("tx7".into()); }
        assert!(s.cancel_payouts("savings", "zxmr_module").is_empty(), "another wallet's grant");
        assert!(s.cancel_payouts("reserve", "other_module").is_empty(), "another module's grant");
        assert_eq!(s.cancel_payouts("reserve", "zxmr_module"), vec![(rid.clone(), Some("tx7".to_string()))]);
        assert_eq!(s.get(&rid).unwrap().state, SendState::Cancelled);
        assert!(s.get(&rid).unwrap().tx_handle.is_none(), "the handle goes to be disposed");

        // Broadcasting is past stopping, and a plain send is no grant's.
        let committing = s.begin_payout(json!({}), "zxmr_module", payout()).unwrap();
        s.get_mut(&committing).unwrap().state = SendState::Committing;
        assert!(s.cancel_payouts("reserve", "").is_empty());
        s.get_mut(&committing).unwrap().state = SendState::Sent;
        let plain = s.begin(json!({}), "zxmr_module").unwrap();
        assert!(s.cancel_payouts("reserve", "").is_empty());
        assert_eq!(s.get(&plain).unwrap().state, SendState::Preparing);
    }

    #[test]
    fn a_send_records_who_requested_it() {
        let mut s = Sends::default();
        let rid = s.begin(json!({ "address": "5B", "amount": "1" }), "muster").unwrap();
        assert_eq!(s.get(&rid).unwrap().requester, "muster");
        assert_eq!(s.status_json(&rid)["requester"], "muster", "the approver reads who prepared it");
        assert_eq!(s.all_json()[0]["requester"], "muster", "and so does a headless approver listing sends");
        s.get_mut(&rid).unwrap().state = SendState::Cancelled;
        assert!(s.begin(json!({}), "").is_err(), "an unnamed requester is refused");
    }

    #[test]
    fn a_tor_use_the_node_module_wont_store_is_kept_only_as_it_is() {
        let now = r#"{"ok":true,"network":"stagenet","torUse":"identifying","torUseChosen":false,"existing":false}"#;
        assert!(node_refused(r#"{"ok":false,"error":"not authorized"}"#));
        assert!(!node_refused(r#"{"ok":false,"error":"Close your open accounts to change this."}"#) && !node_refused(now));
        assert_eq!(keep_tor_use(now, "identifying"), Ok(()));
        assert!(keep_tor_use(now, "all").unwrap_err().contains("stays on \"Only what identifies you\""));
        assert!(keep_tor_use(r#"{"ok":false}"#, "all").is_err());

        let kept = TorKept::from([("stagenet".into(), "identifying".into())]);
        let v: Value = serde_json::from_str(&with_kept_tor_use(now, &kept)).unwrap();
        assert_eq!((&v["torUseChosen"], &v["torUseFixed"], &v["torUse"]), (&json!(true), &json!(true), &json!("identifying")));
        // Another network, a mode changed since, or a choice the node module holds: as it answered.
        for other in [now.replace("stagenet", "mainnet"), now.replace("identifying", "none"), now.replace("Chosen\":false", "Chosen\":true")] {
            assert_eq!(with_kept_tor_use(&other, &kept), other);
        }
    }
}
