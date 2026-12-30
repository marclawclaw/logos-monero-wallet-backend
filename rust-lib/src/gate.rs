//! Who may do what, as a pure function of the caller. Mirrors keystore_module's gate: a role is
//! a SET of module names, an empty set admits nobody, `HostAnchor` is always refused (it is one
//! undifferentiated bag covering the shells and every relayed CLI token), and a method the
//! registry does not name is refused outright — a typo fails closed, never falls through ungated.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Default custodian — the surface that takes the wallet password and shows a seed: the wallet
/// app's backend, which runs as a core module under this name. The app's view reaches the
/// wallet only through it.
///
/// The same surface as the approver, and deliberately so: Monero's password is a
/// once-per-session UNLOCK for one wallet file, not a per-signature credential, so there is no
/// second GUI for it to be split away from. The roles stay separate VALUES because they are
/// sets: an operator enrolling a headless module can grant one without the other, which is the
/// whole point of `configure`.
pub const DEFAULT_CUSTODIAN: &str = "phi_monero_wallet_ui_backend";
/// Default approver — the surface that reviews a built transaction and broadcasts it: the same
/// backend.
pub const DEFAULT_APPROVER: &str = "phi_monero_wallet_ui_backend";
/// The app's view, which held both roles before its backend became a core module. A saved
/// roles.json from then still names it, and is read as naming the backend.
pub const FORMER_APP: &str = "phi_monero_wallet_ui";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Caller {
    Unknown,
    HostAnchor,
    Module(String),
    Derived { parent: String, leaf: String },
    Operator(String),
}

impl Caller {
    pub fn is_module(&self, name: &str) -> bool {
        matches!(self, Caller::Module(n) if n == name)
    }
    /// Only a plainly-named module has a name a request can be recorded against.
    pub fn named(&self) -> Option<&str> {
        match self { Caller::Module(n) => Some(n.as_str()), _ => None }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roles {
    pub approvers: Vec<String>,
    pub custodians: Vec<String>,
}

impl Default for Roles {
    fn default() -> Self {
        Self { approvers: vec![DEFAULT_APPROVER.into()], custodians: vec![DEFAULT_CUSTODIAN.into()] }
    }
}

/// One role's holders, as a bare name or a list — `"custodians": "phi_monero_wallet_ui_backend"` is the common case.
#[derive(Deserialize)]
#[serde(untagged)]
enum RoleWire { One(String), Many(Vec<String>) }

impl Default for RoleWire { fn default() -> Self { RoleWire::Many(Vec::new()) } }

impl RoleWire {
    fn into_holders(self) -> Vec<String> {
        let raw = match self { RoleWire::One(s) => vec![s], RoleWire::Many(v) => v };
        let mut out: Vec<String> = Vec::with_capacity(raw.len());
        for n in raw { let n = n.trim().to_string(); if !n.is_empty() && !out.contains(&n) { out.push(n); } }
        out
    }
}

/// `{ approvers?, custodians? }`. Unknown keys are REFUSED: under the total rule a typo'd key
/// would otherwise empty both roles — fail-closed, but silent about why.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RolesWire {
    #[serde(default)]
    approvers: RoleWire,
    #[serde(default)]
    custodians: RoleWire,
}

impl Roles {
    /// Replace both roles from a document. TOTAL, not a patch: a role the document does not
    /// name is held by nobody. A malformed document is refused and the roles in force stay.
    pub fn configure(&mut self, config_json: &str) -> Result<(), String> {
        let v: serde_json::Value = serde_json::from_str(config_json).map_err(|e| format!("bad roles document: {e}"))?;
        if !v.is_object() { return Err("roles document must be an object".into()); }
        let wire: RolesWire = serde_json::from_value(v).map_err(|e| format!("bad roles document: {e}"))?;
        self.approvers = wire.approvers.into_holders();
        self.custodians = wire.custodians.into_holders();
        Ok(())
    }

    /// A saved roles.json, read at load, and whether it named the app's view. The view in it is
    /// its backend now: the view calls nothing here, and `configure` is a custodian call, so a
    /// device upgraded from then would be locked out.
    pub fn read_saved(&mut self, saved: &str) -> Result<bool, String> {
        self.configure(saved)?;
        let mut renamed = false;
        for holders in [&mut self.approvers, &mut self.custodians] {
            let mut out: Vec<String> = Vec::with_capacity(holders.len());
            for n in holders.drain(..) {
                let n = if n == FORMER_APP { renamed = true; DEFAULT_CUSTODIAN.to_string() } else { n };
                if !out.contains(&n) { out.push(n); }
            }
            *holders = out;
        }
        Ok(renamed)
    }

    /// What to log when the file at `path` named the app's view.
    pub fn former_app_note(path: &str) -> String {
        format!(
            "{path} names {FORMER_APP}, the app's view; it is read as {DEFAULT_CUSTODIAN}. \
             Edit the file to name {DEFAULT_CUSTODIAN} to make this permanent."
        )
    }
}

pub fn holds_role(role_holder: &str, caller: &Caller) -> bool {
    !role_holder.is_empty() && caller.is_module(role_holder)
}

/// An EMPTY SET admits nobody — `any` over nothing is false, which is the fail-closed direction.
pub fn holds_any_role(role_holders: &[String], caller: &Caller) -> bool {
    role_holders.iter().any(|h| holds_role(h, caller))
}

/// Custodian-only: everything that takes or reveals the wallet password or a key, plus the
/// network switch — switching networks re-targets which wallet files are addressable at all, so
/// it belongs with opening rather than with spending. A list, so the set is one assertable value.
pub const CUSTODIAN_METHODS: &[&str] = &[
    "open_wallet", "create_wallet", "restore_from_seed", "restore_from_keys",
    "change_password", "reveal_seed", "reveal_view_key", "reveal_tx_key", "set_active_network",
    // Deleting a wallet's files is as much custody as creating them.
    "forget_wallet",
    // Which daemon the wallet talks to is a privacy and trust decision, and it is device-wide:
    // it belongs with opening a wallet, not with spending from one. So is what goes over Tor.
    "set_node_config", "set_tor_use", "set_local_sends",
    // Handing a wallet's duties to a module makes it hot: the person's decision, through the app.
    "grant_automation", "revoke_automation",
];

/// Approver-only: the one decision that moves money. Governs BROADCAST — the engine signed at build.
pub const APPROVER_METHODS: &[&str] = &["confirm_send"];

/// Either role: ending the session is not a secret, but it is not for an arbitrary module either.
pub const SESSION_METHODS: &[&str] = &["close_wallet"];

pub fn custodian_admits(method: &str, custodians: &[String], caller: &Caller) -> bool {
    CUSTODIAN_METHODS.contains(&method) && holds_any_role(custodians, caller)
}

pub fn approver_admits(method: &str, approvers: &[String], caller: &Caller) -> bool {
    APPROVER_METHODS.contains(&method) && holds_any_role(approvers, caller)
}

pub fn session_admits(method: &str, roles: &Roles, caller: &Caller) -> bool {
    SESSION_METHODS.contains(&method)
        && (holds_any_role(&roles.custodians, caller) || holds_any_role(&roles.approvers, caller))
}

/// Requesting a send (build for review): any NAMED module. Never the host anchor.
pub fn requester_admits(caller: &Caller) -> bool {
    caller.named().is_some()
}

/// Withdrawing a send: the module that requested it, or an approver (who may decline anything it
/// was asked to broadcast). Never another requester: request ids are sequential, so letting any
/// named module cancel would let one app withdraw another's payment by guessing `s1`, `s2`, ...
pub fn canceller_admits(requester: &str, approvers: &[String], caller: &Caller) -> bool {
    (!requester.is_empty() && caller.named() == Some(requester)) || holds_any_role(approvers, caller)
}

// ── Automation: a module doing an operator's duties on ONE wallet ────────────────────────────
//
// A custodian grants a named module automation on a named wallet. While the custodian has that
// wallet open, the module may call AUTOMATION_METHODS for it without a password; with payouts in
// its scope it may also confirm the payouts it prepared itself. Per wallet: a grant on one wallet
// admits nothing on another. A wallet with a grant is HOT — its funds are at risk from that
// module — and automation_status says so for the app to show, with Revoke.
//
// Testnet only, and shaped to be replaced: each (wallet, module, method set, expiry) here is one
// per-method capability grant under LOGOS-MODULE-CAPABILITY-AUTHORITY. See docs/automation.md.

const WHY_UNBOUND: &str = "it was granted before a grant named the wallet's own address, so it cannot be tied to this wallet";
const WHY_OTHER_WALLET: &str = "the wallet now stored under that name is not the one it was granted on (a different address)";

/// What a grant lets the module do. `duties`: AUTOMATION_METHODS. `duties+payouts`: those, and
/// confirming its own payouts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope {
    #[serde(rename = "duties")]
    Duties,
    #[serde(rename = "duties+payouts")]
    DutiesPayouts,
}

impl Scope {
    pub fn parse(s: &str) -> Option<Scope> {
        match s { "duties" => Some(Scope::Duties), "duties+payouts" => Some(Scope::DutiesPayouts), _ => None }
    }
    pub fn name(self) -> &'static str {
        match self { Scope::Duties => "duties", Scope::DutiesPayouts => "duties+payouts" }
    }
    pub fn payouts(self) -> bool { self == Scope::DutiesPayouts }
}

/// One module's automation on one wallet. Times are Unix seconds. `address` is the wallet's own
/// primary address when it was granted: a grant is for that wallet, not for whatever is later
/// stored under its name (a wallet deleted outside `forget_wallet` and restored under the same
/// name is another wallet). It is empty only in a grant saved before this field existed, which
/// matches nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub wallet: String,
    pub module: String,
    pub scope: Scope,
    #[serde(default)]
    pub address: String,
    #[serde(rename = "grantedAt")]
    pub granted_at: u64,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

impl Grant {
    /// In force at `now`: no expiry, or not reached yet. An expired grant admits nothing even
    /// before the reactor drops it.
    pub fn live(&self, now: u64) -> bool { self.expires_at.map_or(true, |e| now < e) }

    /// For the wallet open now, whose name and primary address are given: the same name and the
    /// same address. A grant with no address, or an open wallet with none, is never a match.
    pub fn is_for(&self, wallet: &str, address: &str) -> bool {
        !wallet.is_empty() && !address.is_empty() && self.wallet == wallet && self.address == address
    }

    pub fn to_json(&self) -> Value {
        json!({ "wallet": self.wallet, "module": self.module, "scope": self.scope.name(),
                "grantedAt": self.granted_at, "expiresAt": self.expires_at })
    }
}

/// The calls a grant admits, on its wallet only. Custodians may call them too, on any open wallet.
pub const AUTOMATION_METHODS: &[&str] = &[
    "tx_key", "received_outputs", "signed_key_images", "sign_message", "view_secret",
    // Building a payout spends nothing: with `duties` an approver still confirms it.
    "prepare_payout",
];

/// `grant_automation`'s document: `{ wallet, module, scope, expiresAt? }`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantWire {
    wallet: String,
    module: String,
    scope: String,
    #[serde(rename = "expiresAt", default)]
    expires_at: Option<u64>,
}

/// The saved grants (`automation.json`): `{ grants: [Grant] }`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AutomationFile {
    grants: Vec<Grant>,
    /// Grants that reached their end and are kept for the person to see (renew, dismiss). Absent
    /// in a file saved before this existed: it loads as none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    expired: Vec<Grant>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Automation {
    grants: Vec<Grant>,
    /// Grants taken away because the wallet they were for is not the wallet there now (or never
    /// said which it was), with why. Not saved: it is what the app tells the person, once.
    dropped: Vec<Dropped>,
    /// Grants that reached their end, kept (and saved) until the same module is granted that wallet
    /// again, a person revokes or dismisses them, or the wallet is forgotten. They are NOT grants:
    /// no gate reads this list, and nothing here admits anything. Bounded by EXPIRED_KEPT.
    expired: Vec<Grant>,
    /// Grants revoked in memory whose removal could not be written to `automation.json`: the file
    /// still holds them, so they come back at the next start. Not saved. Shown (still hot) until
    /// a save succeeds.
    unsaved: Vec<Grant>,
}

/// A grant that went because it no longer matched its wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dropped {
    pub grant: Grant,
    pub why: String,
}

impl Dropped {
    pub fn to_json(&self) -> Value {
        let mut v = self.grant.to_json();
        v["why"] = json!(self.why);
        v
    }
}

/// How many dropped grants are remembered for the app to show.
const DROPPED_KEPT: usize = 20;

/// How many ended grants are remembered (saved) for the app to show; the oldest go first.
pub const EXPIRED_KEPT: usize = 20;

impl Automation {
    pub fn grants(&self) -> &[Grant] { &self.grants }
    pub fn dropped(&self) -> &[Dropped] { &self.dropped }
    pub fn unsaved(&self) -> &[Grant] { &self.unsaved }
    /// Grants that reached their end. Not in force: see the field.
    pub fn expired(&self) -> &[Grant] { &self.expired }

    fn note_expired(&mut self, grant: Grant) {
        self.expired.retain(|e| !(e.wallet == grant.wallet && e.module == grant.module));
        self.expired.push(grant);
        while self.expired.len() > EXPIRED_KEPT { self.expired.remove(0); }
    }

    /// Forget the ended grants of `module` on `wallet` (`module` empty: every module on it), as a
    /// person's dismissal, a revoke or a forgotten wallet does. Returns how many went.
    pub fn clear_expired(&mut self, wallet: &str, module: &str) -> usize {
        let before = self.expired.len();
        self.expired.retain(|e| !(e.wallet == wallet && (module.is_empty() || e.module == module)));
        before - self.expired.len()
    }

    /// `gone` was revoked but the file could not be written without it.
    pub fn note_unsaved(&mut self, gone: &[Grant]) {
        for g in gone {
            self.unsaved.retain(|u| !(u.wallet == g.wallet && u.module == g.module));
            self.unsaved.push(g.clone());
        }
    }

    /// The file now says what memory says.
    pub fn clear_unsaved(&mut self) { self.unsaved.clear(); }

    fn drop_grant(&mut self, grant: Grant, why: &str) {
        self.dropped.retain(|d| !(d.grant.wallet == grant.wallet && d.grant.module == grant.module));
        self.dropped.push(Dropped { grant, why: why.into() });
        if self.dropped.len() > DROPPED_KEPT { self.dropped.remove(0); }
    }

    /// A saved `automation.json`. Unreadable is refused: the caller then serves no grants, the
    /// fail-closed direction. A grant saved without the wallet's address (before grants carried
    /// one) is no grant: it is dropped, and the person grants it again.
    pub fn from_saved(text: &str) -> Result<Self, String> {
        let f: AutomationFile = serde_json::from_str(text).map_err(|e| format!("bad automation file: {e}"))?;
        let mut a = Self::default();
        for g in f.grants {
            if g.address.is_empty() { a.drop_grant(g, WHY_UNBOUND); } else { a.grants.push(g); }
        }
        // An ended grant never comes back as a grant, and one that a live grant has since replaced
        // is not listed beside it.
        for e in f.expired {
            if !a.grants.iter().any(|g| g.wallet == e.wallet && g.module == e.module) { a.note_expired(e); }
        }
        Ok(a)
    }

    pub fn to_saved(&self) -> String {
        serde_json::to_string_pretty(&AutomationFile { grants: self.grants.clone(), expired: self.expired.clone() })
            .unwrap_or_else(|_| "{\"grants\":[]}".into())
    }

    /// Grant `{ wallet, module, scope, expiresAt? }` at `now` on the wallet whose primary address
    /// is `address`. Granting a module again on the same wallet replaces its grant (scope, expiry,
    /// and when it was granted).
    pub fn grant(&mut self, grant_json: &str, address: &str, now: u64) -> Result<Grant, String> {
        let w: GrantWire = serde_json::from_str(grant_json).map_err(|e| format!("bad grant: {e}"))?;
        let wallet = w.wallet.trim().to_string();
        let module = w.module.trim().to_string();
        if crate::model::bad_wallet_name(&wallet) { return Err("bad wallet name".into()); }
        if module.is_empty() || module.chars().any(char::is_whitespace) { return Err("bad module name".into()); }
        let scope = Scope::parse(&w.scope).ok_or_else(|| format!("unknown scope {:?}: duties or duties+payouts", w.scope))?;
        if let Some(e) = w.expires_at { if e <= now { return Err("expiresAt is not in the future".into()); } }
        let address = address.trim().to_string();
        if address.is_empty() { return Err("the wallet's address is not known".into()); }
        let g = Grant { wallet, module, scope, address, granted_at: now, expires_at: w.expires_at };
        self.grants.retain(|o| !(o.wallet == g.wallet && o.module == g.module));
        self.dropped.retain(|d| !(d.grant.wallet == g.wallet && d.grant.module == g.module));
        // Granting again is the renewal: what had ended is no longer shown as ended.
        self.expired.retain(|e| !(e.wallet == g.wallet && e.module == g.module));
        self.grants.push(g.clone());
        Ok(g)
    }

    /// Revoke `module`'s grant on `wallet`, or every grant on it when `module` is empty. Returns
    /// what went.
    pub fn revoke(&mut self, wallet: &str, module: &str) -> Vec<Grant> {
        let (gone, kept): (Vec<Grant>, Vec<Grant>) = self.grants.drain(..)
            .partition(|g| g.wallet == wallet && (module.is_empty() || g.module == module));
        self.grants = kept;
        gone
    }

    /// The wallet open now has this name and this address: take away every grant on that name made
    /// for another address, and say so in `dropped`. Returns what went. Nothing is dropped for a
    /// wallet that is not open, whose address is not known.
    pub fn drop_mismatched(&mut self, open_wallet: &str, open_address: &str) -> Vec<Grant> {
        if open_wallet.is_empty() || open_address.is_empty() { return Vec::new(); }
        let (gone, kept): (Vec<Grant>, Vec<Grant>) = self.grants.drain(..)
            .partition(|g| g.wallet == open_wallet && g.address != open_address);
        self.grants = kept;
        for g in &gone { self.drop_grant(g.clone(), WHY_OTHER_WALLET); }
        // An ended grant on that name was for another wallet too: not shown as this one's.
        self.expired.retain(|e| !(e.wallet == open_wallet && e.address != open_address));
        gone
    }

    /// Forget what was dropped for `wallet` (empty: every wallet), once the person has seen it.
    pub fn clear_dropped(&mut self, wallet: &str) {
        self.dropped.retain(|d| !wallet.is_empty() && d.grant.wallet != wallet);
    }

    /// Take the grants expired at `now` out of force, keep them as ended (see `expired`); returns
    /// them.
    pub fn expire(&mut self, now: u64) -> Vec<Grant> {
        let (gone, kept): (Vec<Grant>, Vec<Grant>) = self.grants.drain(..).partition(|g| !g.live(now));
        self.grants = kept;
        for g in &gone { self.note_expired(g.clone()); }
        gone
    }

    /// The caller's grant on `wallet`, if it is a plainly-named module holding a live one, for the
    /// wallet open now: `address` is that wallet's primary address, and a grant made for another
    /// (or none) is not held.
    pub fn held(&self, wallet: &str, address: &str, caller: &Caller, now: u64) -> Option<&Grant> {
        let name = caller.named()?;
        self.grants.iter().find(|g| g.module == name && g.live(now) && g.is_for(wallet, address))
    }

    /// The caller's live grants, on any wallet.
    pub fn held_by(&self, caller: &Caller, now: u64) -> Vec<&Grant> {
        match caller.named() {
            Some(n) => self.grants.iter().filter(|g| g.module == n && g.live(now)).collect(),
            None => Vec::new(),
        }
    }

    /// `automation_status()`'s body: every live grant, each `hot: true`; `open` when its wallet
    /// is the one open now, by name and address. A grant for the open wallet's name but another
    /// address is not listed (it is dropped, and shown in `dropped`). `dropped` lists the grants
    /// taken away since the app last cleared them, each with `why`.
    pub fn status_json(&self, now: u64, open_wallet: &str, open_address: &str) -> Value {
        let grants: Vec<Value> = self.grants.iter()
            .filter(|g| g.live(now) && !(g.wallet == open_wallet && !g.is_for(open_wallet, open_address)))
            .map(|g| {
                let mut v = g.to_json();
                v["hot"] = json!(true);
                v["open"] = json!(g.is_for(open_wallet, open_address));
                v
            }).collect();
        let dropped: Vec<Value> = self.dropped.iter().map(Dropped::to_json).collect();
        // Revoked, not yet saved: still hot, as the file would bring each back at the next start.
        let unsaved: Vec<Value> = self.unsaved.iter().filter(|g| g.live(now)).map(|g| {
            let mut v = g.to_json();
            v["hot"] = json!(true);
            v["open"] = json!(g.is_for(open_wallet, open_address));
            v
        }).collect();
        // Ended: those already moved here, and any grant past its end that the reactor has not
        // moved yet (so the app never sees a gap between "live" and "ended"). Never in `grants`.
        let mut ended: Vec<&Grant> = self.expired.iter()
            .filter(|e| !self.grants.iter().any(|g| g.wallet == e.wallet && g.module == e.module && g.live(now)))
            .collect();
        for g in self.grants.iter().filter(|g| !g.live(now)) {
            ended.retain(|e| !(e.wallet == g.wallet && e.module == g.module));
            ended.push(g);
        }
        let expired: Vec<Value> = ended.iter().map(|g| g.to_json()).collect();
        json!({ "grants": grants, "dropped": dropped, "unsaved": unsaved, "expired": expired })
    }
}

/// An automation call on `wallet`: a custodian (any wallet), or a module holding a live grant on
/// that wallet. A method the registry does not name is refused, as everywhere.
pub fn automation_admits(method: &str, wallet: &str, address: &str, custodians: &[String], automation: &Automation, caller: &Caller, now: u64) -> bool {
    AUTOMATION_METHODS.contains(&method)
        && !wallet.is_empty()
        && (holds_any_role(custodians, caller) || automation.held(wallet, address, caller, now).is_some())
}

/// A module confirming a send without the approver role: only a payout (a send bound to a wallet,
/// built by prepare_payout) that it requested itself, on a wallet where it holds a live grant
/// with payouts in scope.
pub fn payout_confirm_admits(requester: &str, payout_wallet: Option<&str>, address: &str, automation: &Automation, caller: &Caller, now: u64) -> bool {
    let Some(wallet) = payout_wallet else { return false };
    !requester.is_empty()
        && caller.named() == Some(requester)
        && automation.held(wallet, address, caller, now).is_some_and(|g| g.scope.payouts())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: &str = "9wq792k9sxVZiLn66S3Qzv8QfmtcwkVXC5U8eyp1";

    fn m(n: &str) -> Caller { Caller::Module(n.into()) }
    fn holders(names: &[&str]) -> Vec<String> { names.iter().map(|s| s.to_string()).collect() }

    #[test]
    fn defaults_admit_the_gui_and_nobody_else() {
        let r = Roles::default();
        assert!(custodian_admits("open_wallet", &r.custodians, &m("phi_monero_wallet_ui_backend")));
        assert!(approver_admits("confirm_send", &r.approvers, &m("phi_monero_wallet_ui_backend")));
        // One GUI holds both by default; every other module holds neither until `configure`
        // says so — including the headless relay, which an operator must enrol on purpose.
        assert!(!custodian_admits("open_wallet", &r.custodians, &m("monero_wallet_cli")));
        assert!(!approver_admits("confirm_send", &r.approvers, &m("monero_wallet_cli")));
        assert!(!custodian_admits("open_wallet", &r.custodians, &m("some_other_module")));
        assert!(custodian_admits("set_tor_use", &r.custodians, &m("phi_monero_wallet_ui_backend")));
        assert!(!custodian_admits("set_tor_use", &r.custodians, &m("monero_wallet_cli")));
        assert!(custodian_admits("set_local_sends", &r.custodians, &m("phi_monero_wallet_ui_backend")));
        assert!(!custodian_admits("set_local_sends", &r.custodians, &m("monero_wallet_cli")));
    }

    // A transaction key proves a payment to anyone it is shown to: a secret, so the custodian's
    // with the password, like the view key. A module with an automation grant has `tx_key`
    // (no password) on its own wallet instead; it does not thereby hold this.
    #[test]
    fn revealing_a_tx_key_with_the_password_is_custodian_only() {
        let r = Roles::default();
        assert!(custodian_admits("reveal_tx_key", &r.custodians, &m("phi_monero_wallet_ui_backend")));
        for who in [m("phi_monero_wallet_ui"), m("zxmr_module"), m("monero_wallet_cli")] {
            assert!(!custodian_admits("reveal_tx_key", &r.custodians, &who), "{who:?}");
        }
        assert!(!custodian_admits("reveal_tx_key", &r.custodians, &Caller::HostAnchor));
        assert!(!approver_admits("reveal_tx_key", &r.approvers, &m("phi_monero_wallet_ui_backend")), "an approval is not custody");
        let mut a = Automation::default();
        a.grant(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties+payouts"}"#, ADDR, 1).unwrap();
        assert!(!custodian_admits("reveal_tx_key", &r.custodians, &m("zxmr_module")), "a grant is not custody");
        assert!(!AUTOMATION_METHODS.contains(&"reveal_tx_key"), "the password form is not an automation call");
    }

    // The app's backend, not its view: the view reaches the wallet only through it.
    #[test]
    fn the_app_backend_not_its_view() {
        let r = Roles::default();
        assert!(custodian_admits("open_wallet", &r.custodians, &m("phi_monero_wallet_ui_backend")));
        assert!(approver_admits("confirm_send", &r.approvers, &m("phi_monero_wallet_ui_backend")));
        for who in [m("phi_monero_wallet_ui"), m("monero_wallet_ui_backend_x"), m("monero_wallet_ui_backends")] {
            assert!(!custodian_admits("open_wallet", &r.custodians, &who), "{who:?}");
            assert!(!approver_admits("confirm_send", &r.approvers, &who), "{who:?}");
            assert!(!session_admits("close_wallet", &r, &who), "{who:?}");
        }
    }

    #[test]
    fn the_host_anchor_is_refused_everywhere_however_roles_are_set() {
        let mut r = Roles::default();
        for method in CUSTODIAN_METHODS { assert!(!custodian_admits(method, &r.custodians, &Caller::HostAnchor)); }
        assert!(!approver_admits("confirm_send", &r.approvers, &Caller::HostAnchor));
        assert!(!session_admits("close_wallet", &r, &Caller::HostAnchor));
        assert!(!requester_admits(&Caller::HostAnchor));
        assert!(!requester_admits(&Caller::Unknown));
        assert!(!canceller_admits("muster", &r.approvers, &Caller::HostAnchor));
        r.configure(r#"{"custodians":["core","capability_module",""]}"#).unwrap();
        assert!(!custodian_admits("open_wallet", &r.custodians, &Caller::HostAnchor), "naming the anchor's aliases grants nothing: it carries no name");
    }

    #[test]
    fn only_the_requester_or_an_approver_may_cancel_a_send() {
        let mut r = Roles::default();
        assert!(canceller_admits("muster", &r.approvers, &m("muster")), "the requester withdraws its own");
        assert!(canceller_admits("muster", &r.approvers, &m("phi_monero_wallet_ui_backend")), "the approver declines what it was asked to broadcast");
        assert!(!canceller_admits("muster", &r.approvers, &m("some_other_module")), "another requester may not withdraw it");
        assert!(!canceller_admits("muster", &r.approvers, &Caller::Derived { parent: "muster".into(), leaf: "x".into() }),
                "a derived caller is not the module it derives from");
        assert!(!canceller_admits("", &r.approvers, &m("some_other_module")), "an unrecorded requester matches nobody");
        r.configure(r#"{"approvers":[]}"#).unwrap();
        assert!(!canceller_admits("muster", &r.approvers, &m("phi_monero_wallet_ui_backend")), "an approver only while it holds the role");
    }

    #[test]
    fn a_method_the_registry_does_not_name_is_refused_even_for_the_holder() {
        let r = Roles::default();
        assert!(!custodian_admits("balances", &r.custodians, &m("phi_monero_wallet_ui_backend")));
        assert!(!custodian_admits("open_walet", &r.custodians, &m("phi_monero_wallet_ui_backend")), "a typo fails closed");
        assert!(!approver_admits("prepare_send", &r.approvers, &m("phi_monero_wallet_ui_backend")), "prepare is a request, not an approval");
    }

    #[test]
    fn roles_are_sets_and_independent() {
        let mut r = Roles::default();
        // The headless relay may hold one role without the other: an operator box that unlocks
        // at boot but must never broadcast is exactly `custodians` without `approvers`.
        r.configure(r#"{"approvers":["phi_monero_wallet_ui"],"custodians":["phi_monero_wallet_ui","monero_wallet_cli"]}"#).unwrap();
        assert!(custodian_admits("open_wallet", &r.custodians, &m("monero_wallet_cli")));
        assert!(!approver_admits("confirm_send", &r.approvers, &m("monero_wallet_cli")), "a custodian is not thereby an approver");
        assert!(approver_admits("confirm_send", &r.approvers, &m("phi_monero_wallet_ui")));
        r.configure(r#"{"approvers":"monero_wallet_cli"}"#).unwrap();
        assert!(approver_admits("confirm_send", &r.approvers, &m("monero_wallet_cli")));
        assert!(!approver_admits("confirm_send", &r.approvers, &m("phi_monero_wallet_ui")), "configure is total: the GUI was not restated");
        assert!(r.custodians.is_empty(), "a role the document does not name is held by nobody");
    }

    #[test]
    fn configure_is_total_and_refuses_unknown_keys() {
        let mut r = Roles::default();
        assert!(r.configure(r#"{"custodian":"x"}"#).is_err(), "the singular spelling is refused, not silently ignored");
        assert_eq!(r, Roles::default(), "a refused document leaves the roles in force");
        assert!(r.configure(r#"[]"#).is_err());
        r.configure(r#"{}"#).unwrap();
        assert!(r.approvers.is_empty() && r.custodians.is_empty(), "an empty document is 'nobody', by design");
        assert!(!custodian_admits("open_wallet", &r.custodians, &m("phi_monero_wallet_ui_backend")));
    }

    #[test]
    fn either_role_may_close_the_session() {
        let mut r = Roles::default();
        assert!(session_admits("close_wallet", &r, &m("phi_monero_wallet_ui_backend")));
        // Both defaults name one GUI, so "either role" is only expressible via configure — cover
        // BOTH branches explicitly or the || in session_admits goes untested.
        r.configure(r#"{"custodians":"monero_wallet_cli"}"#).unwrap();
        assert!(session_admits("close_wallet", &r, &m("monero_wallet_cli")), "a custodian alone may end the session");
        r.configure(r#"{"approvers":"monero_wallet_cli"}"#).unwrap();
        assert!(session_admits("close_wallet", &r, &m("monero_wallet_cli")), "an approver alone may end the session too");
        r.configure(r#"{}"#).unwrap();
        assert!(!session_admits("close_wallet", &r, &m("monero_wallet_cli")), "holding neither role ends nothing");
        assert!(!session_admits("close_wallet", &r, &m("some_other_module")));
        assert!(requester_admits(&m("some_other_module")), "but any named module may ask for a send to be built");
        assert!(!requester_admits(&Caller::Derived { parent: "a".into(), leaf: "b".into() }));
    }

    // A roles.json saved before the backend became a core module names the view, which can call
    // nothing here any more: read at load, it names the backend, so an upgraded device isn't locked
    // out, and the load says so.
    #[test]
    fn a_saved_file_naming_the_view_names_its_backend() {
        let mut r = Roles::default();
        assert!(r.read_saved(r#"{"approvers":["phi_monero_wallet_ui"],"custodians":["phi_monero_wallet_ui","monero_wallet_cli"]}"#).unwrap());
        assert_eq!(r.approvers, holders(&["phi_monero_wallet_ui_backend"]));
        assert_eq!(r.custodians, holders(&["phi_monero_wallet_ui_backend", "monero_wallet_cli"]));
        assert!(custodian_admits("open_wallet", &r.custodians, &m("phi_monero_wallet_ui_backend")));
        assert!(!custodian_admits("open_wallet", &r.custodians, &m("phi_monero_wallet_ui")));
        assert!(r.read_saved(r#"{"custodians":["phi_monero_wallet_ui","phi_monero_wallet_ui_backend"]}"#).unwrap());
        assert_eq!(r.custodians, holders(&["phi_monero_wallet_ui_backend"]));
        assert!(r.read_saved("{").is_err(), "an unreadable file is refused, as configure refuses it");

        // Nothing to say for a file naming the backend.
        assert!(!r.read_saved(r#"{"approvers":["phi_monero_wallet_ui_backend"],"custodians":["monero_wallet_cli"]}"#).unwrap());
        let note = Roles::former_app_note("/data/roles.json");
        assert!(note.contains("/data/roles.json") && note.contains("phi_monero_wallet_ui_backend"), "{note}");
    }

    #[test]
    fn the_registries_do_not_overlap() {
        for c in CUSTODIAN_METHODS { assert!(!APPROVER_METHODS.contains(c) && !SESSION_METHODS.contains(c)); }
        for a in AUTOMATION_METHODS {
            assert!(!CUSTODIAN_METHODS.contains(a) && !APPROVER_METHODS.contains(a) && !SESSION_METHODS.contains(a), "{a}");
        }
        let _ = holders(&["x"]);
    }

    // ── Automation ──────────────────────────────────────────────────────────────────────────

    const T0: u64 = 1_800_000_000;

    fn granted(doc: &str) -> Automation {
        let mut a = Automation::default();
        a.grant(doc, ADDR, T0).unwrap();
        a
    }

    #[test]
    fn granting_and_revoking_automation_is_custodian_only() {
        let mut r = Roles::default();
        for m in ["grant_automation", "revoke_automation"] {
            assert!(custodian_admits(m, &r.custodians, &m_("phi_monero_wallet_ui_backend")), "{m}");
            assert!(!custodian_admits(m, &r.custodians, &m_("zxmr_module")), "the module may not grant itself: {m}");
            assert!(!custodian_admits(m, &r.custodians, &Caller::HostAnchor), "{m}");
        }
        r.configure(r#"{"approvers":"phi_monero_wallet_ui_backend"}"#).unwrap();
        assert!(!custodian_admits("grant_automation", &r.custodians, &m_("phi_monero_wallet_ui_backend")), "an approver alone is not a custodian");
    }

    fn m_(n: &str) -> Caller { Caller::Module(n.into()) }

    #[test]
    fn an_automation_grant_admits_its_module_on_its_wallet_only() {
        let a = granted(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties"}"#);
        let none: Vec<String> = vec![];
        for method in AUTOMATION_METHODS {
            assert!(automation_admits(method, "reserve", ADDR, &none, &a, &m_("zxmr_module"), T0), "{method}");
            assert!(!automation_admits(method, "savings", ADDR, &none, &a, &m_("zxmr_module"), T0), "another wallet: {method}");
            assert!(!automation_admits(method, "reserve", ADDR, &none, &a, &m_("other_module"), T0), "another module: {method}");
            assert!(!automation_admits(method, "reserve", ADDR, &none, &a, &Caller::HostAnchor, T0), "the host: {method}");
            assert!(!automation_admits(method, "reserve", ADDR, &none, &a,
                &Caller::Derived { parent: "zxmr_module".into(), leaf: "x".into() }, T0), "derived: {method}");
            assert!(!automation_admits(method, "", ADDR, &none, &a, &m_("zxmr_module"), T0), "no wallet named: {method}");
        }
        assert!(!automation_admits("open_wallet", "reserve", ADDR, &none, &a, &m_("zxmr_module"), T0), "a grant is not custody");
        assert!(!automation_admits("reveal_seed", "reserve", ADDR, &none, &a, &m_("zxmr_module"), T0), "nor the seed");
        assert!(!automation_admits("tx_kye", "reserve", ADDR, &none, &a, &m_("zxmr_module"), T0), "a typo fails closed");
    }

    #[test]
    fn custodians_may_call_automation_methods_on_any_wallet() {
        let r = Roles::default();
        let a = Automation::default();
        for method in AUTOMATION_METHODS {
            assert!(automation_admits(method, "anything", ADDR, &r.custodians, &a, &m_("phi_monero_wallet_ui_backend"), T0), "{method}");
            assert!(!automation_admits(method, "anything", ADDR, &r.custodians, &a, &m_("zxmr_module"), T0), "no grant: {method}");
        }
    }

    #[test]
    fn a_grant_is_refused_when_malformed() {
        let mut a = Automation::default();
        assert!(a.grant(r#"{"wallet":"r","module":"m","scope":"everything"}"#, ADDR, T0).is_err(), "unknown scope");
        assert!(a.grant(r#"{"wallet":"../r","module":"m","scope":"duties"}"#, ADDR, T0).is_err(), "bad wallet name");
        assert!(a.grant(r#"{"wallet":"","module":"m","scope":"duties"}"#, ADDR, T0).is_err());
        assert!(a.grant(r#"{"wallet":"r","module":"","scope":"duties"}"#, ADDR, T0).is_err(), "no module");
        assert!(a.grant(r#"{"wallet":"r","module":"a b","scope":"duties"}"#, ADDR, T0).is_err());
        assert!(a.grant(r#"{"wallet":"r","module":"m","scope":"duties","expiresAt":1}"#, ADDR, T0).is_err(), "already expired");
        assert!(a.grant(r#"{"wallet":"r","module":"m","scope":"duties","extra":1}"#, ADDR, T0).is_err(), "unknown keys refused");
        assert!(a.grants().is_empty(), "nothing refused was granted");
    }

    #[test]
    fn a_grant_expires_and_then_admits_nothing() {
        let a = granted(&format!(r#"{{"wallet":"reserve","module":"zxmr_module","scope":"duties+payouts","expiresAt":{}}}"#, T0 + 60));
        let none: Vec<String> = vec![];
        assert!(automation_admits("tx_key", "reserve", ADDR, &none, &a, &m_("zxmr_module"), T0 + 59));
        assert!(!automation_admits("tx_key", "reserve", ADDR, &none, &a, &m_("zxmr_module"), T0 + 60), "expired at expiresAt, before any prune");
        assert!(!payout_confirm_admits("zxmr_module", Some("reserve"), ADDR, &a, &m_("zxmr_module"), T0 + 60));
        let mut a = a;
        assert_eq!(a.expire(T0 + 59).len(), 0);
        assert_eq!(a.expire(T0 + 60).len(), 1);
        assert!(a.grants().is_empty());
    }

    // ── Ended grants ────────────────────────────────────────────────────────────────────────

    fn ended_at(end: u64) -> Automation {
        granted(&format!(r#"{{"wallet":"reserve","module":"zxmr_module","scope":"duties+payouts","expiresAt":{end}}}"#))
    }

    /// No gate may count a grant that ended: not the calls, not a payout confirm, not what the
    /// module holds, not the status's `grants`.
    fn assert_not_live(a: &Automation, now: u64) {
        let none: Vec<String> = vec![];
        let who = m_("zxmr_module");
        for method in AUTOMATION_METHODS {
            assert!(!automation_admits(method, "reserve", ADDR, &none, a, &who, now), "{method} admitted by an ended grant");
        }
        assert!(!payout_confirm_admits("zxmr_module", Some("reserve"), ADDR, a, &who, now));
        assert!(a.held("reserve", ADDR, &who, now).is_none());
        assert!(a.held_by(&who, now).is_empty());
        assert!(a.status_json(now, "reserve", ADDR)["grants"].as_array().unwrap().is_empty(), "listed as live");
        assert!(a.status_json(now, "reserve", ADDR)["unsaved"].as_array().unwrap().is_empty());
    }

    #[test]
    fn an_ended_grant_is_listed_as_expired_and_admits_nothing() {
        let mut a = ended_at(T0 + 60);
        assert!(a.status_json(T0 + 59, "reserve", ADDR)["expired"].as_array().unwrap().is_empty(), "not ended yet");
        // At the end, before the reactor has moved it: already listed as ended, never as live.
        assert_not_live(&a, T0 + 60);
        let st = a.status_json(T0 + 60, "reserve", ADDR);
        assert_eq!(st["expired"].as_array().unwrap().len(), 1);
        assert_eq!(st["expired"][0], json!({ "wallet": "reserve", "module": "zxmr_module", "scope": "duties+payouts",
                                              "grantedAt": T0, "expiresAt": T0 + 60 }));
        // After the reactor moved it: the same, once.
        assert_eq!(a.expire(T0 + 61).len(), 1);
        assert!(a.grants().is_empty());
        assert_eq!(a.expired().len(), 1);
        assert_not_live(&a, T0 + 61);
        assert_eq!(a.status_json(T0 + 61, "reserve", ADDR)["expired"].as_array().unwrap().len(), 1);
        // Even a clock that goes back (a wrong clock) does not make it live again.
        assert_not_live(&a, T0);
    }

    #[test]
    fn a_grant_with_no_end_date_never_ends() {
        let mut a = granted(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties"}"#);
        assert!(a.expire(u64::MAX).is_empty());
        let st = a.status_json(u64::MAX, "reserve", ADDR);
        assert!(st["expired"].as_array().unwrap().is_empty());
        assert_eq!(st["grants"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn an_ended_grant_survives_a_restart_and_is_still_not_live() {
        let mut a = ended_at(T0 + 60);
        a.expire(T0 + 61);
        let text = a.to_saved();
        assert!(text.contains("\"expired\""), "{text}");
        let b = Automation::from_saved(&text).unwrap();
        assert_eq!(b, a);
        assert_not_live(&b, T0 + 61);
        assert_eq!(b.status_json(T0 + 61, "reserve", ADDR)["expired"][0]["expiresAt"], T0 + 60);
        // A file written before the reactor moved it (the grant is still under `grants`): ended too.
        let c = Automation::from_saved(&ended_at(T0 + 60).to_saved()).unwrap();
        assert_not_live(&c, T0 + 61);
        assert_eq!(c.status_json(T0 + 61, "reserve", ADDR)["expired"].as_array().unwrap().len(), 1);
        // A hand-written file that lists the same grant as ended and in force: the one in force wins,
        // and an entry in `expired` is never read as a grant.
        let both = format!(r#"{{"grants":[{{"wallet":"reserve","module":"zxmr_module","scope":"duties","address":"{ADDR}","grantedAt":{T0}}}],
            "expired":[{{"wallet":"reserve","module":"zxmr_module","scope":"duties","address":"{ADDR}","grantedAt":1,"expiresAt":2}}]}}"#);
        let d = Automation::from_saved(&both).unwrap();
        assert!(d.expired().is_empty());
        assert_eq!(d.grants().len(), 1);
        let only = format!(r#"{{"grants":[],"expired":[{{"wallet":"reserve","module":"zxmr_module","scope":"duties+payouts","address":"{ADDR}","grantedAt":1}}]}}"#);
        assert_not_live(&Automation::from_saved(&only).unwrap(), T0);
    }

    #[test]
    fn a_file_saved_before_ended_grants_still_loads() {
        let old = format!(r#"{{"grants":[{{"wallet":"reserve","module":"zxmr_module","scope":"duties","address":"{ADDR}","grantedAt":{T0},"expiresAt":{}}}]}}"#, T0 + 5);
        let a = Automation::from_saved(&old).unwrap();
        assert_eq!(a.grants().len(), 1);
        assert!(a.expired().is_empty());
        assert!(a.status_json(T0, "reserve", ADDR)["expired"].as_array().unwrap().is_empty());
        // And a file with none ended is written the old way, so an older module reads it.
        assert!(!a.to_saved().contains("expired"));
    }

    #[test]
    fn granting_the_module_again_clears_what_ended() {
        let mut a = ended_at(T0 + 60);
        a.expire(T0 + 61);
        a.grant(r#"{"wallet":"reserve","module":"other_module","scope":"duties"}"#, ADDR, T0 + 62).unwrap();
        assert_eq!(a.expired().len(), 1, "another module's grant does not clear it");
        a.grant(&format!(r#"{{"wallet":"reserve","module":"zxmr_module","scope":"duties","expiresAt":{}}}"#, T0 + 1000), ADDR, T0 + 62).unwrap();
        assert!(a.expired().is_empty());
        let st = a.status_json(T0 + 62, "reserve", ADDR);
        assert!(st["expired"].as_array().unwrap().is_empty());
        assert_eq!(st["grants"].as_array().unwrap().len(), 2);
        // A refused grant clears nothing.
        let mut b = ended_at(T0 + 60);
        b.expire(T0 + 61);
        assert!(b.grant(r#"{"wallet":"reserve","module":"zxmr_module","scope":"nope"}"#, ADDR, T0 + 62).is_err());
        assert_eq!(b.expired().len(), 1);
    }

    #[test]
    fn dismissing_an_ended_grant_names_the_module_or_the_whole_wallet() {
        let mut a = ended_at(T0 + 60);
        a.grant(&format!(r#"{{"wallet":"reserve","module":"other_module","scope":"duties","expiresAt":{}}}"#, T0 + 60), ADDR, T0).unwrap();
        a.grant(&format!(r#"{{"wallet":"savings","module":"zxmr_module","scope":"duties","expiresAt":{}}}"#, T0 + 60), ADDR, T0).unwrap();
        a.expire(T0 + 61);
        assert_eq!(a.expired().len(), 3);
        assert_eq!(a.clear_expired("reserve", "zxmr_module"), 1);
        assert_eq!(a.clear_expired("reserve", "zxmr_module"), 0, "nothing left to dismiss");
        assert_eq!(a.clear_expired("reserve", ""), 1, "empty module: every one on the wallet");
        assert_eq!(a.expired().len(), 1);
        assert_eq!(a.expired()[0].wallet, "savings", "another wallet's is untouched");
    }

    #[test]
    fn a_wallet_under_the_name_at_another_address_inherits_no_ended_grant() {
        let mut a = ended_at(T0 + 60);
        a.expire(T0 + 61);
        a.drop_mismatched("reserve", ADDR);
        assert_eq!(a.expired().len(), 1, "same wallet: kept");
        a.drop_mismatched("savings", OTHER);
        assert_eq!(a.expired().len(), 1, "another name: kept");
        a.drop_mismatched("reserve", OTHER);
        assert!(a.expired().is_empty(), "the name now holds another wallet");
    }

    #[test]
    fn the_ended_list_is_bounded_and_keeps_the_newest() {
        let mut a = Automation::default();
        for i in 0..(EXPIRED_KEPT + 5) {
            a.grant(&format!(r#"{{"wallet":"w{i}","module":"zxmr_module","scope":"duties","expiresAt":{}}}"#, T0 + 10), ADDR, T0).unwrap();
        }
        a.expire(T0 + 10);
        assert_eq!(a.expired().len(), EXPIRED_KEPT);
        assert!(a.expired().iter().any(|g| g.wallet == format!("w{}", EXPIRED_KEPT + 4)), "newest kept");
        assert!(!a.expired().iter().any(|g| g.wallet == "w0"), "oldest gone");
        assert!(Automation::from_saved(&a.to_saved()).unwrap().expired().len() <= EXPIRED_KEPT);
        // A hand-made file with too many is cut on load, not refused.
        let many: Vec<String> = (0..EXPIRED_KEPT + 10).map(|i| format!(
            r#"{{"wallet":"w{i}","module":"m","scope":"duties","address":"{ADDR}","grantedAt":1,"expiresAt":2}}"#)).collect();
        let big = Automation::from_saved(&format!(r#"{{"grants":[],"expired":[{}]}}"#, many.join(","))).unwrap();
        assert_eq!(big.expired().len(), EXPIRED_KEPT);
    }

    #[test]
    fn a_module_confirms_only_its_own_payouts_and_only_with_payouts_in_scope() {
        let duties = granted(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties"}"#);
        let payouts = granted(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties+payouts"}"#);
        let z = m_("zxmr_module");
        assert!(payout_confirm_admits("zxmr_module", Some("reserve"), ADDR, &payouts, &z, T0), "its own payout, payouts granted");
        assert!(!payout_confirm_admits("zxmr_module", Some("reserve"), ADDR, &duties, &z, T0), "duties alone confirm nothing");
        assert!(!payout_confirm_admits("other_module", Some("reserve"), ADDR, &payouts, &z, T0), "another module's payout");
        assert!(!payout_confirm_admits("zxmr_module", Some("savings"), ADDR, &payouts, &z, T0), "a payout from a wallet it holds no grant on");
        assert!(!payout_confirm_admits("zxmr_module", None, ADDR, &payouts, &z, T0), "a plain send, not a payout");
        assert!(!payout_confirm_admits("", Some("reserve"), ADDR, &payouts, &z, T0));
        assert!(!payout_confirm_admits("zxmr_module", Some("reserve"), ADDR, &payouts, &Caller::HostAnchor, T0));
    }

    #[test]
    fn revoking_ends_automation_at_once() {
        let mut a = granted(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties+payouts"}"#);
        a.grant(r#"{"wallet":"reserve","module":"relay_module","scope":"duties"}"#, ADDR, T0).unwrap();
        a.grant(r#"{"wallet":"savings","module":"zxmr_module","scope":"duties"}"#, ADDR, T0).unwrap();
        let none: Vec<String> = vec![];
        let gone = a.revoke("reserve", "zxmr_module");
        assert_eq!(gone.len(), 1);
        assert!(!automation_admits("tx_key", "reserve", ADDR, &none, &a, &m_("zxmr_module"), T0));
        assert!(!payout_confirm_admits("zxmr_module", Some("reserve"), ADDR, &a, &m_("zxmr_module"), T0));
        assert!(automation_admits("tx_key", "savings", ADDR, &none, &a, &m_("zxmr_module"), T0), "its grant on another wallet stays");
        assert!(automation_admits("tx_key", "reserve", ADDR, &none, &a, &m_("relay_module"), T0), "another module's grant stays");
        assert_eq!(a.revoke("reserve", "").len(), 1, "an empty module revokes every grant on the wallet");
        assert_eq!(a.grants().len(), 1);
        assert!(a.revoke("reserve", "").is_empty(), "revoking nothing is not an error");
    }

    #[test]
    fn granting_again_replaces_the_grant() {
        let mut a = granted(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties+payouts"}"#);
        a.grant(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties"}"#, ADDR, T0 + 5).unwrap();
        assert_eq!(a.grants().len(), 1);
        assert_eq!(a.grants()[0].scope, Scope::Duties, "narrowed");
        assert_eq!(a.grants()[0].granted_at, T0 + 5);
        assert!(!payout_confirm_admits("zxmr_module", Some("reserve"), ADDR, &a, &m_("zxmr_module"), T0 + 5));
    }

    #[test]
    fn automation_status_marks_every_grant_hot() {
        let mut a = granted(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties+payouts"}"#);
        a.grant(&format!(r#"{{"wallet":"savings","module":"zxmr_module","scope":"duties","expiresAt":{}}}"#, T0 + 10), ADDR, T0).unwrap();
        let st = a.status_json(T0, "reserve", ADDR);
        let g = st["grants"].as_array().unwrap();
        assert_eq!(g.len(), 2);
        assert!(g.iter().all(|g| g["hot"] == true), "a wallet with a grant is hot");
        let reserve = g.iter().find(|g| g["wallet"] == "reserve").unwrap();
        assert_eq!(reserve["module"], "zxmr_module");
        assert_eq!(reserve["scope"], "duties+payouts");
        assert_eq!(reserve["grantedAt"], T0);
        assert_eq!(reserve["expiresAt"], Value::Null);
        assert_eq!(reserve["open"], true);
        let savings = g.iter().find(|g| g["wallet"] == "savings").unwrap();
        assert_eq!(savings["open"], false);
        assert_eq!(savings["expiresAt"], T0 + 10);
        assert_eq!(a.status_json(T0 + 10, "", ADDR)["grants"].as_array().unwrap().len(), 1, "an expired grant is not listed");
    }

    #[test]
    fn saved_grants_round_trip_and_a_torn_file_is_refused() {
        let mut a = granted(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties+payouts","expiresAt":1900000000}"#);
        a.grant(r#"{"wallet":"savings","module":"zxmr_module","scope":"duties"}"#, ADDR, T0).unwrap();
        let text = a.to_saved();
        assert!(!text.contains("password"), "a grant holds no secret");
        assert_eq!(Automation::from_saved(&text).unwrap(), a);
        assert!(Automation::from_saved("{").is_err());
        assert!(Automation::from_saved(r#"{"grants":[{"wallet":"r","module":"m","scope":"all","grantedAt":1}]}"#).is_err(), "unknown scope");
        assert!(Automation::from_saved(r#"{"grants":[],"approvers":[]}"#).is_err(), "unknown keys refused");
    }

    const OTHER: &str = "5Bgq1zD8vWkYTKQqexPVCnrDBr2xwjM3Xjjw9LgF";

    #[test]
    fn a_grant_is_for_the_wallet_at_its_address_not_the_name() {
        let a = granted(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties+payouts"}"#);
        let none: Vec<String> = vec![];
        let z = m_("zxmr_module");
        assert_eq!(a.grants()[0].address, ADDR, "the grant records the wallet's own address");
        assert!(automation_admits("tx_key", "reserve", ADDR, &none, &a, &z, T0));
        // A wallet deleted outside forget_wallet and restored under the name has another address.
        for method in AUTOMATION_METHODS {
            assert!(!automation_admits(method, "reserve", OTHER, &none, &a, &z, T0), "{method}: another wallet under the name");
            assert!(!automation_admits(method, "reserve", "", &none, &a, &z, T0), "{method}: no wallet open");
        }
        assert!(payout_confirm_admits("zxmr_module", Some("reserve"), ADDR, &a, &z, T0));
        assert!(!payout_confirm_admits("zxmr_module", Some("reserve"), OTHER, &a, &z, T0), "nor confirm its payout");
        assert!(!payout_confirm_admits("zxmr_module", Some("reserve"), "", &a, &z, T0));
    }

    #[test]
    fn a_grant_needs_the_wallets_address() {
        let mut a = Automation::default();
        assert!(a.grant(r#"{"wallet":"r","module":"m","scope":"duties"}"#, "", T0).is_err());
        assert!(a.grant(r#"{"wallet":"r","module":"m","scope":"duties"}"#, "  ", T0).is_err());
        assert!(a.grant(r#"{"wallet":"r","module":"m","scope":"duties","address":"x"}"#, ADDR, T0).is_err(),
                "the address is the backend's to read, not the caller's to name");
        assert!(a.grants().is_empty());
    }

    #[test]
    fn a_grant_saved_without_an_address_is_no_grant() {
        let old = r#"{"grants":[{"wallet":"reserve","module":"zxmr_module","scope":"duties+payouts","grantedAt":1800000000},
                                {"wallet":"savings","module":"relay_module","scope":"duties","address":"4Aaa","grantedAt":1800000000}]}"#;
        let a = Automation::from_saved(old).unwrap();
        assert_eq!(a.grants().len(), 1, "the grant that names no address is dropped on load");
        assert_eq!(a.grants()[0].wallet, "savings");
        let none: Vec<String> = vec![];
        // Whatever address the open wallet has, the old grant is never a match.
        for open in [ADDR, OTHER, "4Aaa"] {
            assert!(!automation_admits("tx_key", "reserve", open, &none, &a, &m_("zxmr_module"), T0));
            assert!(!payout_confirm_admits("zxmr_module", Some("reserve"), open, &a, &m_("zxmr_module"), T0));
        }
        assert_eq!(a.dropped().len(), 1);
        assert_eq!(a.dropped()[0].grant.module, "zxmr_module");
        let st = a.status_json(T0, "reserve", ADDR);
        assert_eq!(st["grants"].as_array().unwrap().len(), 1);
        assert_eq!(st["dropped"][0]["wallet"], "reserve");
        assert!(st["dropped"][0]["why"].as_str().unwrap().contains("cannot be tied"), "{st}");
        // The person grants again, and it holds.
        let mut a = a;
        a.grant(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties"}"#, ADDR, T0).unwrap();
        assert!(automation_admits("tx_key", "reserve", ADDR, &none, &a, &m_("zxmr_module"), T0));
        assert!(a.dropped().is_empty(), "granting again answers what was dropped");
    }

    #[test]
    fn a_grant_for_another_wallet_under_the_name_is_dropped_and_said() {
        let mut a = granted(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties+payouts"}"#);
        a.grant(r#"{"wallet":"savings","module":"zxmr_module","scope":"duties"}"#, OTHER, T0).unwrap();
        // The same wallet open: nothing goes.
        assert!(a.drop_mismatched("reserve", ADDR).is_empty());
        // Nothing open, or no address known: nothing goes either, so a closed wallet keeps its grant.
        assert!(a.drop_mismatched("", "").is_empty());
        assert!(a.drop_mismatched("reserve", "").is_empty());
        assert_eq!(a.grants().len(), 2);
        // Another wallet under the same name: its grant goes, the other wallet's stays.
        let gone = a.drop_mismatched("reserve", OTHER);
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].wallet, "reserve");
        assert_eq!(a.grants().len(), 1);
        assert_eq!(a.grants()[0].wallet, "savings");
        let none: Vec<String> = vec![];
        assert!(!automation_admits("tx_key", "reserve", OTHER, &none, &a, &m_("zxmr_module"), T0));
        let st = a.status_json(T0, "reserve", OTHER);
        assert_eq!(st["dropped"].as_array().unwrap().len(), 1);
        assert_eq!(st["dropped"][0]["module"], "zxmr_module");
        assert!(st["dropped"][0]["why"].as_str().unwrap().contains("different address"));
        // The status never lists a grant that does not match the open wallet, even before a drop.
        let mut b = granted(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties"}"#);
        let listed = b.status_json(T0, "reserve", OTHER);
        assert!(listed["grants"].as_array().unwrap().is_empty(), "{listed}");
        assert_eq!(b.status_json(T0, "reserve", ADDR)["grants"][0]["open"], true);
        assert_eq!(b.status_json(T0, "", "")["grants"][0]["open"], false, "a closed wallet's grant stays listed, not open");
        b.drop_mismatched("reserve", OTHER);
        // Granting it again on the new wallet answers the notice.
        b.grant(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties"}"#, OTHER, T0).unwrap();
        assert!(b.dropped().is_empty());
        assert!(automation_admits("tx_key", "reserve", OTHER, &none, &b, &m_("zxmr_module"), T0));
    }

    #[test]
    fn the_address_is_saved_and_a_large_expiry_is_an_integer() {
        let end: u64 = 4_102_444_800; // 2100-01-01
        let a = granted(&format!(r#"{{"wallet":"reserve","module":"zxmr_module","scope":"duties","expiresAt":{end}}}"#));
        let text = a.to_saved();
        assert!(text.contains(&format!("\"expiresAt\": {end}")), "an integer, not a float: {text}");
        assert!(!text.contains("e+") && !text.contains(&format!("{end}.0")), "{text}");
        assert!(text.contains(ADDR));
        assert_eq!(Automation::from_saved(&text).unwrap(), a);
        assert_eq!(a.status_json(T0, "reserve", ADDR).to_string().contains(&format!("\"expiresAt\":{end}")), true);
        // A float is not an expiry: refused, never rounded.
        let mut b = Automation::default();
        assert!(b.grant(&format!(r#"{{"wallet":"r","module":"m","scope":"duties","expiresAt":{end}.0}}"#), ADDR, T0).is_err());
        assert!(b.grant(r#"{"wallet":"r","module":"m","scope":"duties","expiresAt":4.1024448e9}"#, ADDR, T0).is_err());
        assert!(b.grant(r#"{"wallet":"r","module":"m","scope":"duties","expiresAt":18446744073709551615}"#, ADDR, T0).is_ok(), "u64 max parses");
    }

    #[test]
    fn a_revoke_that_could_not_be_saved_stays_listed_until_it_is() {
        let mut a = granted(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties+payouts"}"#);
        a.grant(r#"{"wallet":"reserve","module":"relay_module","scope":"duties"}"#, ADDR, T0).unwrap();
        let none: Vec<String> = vec![];
        let gone = a.revoke("reserve", "zxmr_module");
        a.note_unsaved(&gone);
        // Memory has revoked it: it admits nothing now ...
        assert!(!automation_admits("tx_key", "reserve", ADDR, &none, &a, &m_("zxmr_module"), T0));
        assert!(automation_admits("tx_key", "reserve", ADDR, &none, &a, &m_("relay_module"), T0));
        // ... but the file still holds it, so the status says it is still there, hot.
        let st = a.status_json(T0, "reserve", ADDR);
        assert_eq!(st["grants"].as_array().unwrap().len(), 1);
        assert_eq!(st["unsaved"].as_array().unwrap().len(), 1);
        assert_eq!(st["unsaved"][0]["module"], "zxmr_module");
        assert_eq!(st["unsaved"][0]["hot"], true);
        assert_eq!(st["unsaved"][0]["open"], true);
        // Noting it twice lists it once; saving clears it.
        a.note_unsaved(&gone);
        assert_eq!(a.unsaved().len(), 1);
        a.clear_unsaved();
        assert!(a.status_json(T0, "reserve", ADDR)["unsaved"].as_array().unwrap().is_empty());
    }

    #[test]
    fn a_grant_does_not_touch_the_roles() {
        // configure stays total over the two roles, and a grant is not one of them: the module
        // holding automation is neither custodian nor approver.
        let r = Roles::default();
        let a = granted(r#"{"wallet":"reserve","module":"zxmr_module","scope":"duties+payouts"}"#);
        assert!(!custodian_admits("open_wallet", &r.custodians, &m_("zxmr_module")));
        assert!(!approver_admits("confirm_send", &r.approvers, &m_("zxmr_module")));
        assert!(!session_admits("close_wallet", &r, &m_("zxmr_module")));
        assert_eq!(a.held_by(&m_("zxmr_module"), T0).len(), 1);
        assert!(a.held_by(&Caller::HostAnchor, T0).is_empty());
    }
}
