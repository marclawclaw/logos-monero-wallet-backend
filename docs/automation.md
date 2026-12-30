# Automation: a module doing an operator's Monero duties

**Testnet only.** A wallet the backend serves for automation is **hot: its funds are at risk**
from the module it is granted to. This page says what the backend checks, what it does not, and
how it moves to Logos core's per-method capability grants before mainnet.

## Why

A node module such as zXMR's `zxmr_module` runs an operator's Monero duties unattended: it proves
the reserve wallet's payments (transaction keys), lists its outputs with their key images, signs
key images and messages with its keys, reveals its view key, and pays redemptions and handovers.
Today it calls `phi_monero_wallet_core_module` directly and needs the wallet password for most of it.
The automation path lets it do the same through this backend, without the password, on one
wallet, for as long as the person who holds that wallet allows.

## Roles

| role | who | may |
|---|---|---|
| custodian | `custodians` (default `phi_monero_wallet_ui_backend`, the wallet app) | open, create, restore, change password, reveal, network and node settings, forget, **grant and revoke automation**, and every automation call on any open wallet |
| approver | `approvers` (default the wallet app) | `confirm_send` any send |
| requester | any named module | `prepare_send`, and `cancel_send` its own |
| **automation** | a module named in a grant, **per wallet** | the automation calls on that wallet; with payouts, `confirm_send` its own payouts |

Custodians and approvers are sets of module names, from `roles.json` or `configure`, unchanged.
Automation is not one of them: it is a list of grants in `automation.json` in the backend's
instance directory, made and revoked by a custodian. `configure` does not touch it.

A grant is `{ wallet, module, scope, grantedAt, expiresAt? }` (Unix seconds), and it also records the
wallet's own primary `address` (saved in `automation.json`; not part of the request):

- `scope: "duties"` admits `tx_key`, `received_outputs`, `signed_key_images`, `sign_message`,
  `view_secret` and `prepare_payout` on `wallet`. A payout it prepares waits for an approver.
- `scope: "duties+payouts"` also admits `confirm_send` for a payout that the same module
  prepared on the same wallet, and nothing else: not another module's payout, not a plain
  `prepare_send`, not another wallet's.
- `expiresAt`, if given, ends it: at `expiresAt` it admits nothing (no grace), and the reactor
  drops it within seconds, cancels its unbroadcast payouts and emits `automation_changed`.
  `expiresAt` is an integer. A float (`4102444800.0`, `4.1024448e9`) is refused, not rounded.
  No `expiresAt` is no end date. The wallet app's default is 90 days and it always sends the date
  explicitly (so a grant forgotten by its owner stops by itself); the backend adds none.
- **A grant that ended is kept and shown**, not forgotten. When the reactor drops it, it moves to
  `expired` (saved in `automation.json`, so it survives a restart) and stays listed until the same
  module is granted that wallet again, a person calls `revoke_automation` for it (this dismisses
  it), or the wallet is forgotten. It is a record, not a grant: no gate reads that list, `grants`
  never contains it, and it admits nothing, before or after a reload. At most 20 are kept, the
  oldest first out. An older `automation.json` without `expired` loads as none. A wallet restored
  under the same name at another address does not inherit it.
- One grant per (wallet, module); granting again replaces it, **its expiry included**: a caller
  that is renewing a grant and means to keep its expiry sends `expiresAt` again (the wallet app
  does, and shows it). Several modules may hold grants
  on one wallet, and one module on several wallets. A grant on one wallet admits nothing on
  another.

**A grant is for a wallet, not for a name.** A wallet name is a file name, and a wallet deleted
outside `forget_wallet` (by hand, or by a restore over it) and made again under the same name is
another wallet. So `grant_automation` takes the wallet's primary address from the engine and
needs the wallet to be the one open now (`open the wallet first` otherwise: the app only grants
on the wallet the person has unlocked). Every automation call, `confirm_send` for a payout and
`automation_status` then require the open wallet to have that address as well as that name. A
grant whose wallet name is open under another address is dropped within a few seconds (and at
once on the next call that would use it), its unbroadcast payouts are cancelled, and
`automation_status` lists it under `dropped` with `why`, until it is granted again or the module
restarts. A grant saved before grants carried an address is no grant: on load it is dropped the
same way (`dropped`, and a log line), and the person grants again. A closed wallet's grant is
kept, as it is not known to have changed.

Granting does not open anything. The person opens the wallet in the app (with the password), as
always; while it is open, the grant acts. When the app closes it, or opens another, the
automation calls on it are refused (`wallet <name> is not open`). Forgetting the wallet drops
its grants.

## How "without the password" works

The engine checks the password on `revealViewKey`, `revealTxKey`, `exportSignedKeyImages` and
`signMessage`. marclawclaw's fork of it (branch `automation`) adds `…Unlocked(wallet, …)` forms of
those and of `receivedOutputs`, which:

- answer `phi_monero_wallet_backend` only, by the caller identity the host reports
  (`logos::currentCaller()`); the host and every other module get `not authorized`;
- act only on `wallet`, the wallet open now, checked under the engine's wallet lock, so a wallet
  closed or swapped between the backend's check and the call is refused, not read.

The alternative was the backend holding the password in memory for an automated wallet. That
would put the password in a second module, for as long as the grant lasts; the fork's change
keeps it in the engine and needs nothing from the backend but the wallet's name.

## Payouts

`prepare_payout(wallet, { address, amount | amountXmr, priority?, accountIndex? })` builds a
send like `prepare_send`, bound to `wallet` (the engine refuses to build it from another), and
records `requester`, `payout: true` and `wallet` on it. When the build comes back the backend
checks it is exactly **one** transaction paying exactly `amount` to `address`. Anything else
fails the send and disposes the transaction.

The check is needed. wallet2's `create_transaction` (monero_c `createTransaction` →
`WalletImpl::createTransactionMultDest` → `wallet2::create_transactions_2`) **can split** a
transfer into several transactions when one would be too large, as with many small inputs. The
engine reports how many as `txCount`. When a payout is refused for this, consolidate the
wallet's outputs and ask again. The amount is never reduced to pay the fee (the engine has no
subtract-fee option), and change always goes back to the same wallet: wallet2 sends it to the
spending account's primary address, and the engine takes no change address.

One send is in flight at a time, so a payout and a person's send wait for each other. A preview
expires after 120 s, as any.

## State for the app

- `automation_status()` → `{ ok, grants: [{ wallet, module, scope, grantedAt, expiresAt, hot: true, open }],
  dropped: [{ wallet, module, scope, grantedAt, expiresAt, why }], unsaved: [grant],
  expired: [{ wallet, module, scope, grantedAt, expiresAt }] }`.
  Every live grant is `hot: true`; `open` says its wallet (name and address) is open now, which is
  when it can act. `dropped` is what was taken away because the wallet under its name is not the
  one it was granted on; the app says so.
  `expired` is what ended (see Roles); a grant past its end appears there from the second it ends,
  even before the reactor has moved it, and never in `grants`.
- The event `automation_changed(payload)` carries the same body (`grants`, `dropped`, `unsaved`,
  `expired`) on every grant, revoke, expiry, dismissal, and forget that dropped grants.
- The app shows **Hot · automated by \<module\>** on each wallet with a grant, and **Revoke**,
  which calls `revoke_automation(wallet, module)`. That stops the grant at once and cancels the
  module's payouts on the wallet that have not reached broadcast. A payout already broadcasting
  is past stopping.
- **What revoking cannot undo.** A module that held `duties` may keep the wallet's view key (it
  keeps seeing what the wallet receives, and with the key images it saw, what it spends) and
  anything it already signed or sent. Revoking stops what it can do from now on, not what it
  already has. The app says so next to Revoke, and on the sheet that grants.
- **A revoke that could not be saved.** The revoke takes effect at once, in memory. If
  `automation.json` cannot be written, the reply carries a `warning` (the grant comes back when the
  module restarts), `automation_status` lists the grant under `unsaved` (still `hot`), and the
  module tries the write again every few seconds and on the next `revoke_automation` for any
  wallet; once it is written `unsaved` is empty and `automation_changed` says so. The app keeps
  the hot badge on an `unsaved` grant and shows the warning.

## The testnet trust model, plainly

This adds a gate in front of the automation calls. It does not make the wallet safe from a
module that wants to misbehave, because of what is still open around it:

1. **Any module can still call the engine's reads directly.** `status`, `balance`, `address`,
   `history` and `listWallets` check no caller. The password forms of the reveal and sign calls
   check the password, not the caller, so a module that has the password can use them.
   **Spending is not open any more.** With the engine at the revision below (its commit "Only
   phi_monero_wallet_backend may build, send or delete"), `create_transaction`,
   `commit_transaction`, `dispose_transaction` and `deleteWallet` answer `phi_monero_wallet_backend`
   only, by the caller the host reports, as the `…Unlocked` calls do, so no other module can
   build or relay a transaction past the backend's approver. They took no password once a wallet
   was open and checked no caller before that, so before it **any module could spend from an open
   wallet**; an engine older than that revision still lets it. The command line (the host) is
   refused too unless the engine's process is started with `MONERO_WALLET_CORE_ALLOW_HOST=1`,
   which the engine's doctests and tools set and a real install does not. Still open to any
   caller, and no spend: `close_wallet` and `rescan` (a closed wallet can be spent from by no
   one, and automation stops), and opening, creating and restoring, which need the wallet's
   password.
2. **`configure` is ungated.** Any module can name itself custodian, and then grant itself
   automation, or open wallets whose passwords it has.
3. **Roles and grants are self-declared module names.** The backend and the engine trust the
   name the host reports for the caller. A module installed under another's name is that
   module. The engine's `…Unlocked` calls trust that the caller named `phi_monero_wallet_backend`
   is this backend.
4. `automation.json` is a plain file in the backend's instance directory. Anything that can
   write there can grant.

**Can a module holding `duties` reach a spend?** Not through those calls, read in the engine
(`src/wallet_runtime.cpp`) and in the wallet library it wraps (monero 0.18.5.4's `wallet2.cpp`):

- `view_secret` returns the secret view key: it sees every output the wallet receives, never
  moves one. It is kept after a revoke.
- `signed_key_images` returns each received output's key image with its signature by that
  output's key: it shows which outputs are spent (so, with the view key, what the wallet sends)
  and builds no transaction.
- `sign_message` is wallet2's `sign` with the spend key over a hash that starts with the fixed
  tag `MoneroMessageSignature`, the signature mode and the wallet's public keys, followed by the
  text. A transaction input is a ring signature over a transaction's own hash, so one of these
  signatures is not a transaction's. What it does give is the wallet's signature on any text the
  module chooses: it can make the wallet vouch for that text to anyone who checks it. That is the
  reason `sign_message` is in `duties`.
- None of them takes or returns a transaction handle, and a spend takes `create_transaction` and
  `commit_transaction` (above), which the module cannot call. `prepare_payout` builds one through
  the backend, and `confirm_send` for it needs an approver, or `duties+payouts` for its own.

**Does `commit_transaction` refuse a handle built on a wallet since closed or swapped?** Yes. A
pending transaction lives in the engine's map under a handle id (`tx1`, `tx2`, …, never reused).
Closing a wallet empties that map, a wallet cannot be opened while another is open, and `commit`
looks the handle up in the map under the wallet lock, so a handle from a wallet since closed is
`unknown txHandle`. (Read from the code; not exercised against a live wallet.)

What the gate does give: no password in the automated module; a module confined to the calls it
needs, on the wallets it was granted, until revoked or expired; a state the app can show; and one
place (the wallet app) where a person grants and revokes.

**Why that is acceptable on testnet.** Testnet and regtest XMR have no value, and a testnet node
runs a set of modules its operator chose. Item 1 is true with or without this work. The design
replaces the practice it targets, a module holding the wallet password and calling the engine
with it, which gives the module the seed as well. And each piece maps onto a capability grant
(below), so mainnet changes who enforces the check, not its shape.

**Not for mainnet.** Nothing here may protect mainnet funds until the items above are closed
by Logos core's capability authority.

## Mainnet: per-method capability grants

LOGOS-MODULE-CAPABILITY-AUTHORITY (raw spec, slug 312;
[`docs/logos-core/raw/spec-module-capability-authority.md`](https://github.com/logos-co/logos-lips/blob/f4f83471/docs/logos-core/raw/spec-module-capability-authority.md)
in logos-co/logos-lips) defines grants with per-method provider access, expiry and revocation,
enforced by the Runtime. The migration:

- **The automation calls become their own interface contract** on the backend
  (`tx_key`, `received_outputs`, `signed_key_images`, `sign_message`, `view_secret`,
  `prepare_payout`, and a payout confirm). A grant can then name exactly that subset: §3.1 says
  an implementation that needs a separately visible subset of a contract MUST expose it as its
  own interface contract.
- **Each `grant_automation` becomes an `issue_grant`** (§6). `target` is the automation
  module's instance. `scopes` is one `provider_access_scope` (§3.1): `contract` the automation
  interface, `providers` this backend's instance, `actions` call, and `access.methods` the
  scope's methods (`duties`: the six; `duties+payouts`: those and the confirm). `expires_at` is
  the grant's `expiresAt`, with the spec's no-grace expiry. `revoke_automation` becomes
  `revoke_grant`, `automation_status` becomes `list_grants` (§6), and `automation_changed`
  becomes `grant_changed_event` (§8). The Runtime enforces the method set at the
  provider-side invocation boundary (§3.1, §12), so the backend's `AUTOMATION_METHODS` check
  becomes defence in depth.
- **The wallet stays the backend's check.** Provider access constrains methods and events,
  not argument values, so "this wallet only" is not expressible as a method grant. The backend
  keeps a map from grant to wallet and checks the Runtime-authenticated consumer (§2, a
  module-instance address, not a self-declared name) against it. An alternative is one backend
  instance per automated wallet, with the grant's `providers` naming it.
- **The engine is granted to the backend only.** The engine's `…Unlocked` calls, and its send
  tickets, go to an interface whose provider access active policy grants to the backend's
  instance alone. That closes item 1, and with it the engine's own caller check, which then
  becomes defence in depth.
- **The wallet app is the consent path.** Active policy lets only the wallet app's backend
  (`phi_monero_wallet_ui_backend`) issue grants on the automation interface. The person sees the
  hot-wallet warning and confirms there before the app calls `issue_grant`, and Revoke calls
  `revoke_grant`. Under §6, the authority to call `issue_grant` does not itself permit a
  grant; policy must allow that issuer to issue that scope to that target.
- **`configure` and the roles follow.** The custodian and approver roles become grants on the
  backend's custodial and approval methods, issued under protected local configuration or the
  same consent path. That closes items 2 and 3, and `automation.json` goes (item 4).

## Calls

| call | who | reply |
|---|---|---|
| `grant_automation({ wallet, module, scope, expiresAt? })` (the open wallet; no `expiresAt`: no end date; also clears that module's ended grant) | custodian | `{ ok, grant: { wallet, module, scope, grantedAt, expiresAt } }` |
| `revoke_automation(wallet, module)` (`module` empty: all on the wallet; also dismisses ended grants it names) | custodian | `{ ok, revoked: [grant], cancelled: [requestId], warning? }` |
| `automation_status()` | anyone | `{ ok, grants: [{ wallet, module, scope, grantedAt, expiresAt, hot: true, open }], dropped: [{ wallet, module, scope, grantedAt, expiresAt, why }], unsaved: [{ …grant, hot: true, open }], expired: [{ wallet, module, scope, grantedAt, expiresAt }] }` |
| `tx_key(wallet, txid)` | automation on `wallet`, custodian | `{ ok, txid, txKey }` |
| `reveal_tx_key(password, txid)` (the open wallet; not an automation call) | custodian | `{ ok, txid, txKey }` |
| `received_outputs(wallet)` | automation on `wallet`, custodian | `{ ok, outputs: [{ index, txid, outputIndex, pubKey, keyImage, amount, account, subaddrIndex, spent, frozen, unlocked, blockHeight, globalIndex }] }` |
| `signed_key_images(wallet)` | automation on `wallet`, custodian | `{ ok, offset, signedKeyImages: [{ keyImage, signature }] }` (every output) |
| `sign_message(wallet, address, message)` | automation on `wallet`, custodian | `{ ok, address, signature }` (`SigV2…`; `address` empty: the primary) |
| `view_secret(wallet)` | automation on `wallet`, custodian | `{ ok, viewKey, address }` |
| `prepare_payout(wallet, { address, amount \| amountXmr, priority?, accountIndex? })` | automation on `wallet`, custodian | `{ ok, requestId }`; then `send_status` |
| `confirm_send(requestId)` | approver; or the payout's requester with `duties+payouts` on its wallet | as before |

`reveal_tx_key` is the person's form, for the wallet app: the engine's `revealTxKey`, which
re-checks the password, as `reveal_view_key` is. A grant does not admit it.

A refusal by the gate is `{ ok: false, error: "not authorized" }`; every other failure is
`{ ok: false, error }`. Amounts are decimal strings of atomic units. `send_status` and
`list_sends` also report `payout` and `wallet`, and `caller_identity` reports the caller's own
grants as `automation`.
