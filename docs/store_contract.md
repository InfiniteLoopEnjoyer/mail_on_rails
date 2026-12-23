# The store contract

The IMAP server (the `mail_on_rails_imap` gem, extracted to a sibling repo)
never touches the database (or Rails) directly. It is constructed with a
**store** and talks to the world only through it. This document is the
contract that store must honor; the executable version is the shared test
suite the gem carries (`MailOnRails::Imap::Store::Contracts`), which runs
against the gem's production store (`Store::Http`, HTTP-backed — the daemon
holds no database credentials), this app's Active Record adapter behind the
imap endpoints (`MailOnRails::Store::ImapBackend`), and the gem's
dependency-free reference implementation (`MailOnRails::Imap::Store::Memory`).

> **The in-process SMTP server has a store contract of its own**
> (`MailOnRails::Smtp::Store::Contracts::Smtp`, in
> `lib/mail_on_rails/smtp/store/contracts.rb`), honored by the Active
> Record implementation `MailOnRails::Store::SmtpBackend` and the
> dependency-free `MailOnRails::Smtp::Store::Memory`. The trust-boundary
> details (header stamping, forged-header stripping) live with the
> backend and its tests
> (`test/lib/mail_on_rails/store/smtp_stamping_test.rb`).

## Ground rules

- **Plain values only.** Every return is built from hashes, arrays,
  strings, integers, and nil — never Active Record objects. Symbol keys.
- **Error envelope.** A method that fails returns
  `{ error: "<human message>", code: <symbol> }` instead of its normal
  shape. Every method may return `code: :internal` for unexpected
  failures; method-specific codes are listed below. Stores must not raise
  into protocol code.
- **Thread safety.** Stores are called concurrently from many connection
  threads. Implementations must be safe under concurrent calls.
- **Blocking is fine.** Calls run inline on the connection thread; there
  is no async contract.

## IMAP store interface

### `log(level, message)`

Route a message to the host's logging. `level` is a symbol
(`:debug`/`:info`/`:warn`/`:error`). Returns nil. Must never raise.

### `authenticate(email, password, ip: nil, source: nil)`

Check credentials against the account base. `ip` is the mail client's
address as the edge saw it, used for throttling (below); it is optional,
and a store must behave sanely without it. `source` names the calling
edge (`"imap"`/`"smtp"`) for the app's attempt log; it must never affect
the verdict, and a store is free to ignore it.

Returns `{ account_id:, email: }` — both non-nil on success (`email`
normalized as stored), both nil on failure (unknown account, wrong
password). Email lookup is case-insensitive and ignores surrounding
whitespace. A throttled attempt returns
`{ account_id: nil, email: nil, throttled: true, retry_after: <seconds> }`.

`account_id` below is the id returned by `authenticate`. `mailbox_id`
comes from `select_mailbox`. Mailbox name matching: `INBOX` is
case-insensitive (per RFC 3501); all other names are exact. A new account
has at least `INBOX`.

Flags are arrays of IMAP system-flag strings (`"\\Seen"`, `"\\Deleted"`,
…), stored per message, order not significant.

### Brute-force throttling

A store must refuse credential checks for an address or an account that
has failed too often, in two independent scopes: per source IP and per
account. This is separate from any per-connection cap the protocol server
applies — that one bounds a single connection, this one bounds an
attacker who hangs up and dials again, which is the only bound that
actually matters.

Requirements, in the order they matter:

- Once throttled, **the correct password is still refused.** Otherwise an
  attacker who guesses right on attempt 500 still wins.
- The check runs **before** the password comparison, so a blocked caller
  costs an indexed lookup rather than a KDF. This is a CPU-exhaustion
  control as much as a credential-guessing one.
- `scram_credentials` is refused the same way. Salt and iteration count
  are all a SCRAM client receives before proving anything, and they are
  enough to grind a password offline.
- Throttling is scoped: blocking one identity must not lock out everyone
  else, or the control becomes a denial-of-service tool.
- A successful login clears that **account's** counter. The IP counter is
  left alone, so one lucky guess doesn't restore an attacker's budget.
- Attempts made *during* a block must not extend it, or an attacker could
  pin a shared address (or someone else's account) indefinitely.
- Serving a block restores the full budget, rather than leaving the
  counter at the limit where the next failure re-blocks immediately —
  that difference is a throttle versus an endless lockout for a user
  whose own device is retrying a stale password.
- A refused attempt is not counted in either scope. Hammering an
  already-blocked account must not climb the source's counter (one
  target, nearly always a stale client, and escalating to an address
  block would hit everyone else behind it), and a blocked source must
  not be able to push accounts toward blocks (that would turn the
  throttle into a lockout tool). The scopes still trip independently
  across *different* targets, which is what stops a blocked account
  being used as a shield: every fresh address is adjudicated normally
  and feeds the address counter.

Limits, windows and block durations are the implementation's to choose;
the contract suite discovers them rather than assuming any. The app's
implementation is `AuthThrottle` (counters in the database, so the IMAP
daemon's worker Ractors and the in-process SMTP server share one budget
and it survives a restart); `Store::Memory` mirrors the semantics in a
Hash.

### `record_auth_failure(email, ip: nil, source: nil)`

Count one failed credential check that the store did not adjudicate
itself. SCRAM proofs are verified in the daemon against verifier
material, so the store never sees those failures — without this, SCRAM
would be an unthrottled path around the `authenticate` throttle. Returns
`{}`.

A store that hands out reservations (see `scram_credentials`) also takes
`reservation:` here. What the reservation already counted (the source's
scope) is not counted a second time; the account's scope is counted now,
and the failure is logged and put to the automatic ban once, like any
other.

**The server reports every reserved exchange that does not end in a
verified proof**, not only a wrong proof: once `scram_credentials`
returned a `reservation:` and the server-first message went out, the
session calls

    record_auth_failure(user, ip:, source:, reservation:)

exactly once (`Store::WithSource` supplies `source:`) when the client
cancels the exchange (`*`), when the connection ends (EOF, a read
timeout, the session's deadline or lifetime) before the client-final
message, and when that message is malformed. It then forgets the
reservation, so a later teardown does not report it again. An exchange
nobody finished is a failed login from that source: unreported, it would
be counted against the source and yet appear in no attempt log and earn
no ban.

### `record_auth_success(email, reservation: nil)` — optional

The other end of a reserved SCRAM exchange: the proof verified, so the
failure counted up front is given back and the account's counter
cleared, as `authenticate` does for a right password. Optional: the
servers ask for reservations only when the store responds to this
method, so a store without it (the memory stores) is called exactly as
before. Returns `{}`.

### `record_closed_connection(info)` — optional

Persist one closed connection for the Rails UI's history section (both
protocols; the SMTP server calls it too). `info` is a plain-values hash
assembled by the server's close path: `protocol:, ip:, port:, role:,
connected_at:, closed_at:, duration_seconds:` plus the session's
`live_info` fields (`user:, state:, tls:, helo:, messages:`). When the
session captured a transcript (`smtp_trace_capture` on and the session
ended abnormally) the payload also carries `transcript:` and
`close_reason:`, which the Rails store persists as a linked
`SessionTranscript` row. A connection that did no mail work and that the
peer (not a kick or a shutdown) ended carries `idle:` — the shape it had,
from the session's `idle_reason` (`silent`, `greeting_only`, `tls_only`,
`no_transaction`, `no_auth`, `held_after_login_attempt`,
`held_after_mail_from`) or `tls_handshake_failed` for an implicit-TLS
handshake that never produced a session. The Rails store records it on
the history row and counts it toward the `idle_auto_ban` setting.
One more value comes from the SMTP session: `rcpt_probe`, for a
connection it closed after more than `SmtpServer::MAX_REFUSED_RECIPIENTS`
refused recipients and that delivered no message.

Trying counts as work, so a session that sent a login command or a MAIL
FROM is not idle when the peer then goes away. The two `held_*` reasons
are the exception: the peer tried, nothing came of it, and it then **sat
on the connection until one of the server's own bounds ended it**. That
is how every slot of a listener was once held by sessions no automatic
ban counted. A session reports

- `held_after_login_attempt` when it saw an AUTH / AUTHENTICATE / LOGIN
  command, the store never adjudicated one (no `authenticate` verdict, no
  `record_auth_failure` or `record_auth_success` call; a command refused
  before the store was asked, such as a LOGIN before TLS, is the usual
  case), nobody is logged in, and the session was ended by a bound;
- `held_after_mail_from` (SMTP, MX listeners) when it saw MAIL FROM, no
  RCPT TO was ever accepted on the connection, no message was accepted,
  and the session was ended by a bound.

"Ended by a bound" is: the read timeout, the STARTTLS handshake timeout,
the pre-authentication deadline, or the lifetime reaper. The session
knows the first three; for the last, `Netserv::Server` sets
`session.reaped = true` (when the session has the writer) before it asks
for `idle_reason`. A session with an adjudicated login attempt reports
nil as before: that attempt is the auth throttle's and `auth_auto_ban`'s
business.
Optional:
servers call it behind `respond_to?`, so a store without it (the memory
stores) simply keeps no history. Best-effort — must never raise into
the connection teardown. Returns `{}`.

### `banned_cidrs()` — optional

The admin ban list as an array of IP/CIDR strings (both protocols; the
SMTP server calls it too). The accept-side `Netserv::Denylist` polls it
at most once per its TTL and drops matching connections before any
banner. Optional: the server checks `respond_to?` at construction, so a
store without it leaves the denylist off. Fail-soft on the reader's
side: any non-array result (the AR store returns `db`'s error hash on a
database problem) keeps the denylist's last good list, and unparseable
entries are skipped.

### `banned_cidrs_stamp()` — optional

A cheap fingerprint of that list (the AR store returns row count, newest
id and newest write). The denylist asks for it first and skips reading
and re-parsing the list while the fingerprint is unchanged: with an
automatic ban setting on, strangers decide how long the list is. Any
value that compares with `==` will do; a store without the method, or a
non-array result, makes the denylist read the list every time.

### `known_sources()` — optional

The sources the listeners' connection caps keep room for, as
`{ logins: [...], deliveries: [...] }`: two arrays of throttle keys (the
address for IPv4, `"<network>/64"` for IPv6). `logins` are sources with
a successful login within the lookback (`honeypot_collateral_days` in
the AR store; connection history plus sessions open right now, canary
accounts aside), `deliveries` those that delivered mail in that time.
`Netserv::KnownSources` reads it on the OpsSync tick, at most once per
its TTL, and the accept path's `ConnLimiter` asks it for each peer's
standing: a login (or `login_allowed_networks`, or a local address) is
`:trusted` and may use every slot; a delivery alone is `:known` and
shares the slots not kept back (`conn_reserve_percent`) at the ordinary
per-address cap; anyone else shares them at `max_conn_per_unknown_ip`.
Optional: a store without it (the memory stores) leaves every source
`:trusted`, which is the caps as they were. Any other result (the AR
store's error hash) keeps the reader's last good lists.

### `login_allowed_cidrs()` / `login_allowed_cidrs_stamp()` — optional

The networks a login may come from, as an array of IP/CIDR strings, and
its fingerprint - the same pair as `banned_cidrs`, read by a
`Netserv::LoginAllowlist`. Unlike the ban list this is not the
servers' business: the AR store consults it itself inside
`authenticate` and `scram_credentials` and fails a login from outside
whatever the password (a wrong-password result; decoy SCRAM material),
so the attempt is throttled, logged (`outside_allowlist`, or
`outside_allowlist_right_password`) and auto-banned like any other
failure. Nothing is refused at accept. An empty array means "no
restriction". The AR store returns the imported ranges of the
`login_allowed_countries` setting plus `login_allowed_networks`. While
the listed countries have no imported ranges they contribute nothing:
with no networks set the array is empty (nothing refused), with networks
set those are enforced and a login refused in that state is throttled
and logged but not put to the automatic ban, since it may be from a
listed country. The only peers never refused are those in the
`login_allowlist_exempt_networks` setting (loopback by default; private
and container addresses are not exempt) and canary accounts.

### Ops state: `sync_ops_state`, `pending_kicks`, `ack_kick`, `prune_stale_listeners`, `remove_listener` — optional

Each server runs a `Netserv::OpsSync` thread that projects its live
picture into the database so an admin UI in *another process* can show
it, and that carries commands back. All five are optional (checked with
`respond_to?`), best-effort, and only ever called from that thread —
never from the accept path or a connection thread. A store without them
(the memory stores) still gets the tick's change detection and the
`on_connection_activity` hook; it just keeps no rows.

- `sync_ops_state(listener:, connections: nil, lockouts: nil)` — every
  tick. `listener` is `{ listener_id:, protocol:, pid:, hostname:,
  ports:, max_connections:, ready:, started_at: }` and must be upserted
  (it is the heartbeat). `connections` (the `Server#connections` rows,
  each carrying `connection_id:`) and `lockouts` (`{ ip => locked_until
  Time }`) are passed only when the picture changed, otherwise `nil` =
  leave the rows alone. Returns `{}`.
- `pending_kicks(protocol)` — unprocessed, unexpired kick commands for
  this protocol as `[ { id:, ip: }, ... ]`; the server drops matching
  sessions and calls `ack_kick(id, kicked:, processed_by:)`.
- `prune_stale_listeners(stale_after)` — sweep listeners (and their
  rows) that stopped heartbeating `stale_after` seconds ago; returns
  `{ pruned: n }`.
- `remove_listener(listener_id)` — clean shutdown: drop this listener's
  projection immediately.

Bans need no command row: the server kicks live sessions its denylist
(`banned_cidrs`) now matches on every tick.

### Settings are deliberately not part of the store contract

Runtime configuration (`MailOnRails::Settings`) reaches the servers
through its own host-provided callable (`Settings.store`, wired by the
engine to `Setting.override_rows`), not through this contract. Settings
are process-global rather than per-protocol, and threading them through
the store would force both memory stores and every test double to fake a
`settings_snapshot` method. A store-free process (the protocol test
suites, fuzzing) simply resolves settings from ENV/defaults.

### `scram_credentials(email, ip: nil, source: nil)`

SCRAM-SHA-256 verifier material (RFC 5802/7677) for the daemon's
AUTHENTICATE exchange: `{ account_id:, email:, salt_base64:,
iterations:, stored_key_base64:, server_key_base64: }`. Never returns
the password. For an unknown account, or one whose credentials haven't
been derived (the app derives them at password-set time; bcrypt digests
can't be converted), a store MUST return verifier-*shaped* decoy
material with `account_id: nil` - deterministic per username so the
AUTHENTICATE exchange is byte-identical to a real account's and cannot
be used as a username oracle; the proof against that material never
verifies. (`code: :notfound` is still tolerated by the server for an
older store, but must not be produced by a new one.) Returns
`{ throttled: true, retry_after: }` instead of any material when the
caller is throttled. `source` names the auth surface (`"imap"` /
`"smtp"`) exactly as for `authenticate`; `Store::WithSource` supplies it,
and a throttled refusal is logged under it. A store may omit the keyword
(the vendored memory stores do); the wrapper then calls without it.

`reserve: true` (passed only to a store that has `record_auth_success`)
counts the exchange as a failed attempt **against its source** before
any material is handed out, so parallel exchanges from one source each
see the others in that source's budget. The result then carries
`reservation:`, an opaque value the server hands back through
`record_auth_success` when the proof verifies and through
`record_auth_failure` in every other case (see there: a wrong proof, a
cancelled exchange, a connection that ends first).

The account's scope is deliberately not counted up front. The verdict is
the client's to withhold, and a count against the account for exchanges
nobody finishes would let a couple of addresses keep any mailbox blocked
for everyone else. It is counted when the failure is reported. An
exchange that is never reported (the daemon died mid-exchange) therefore
costs its own source's budget and nothing else; the price is that
exchanges in flight from different addresses do not see each other in
the account's budget until their verdicts land.

### `list_mailboxes(account_id)`

`{ mailboxes: [<name>, ...] }`, sorted by name.

A store holding a `Quarantine` mailbox of flagged malware SHOULD keep it
out of every IMAP operation, not just `LIST`: `select_mailbox`,
`status`, `append`, and any `copy`/`move`/`rename` targeting it by name
resolve to `code: :notfound` (and `create_mailbox` to `:exists`), so a
client can neither read the infected bytes nor move them out, and cannot
tell the name from one that was never created. Review happens in the web
UI. (The in-memory reference store has no quarantine concept, so this is
backend policy, not a shape every store must implement.)

### `create_mailbox(account_id, name)`

`{}` on success. `code: :exists` if a mailbox by that name exists
(including `inbox` vs `INBOX`). `code: :cannot` with a fixed,
client-safe reason when the store's own naming rules refuse the name
(the AR store's `Mailbox` validation: control characters, edge
whitespace, length, depth); the IMAP server answers `NO [CANNOT]`.

### `delete_mailbox(account_id, name)`

`{}` on success, removing the mailbox and its messages (not its
children in the `/` hierarchy — RFC 3501 DELETE is exact-name).
`code: :notfound` for an unknown mailbox. The IMAP server refuses
`DELETE INBOX` before calling this.

### `rename_mailbox(account_id, from, to)`

`{}` on success. Renames the mailbox **and** every child under
`from/` in the `/` hierarchy, keeping messages and UIDs intact.
`code: :notfound` for an unknown source, `code: :exists` when the
target name is taken, `code: :cannot` when the new name - or the name a
child would end up with - breaks the store's naming rules (nothing is
renamed in that case). The IMAP server refuses `RENAME INBOX` before
calling this.

### `select_mailbox(account_id, name)`

`{ mailbox_id:, name:, uid_validity:, uid_next:, highest_modseq:,
messages: [[uid, flags, modseq], ...] }` with messages in ascending UID
order and `name` in its stored form. `code: :notfound` for an unknown
mailbox.

UID semantics (RFC 3501): UIDs start at 1 per mailbox, strictly ascend,
and are never reused; `uid_next` is the UID the next stored message will
receive; `uid_validity` is fixed at mailbox creation.

Modseq semantics (RFC 7162 CONDSTORE): every content mutation — delivery,
flag change, expunge — claims the mailbox's next mod-sequence;
`highest_modseq` never regresses and is always ≥ every message's
`modseq`. Per-message modseqs ascend with delivery order.

### `refresh_mailbox(account_id, mailbox_id)` — optional

The same hash as `select_mailbox`, found by id, carrying the mailbox's
current name; `{ code: :notfound }` once the mailbox is gone or when it
is not that account's. The session uses it on NOOP, CHECK and each IDLE
poll, so that a selected mailbox another session renamed is followed
and one that was deleted ends the session, where a lookup by name could
hand back a different mailbox created under the old name. A store
without the call is asked by name and its answer is used only when the
id still matches.

### `status(account_id, name)`

`{ messages:, unseen:, uid_next:, uid_validity:, highest_modseq: }`
(counts as integers; `unseen` = messages without `\Seen`).
`code: :notfound` for an unknown mailbox.

### `fetch(mailbox_id, uids, with_raw)`

`{ messages: [{ uid:, flags:, internal_date:, size:, modseq: }, ...] }`
in ascending UID order, silently skipping unknown UIDs (an unknown
`mailbox_id` yields an empty list). `internal_date` is a Unix epoch
integer; `size` the stored byte size. When `with_raw` is true each entry
also carries `raw:` with the full stored message bytes.

Entries also carry `email_id:` (RFC 8474 EMAILID, content-derived),
`thread_id:` (RFC 8474 THREADID, resolved at delivery time from the
message's References/In-Reply-To ancestry, scoped account-wide: a reply
adopts the thread of any stored ancestor, otherwise the id derives
deterministically from the chain's root reference so a thread converges
even when messages arrive out of order), and `saved_date:` (RFC 8514,
epoch integer). Both object ids use the RFC 8474 objectid grammar.

### `store_flags(mailbox_id, uids, mode, flags)`

Mode `"+"` adds, `"-"` removes, `"="` replaces. Returns
`{ messages: [[uid, new_flags, modseq], ...] }` for each matched message,
where `modseq` reflects the flag change just applied.

### `append(account_id, mailbox_name, raw, flags, internal_date_epoch)`

Store a message. Bare LFs in `raw` are normalized to CRLF before storage;
`size` reflects the normalized bytes. `internal_date_epoch` nil means a
server-chosen default (the Active Record store falls back to the
message's Date header, then now). Returns `{ uid:, uid_validity: }`.
`code: :notfound` for an unknown mailbox; `code: :overquota` when the
write would exceed the account's storage quota (the IMAP server renders
it as `NO [OVERQUOTA]`, RFC 5530).

The app's adapter additionally virus-scans `raw` (on by default —
`SMTP_CLAMAV_ADDR` defaults to the clamav accessory, `""` disables):
an infected upload is refused
with `code: :infected` (the IMAP server renders any error envelope as
`NO APPEND failed: <error>`); a scanner outage stores the message in
place flagged `unscanned` rather than refusing — the client is an
authenticated user writing their own Sent/Drafts copies.

### `expunge(mailbox_id, uids = nil)`

Permanently removes messages flagged `\Deleted`. With `uids: nil` every
`\Deleted` message goes; with a uid list (UID EXPUNGE, RFC 4315) removal
is restricted to `\Deleted` messages whose uid is in the list — listed
uids without `\Deleted` are ignored. Returns
`{ uids: [<removed uid>, ...] }` in ascending order (empty when nothing
was flagged).

### `copy(mailbox_id, uids, dest_name)`

Copy messages (bytes, flags, internal date) into `dest_name` on the same
account, assigning fresh UIDs in the destination. Returns
`{ uid_validity:, src_uids:, dest_uids: }` (`uid_validity` of the
destination; the two uid arrays correspond pairwise, ascending source
order). `code: :notfound` for an unknown destination; `code: :overquota`
when the copies would exceed the account's storage quota.

### `move(mailbox_id, uids, dest_name)`

Like `copy`, but atomically removes the source messages in the same
operation (RFC 6851 MOVE) — a failure must leave each message in
exactly one mailbox. Same return shape and `:notfound` semantics as
`copy`.

### `search_text(mailbox_id, query, scope)` — optional

TEXT/BODY search pushdown. Optional: the IMAP server calls it behind
`respond_to?`; without it (and for queries an index can't express —
strings with no word characters) the server falls back to fetching raw
bytes and scanning for an RFC-exact substring itself.

`scope` is `"text"` (whole message) or `"body"` (body only, never the
header). Returns `{ uids: [...] }` ascending; an unknown mailbox yields
`{ uids: [] }`.

Matching must be case-insensitive and hit at least whole words of the
query (all of them, in any order or position) in the covered text:
scope `"text"` covers at least the subject, the address headers, and
the body's plain text; scope `"body"` covers the body only and must
never match text that appears only in headers. A store may match more
generously — the memory store does exact RFC 3501 substrings over the
raw bytes — but on PostgreSQL the app's adapter matches word-level
against a tsvector (the Dovecot-style FTS trade-off: `TEXT "budget"`
always finds "budget", `TEXT "udge"` may not). On MySQL/SQLite it uses
a case-insensitive substring match over the extracted columns — more
generous, as the contract allows.

### `search_header(mailbox_id, field, query)` — optional

Header-field search pushdown for `FROM`/`TO`/`SUBJECT` (and their
`HEADER FROM` / `HEADER TO` / `HEADER SUBJECT` spellings). Optional: the
IMAP server calls it behind `respond_to?`, so it need only fetch raw
bytes for the header fields a store can't index; without it those keys
fall back to a raw scan like any other `HEADER` field.

`field` is the lowercased field name (`"from"`, `"to"`, `"subject"`);
`query` is the substring to find. Returns `{ uids: [...] }` ascending,
case-insensitive; an unknown mailbox or an unindexed field yields
`{ uids: [] }` (the server then falls back to a raw scan for that key,
so returning empty is always safe). Matching must be case-insensitive
and RFC 3501 substring over the field value. The memory store matches
the decoded header value exactly; the app's PostgreSQL/MySQL/SQLite
adapter matches over the extracted `subject` / `from_address` /
`to_addresses` columns — i.e. the **addresses**, not RFC 5322 display
names (the documented trade-off: `FROM "alice@example.com"` matches,
`FROM "Alice"` may not).

### `search_meta(mailbox_id, field, value)` — optional

Column-comparison pushdown for the SEARCH keys that test one stored
attribute: `LARGER`/`SMALLER`, `BEFORE`/`ON`/`SINCE`, `OLDER`/`YOUNGER`,
`SAVEDBEFORE`/`SAVEDON`/`SAVEDSINCE`, `EMAILID`, `THREADID`. Optional:
the IMAP server calls it behind `respond_to?`; without it those keys
page through every message's metadata in the selected mailbox, which
is work proportional to mailbox size for each SEARCH (the reason the
pushdown exists - a stolen password can repeat `SEARCH SINCE
1-Jan-1970` at will).

`field` is `"size"` (bytes), `"internal_date"` or `"saved_date"` (epoch
seconds), `"email_id"` or `"thread_id"`. `value` is an integer `Range`
for the first three - inclusive or exclusive end, beginless or endless
- or the exact id string for the last two. Returns `{ uids: [...] }`
ascending; an unknown mailbox or field yields `{ uids: [] }`. The
memory store compares in Ruby; the app's adapter issues one `where`
over the `size` / `internal_date` / `created_at` / `email_object_id` /
`thread_id` columns.

### Bounds on the search and flag calls

`search_text`, `search_header` and `search_meta` may return
`{ error:, code: :limit }` for a query the store cancelled for running
too long; the session answers `NO [LIMIT]`. The session sends at most
`ImapServer::MAX_SEARCH_STORE_KEYS` different store-answered keys per
command, and never a search string over 1,024 bytes, with a NUL, or
that is not valid UTF-8.

`store_flags` and `append` return `{ error:, code: :limit }` for a
write that would take a message past 32 keywords or 1,024 keyword bytes
in total (system flags do not count); `store_flags` then changes no
message.

### `quota(account_id)` — optional

Storage accounting for IMAP QUOTA (RFC 2087/9208). Optional: the IMAP
server advertises `QUOTA QUOTA=RES-STORAGE` and accepts
`GETQUOTA`/`GETQUOTAROOT` only when the store responds to it. Returns
`{ used_bytes:, limit_bytes: }` — `used_bytes` is the sum of stored
message sizes (CRLF-normalized) across the account, `limit_bytes` nil
means no quota is configured (the server then reports an empty resource
list for the root).

A store with quotas must refuse `append` and `copy` with
`code: :overquota` when the write would push `used_bytes` past
`limit_bytes`. `move` within the account is net-zero and stays exempt —
a full account must still be able to file mail into Trash. Contract
hosts provide `apply_quota(account_id, bytes)` so the suite can set a
limit however the implementation stores it.

### `expunged_since(mailbox_id, since_modseq)`

QRESYNC (RFC 7162): the uids expunged (by expunge or move) after
`since_modseq`, from per-mailbox tombstones. In the normal case the
store returns `{ uids: [...], complete: true }`.

Tombstone history is bounded; when `since_modseq` predates the retained
history the store must instead return `complete: false` with the
over-approximation of every uid ever allocated but no longer present
(correct because uids are never reused). That fallback set is reported
as **`{ ranges: [[lo, hi], ...], complete: false }`** — sorted,
inclusive, disjoint `[lo, hi]` gaps between the present uids up to
`uid_next` — never as a materialized `uids:` array, so a mailbox with a
large `uid_next` cannot turn one resync into a multi-million-element
allocation. Build it with `MailOnRails::Imap::Store.missing_uid_ranges`
(shared helper); the server expands the ranges into a VANISHED set
itself. An unknown mailbox yields `{ uids: [], complete: true }`.

## Conformance

Include `MailOnRails::Imap::Store::Contracts::Imap` (from the gem) in a
Minitest class, provide `build_store(**limits)` and
`create_account(email:, password:)`, and the suite asserts everything
above that is observable through the interface.

## The SMTP trust boundary

Inbound mail enters Action Mailbox through `SmtpBackend#smtp_store`, which
**strips any forged `X-Original-To` / `Return-Path` / `X-MailOnRails-*`
headers and stamps the authoritative values** the live SMTP connection
knows (`Return-Path`, one `X-Original-To` per envelope recipient,
`X-MailOnRails-Authenticated`, `X-MailOnRails-Client-Ip`,
`X-MailOnRails-Helo`). `MailroomMailbox` trusts exactly those headers to
route recipients and to feed the app-side checks — SPF/DKIM/DMARC via the
rspamd accessory (`MailOnRails::RspamdAnalyzer`, using the stamped IP /
HELO / envelope sender) and virus scanning via ClamAV
(`MailOnRails::ClamavScanner`). The SMTP session's own connection-time
SPF/DKIM/DMARC results stay a connection-time gate and are deliberately
not forwarded as headers; the mailroom recomputes every verdict itself.

`smtp_store` also carries two envelope facts the session recorded for the
relay path, both keyword arguments a store must accept:
`requiretls:` (RFC 8689 — every onward hop must be verified TLS to a
server that itself advertises REQUIRETLS) and `dsn:` (RFC 3461 — the
sender's notification requests: `{ ret:, envid:, recipients: { address =>
{ notify:, orcpt: } } }`, with recipient keys as the client wrote them,
so stores that normalize addresses must match accordingly). Both are
persisted onto the outbound queue rows; `nil`/`false` are the defaults
and mean "no request".
