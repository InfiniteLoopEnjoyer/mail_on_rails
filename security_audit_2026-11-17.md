# Security audit — 17 Nov 2026

Scope: all four repos at their current heads — core `34a9917`, smtp `5e1a0e2`,
imap `935113a`, admin `74c2143` (the admin lockfile pins exactly these gem
revisions).

Method: six parallel reviewers, one per area (SMTP protocol, IMAP protocol,
network/auth layer, mail pipeline, DNSSEC validator, admin app), each reading
its files in full and confirming findings with throwaway scripts against
localhost. The findings marked **re-verified** were then reproduced or
code-checked a second time independently. Nothing in any repo was modified.
PoC scripts are under the session scratchpad (`smtp/`, `imap/`, `netauth/`,
`pipeline/`, `dnssec/`, `admin/`, `verify/`); copy the ones you want as
regression tests before it is cleaned up.

Not done: no connection was made to the production mail ports (an auto-ban
setting could ban the probing address). Production was touched only by plain
HTTPS requests to the web host and public DNS queries. Store-level IMAP
findings were measured on SQLite, not PostgreSQL.

Repo prefixes: **core**, **smtp**, **imap**, **admin**. Check a box when the
item ships with a regression test.

**Suggested order:** H5 (one line) → H1 (+M1) → H2 → H3 → H4 → H6 → M2 → M3 →
M9 → the rest.

---

## Resolution (17 Nov 2026, same day)

Every High, Medium and Low item below is fixed in the working trees of all
four repos, each with a regression test, and the original PoCs were re-run
against the fixed code. Nothing is committed or deployed. Suites after the
last change: core 51 / 146 / 129 / 61 / 152 / 405 runs, smtp 443 + 35, imap
647 + 112, admin 1049 — all 0 failures; RuboCop clean in all four, Brakeman
0 warnings.

Deploy notes:

- **Order:** the smtp and imap gems now require two new core files
  (`lib/mail_on_rails/header_field.rb`, `netserv/bounded_reader.rb`), so
  core ships with or before them. Many new files are untracked — `git add`
  them.
- **One migration** (admin): `users.otp_failed_attempts`,
  `users.otp_locked_until`.
- **After deploy:** `bin/rails active_storage:purge_unattached` in the web
  container lists unattached uploads older than a day (`PURGE=1` deletes).
- **ENV values are validated at boot now.** An invalid ENV string, or 0 in
  `honeypot_collateral_days` / `conn_log_retention_days`, stops the mail
  daemons with a named error.

Behaviour changes to know about:

- SMTP refuses (554 5.6.0) a message with a control byte in a header field
  name, and (552 5.3.4) a header block over 1 MiB. The mailroom and the
  bounce job read trusted headers only from the edge's block at the top of
  the message (`MailOnRails::EdgeHeaders`), never through the Mail gem.
- A failed, throttled or deferred AUTH always spends one of the three
  per-connection attempts on SMTP; the third closes the connection (421).
- A source that logged in to an account within `honeypot_collateral_days`
  is not refused by that account's throttle block (the IP scope still
  applies). Login attempts are counted before the password is checked and
  given back on success, SCRAM included.
- IMAP before login: 8 KiB lines, 3 literals, 40 commands, 10 protocol
  errors, 120 s to authenticate. After login: 1024 tokens, 64 FETCH items,
  128 SEARCH keys, 128 keywords per message, 1000 mailboxes per account.
  `NOOP`/`CAPABILITY`/`LOGOUT` with arguments and an unterminated quote are
  `BAD`. ENVELOPE lists at most 256 addresses per header.
- Canary (honeypot) IMAP sessions are read-only, never train Bayes, and are
  closed after 300 s.
- IMAP transcripts record the shape of a FETCH response, not its content.
- Automatic bans: 256 automatic /64 bans inside one /48 fold into one /48
  ban; past 20,000 automatic rows the oldest are dropped. Manual and
  Spamhaus rows are untouched.
- BIMI lookups happen at delivery, not when a message is viewed: logos show
  only for domains that have delivered mail since deploy.
- Admin: TOTP codes lock after every 5th consecutive wrong code, doubling
  up to 24 h (a passkey or a password rotation is unaffected and clears
  it); "Mark as spam" / "Not spam" / import-into-Junk are step-up gated;
  adding or removing a factor, or changing the email, signs out the user's
  other sessions; system folders cannot be renamed or deleted from the web.

Not done, or not fully:

- **L12 residual.** An attacker who can forge every DS answer on the path
  can still downgrade names under an ancestor with more than 100 NSEC3
  iterations. Closing it means treating such zones as bogus, which defers
  all mail to them.
- **L13 to wire-check.** NXDOMAIN whose NSEC "next" name is
  `\000.<qname>` now reads as an empty non-terminal (bogus). Believed to
  match BIND and not to be what the large providers send (they answer
  NOERROR), but not checked against live zones.
- **M8:** no share of `imap_max_conn` is reserved for addresses with a
  recent successful login (needs the accept path in core).
- **H4 longer term:** the IDLE poll still re-reads the snapshot (three
  small columns per message now) instead of comparing `highest_modseq`.
- **M5 residual:** 128 distinct store-answered SEARCH keys still hold one
  uid set each.
- **Web login:** the known-source exemption (M2) and count-before-verdict
  (L8) are applied to SMTP/IMAP only; the web sign-in still uses the plain
  check.
- **Admin ban page** loads every `BannedIp` row; with up to 20,000
  automatic rows it wants pagination.
- **Secrets scope (Info):** unchanged. The backup key is read in every
  role because the `backup` alias runs `bin/db-backup` in all containers;
  scoping needs the alias pinned to `--roles web` too.
- **Left to the operator:** the three production dumps in the admin
  working tree, the DNS items (TLSA, CAA), and public-key encryption for
  backups.
- Smaller residuals: `Net::HTTP` puts no cap on response header size in
  the BIMI and MTA-STS fetchers (deadline only); `MimeLimits` reads lines
  on LF, so a lone-CR `Content-Type` via IMAP APPEND could still hide
  nesting (the SMTP edge canonicalizes it away); a malformed WebAuthn
  `credential` hash raises a 500 on signed-in, step-up-gated endpoints
  (found during the fix work, not in the audit).

---

## Summary

| Sev | # | Title | Repo | Attacker | Status |
|---|---|---|---|---|---|
| High | H1 | VT/FF before the header colon defeats the trusted-header strip: forged `X-Original-To` / `Return-Path`, sealed | smtp+core | anonymous, port 25 | re-verified end-to-end |
| High | H2 | The line-length cap is not enforced on TLS sockets: unbounded buffer + quadratic CPU | smtp+imap | anonymous | re-verified |
| High | H3 | IMAP lexer is quadratic and one pre-auth command can be 16 MiB | imap | anonymous | CPU re-verified; memory reviewer PoC |
| High | H4 | IMAP "metadata" queries load every message's raw bytes on each SELECT / NOOP / IDLE poll | imap | anyone who can send mail | code re-verified; measured on SQLite |
| High | H5 | Anonymous Active Storage direct uploads with public read-back | admin | anonymous | prod route re-verified; upload in test env |
| High | H6 | Replayed wildcard NSEC forges a secure "no TLSA": DANE stripped | core | on-path to the DNS upstream | re-verified |
| Med | M1 | Same VT/FF byte splits `From` between the DMARC/MSA check and the Mail parser | smtp+core | anonymous / stolen password | primitive re-verified |
| Med | M2 | Account-scope auth throttle locks the owner out | core | anonymous, knows the address | code re-verified; two reviewer PoCs |
| Med | M3 | SMTP AUTH 454 replies spend no budget; one audit row per attempt, uncapped for real addresses | smtp+core | anonymous, knows the address | code re-verified; reviewer wire PoC |
| Med | M4 | Ban list is scanned linearly per accept and automatic bans are permanent and uncapped | core | anonymous with a /48 (needs an auto-ban on) | code re-verified; reviewer benchmark |
| Med | M5 | No per-command work cap on SEARCH / FETCH | imap | valid login (or canary) | reviewer PoC |
| Med | M6 | Canary (honeypot) sessions are ordinary full-privilege sessions | imap+core | anonymous, if a canary is guessable | reviewer PoC (store level) |
| Med | M7 | ENVELOPE address parsing: 2.2 s CPU per MiB of address header | imap | hostile email | reviewer PoC |
| Med | M8 | Unauthenticated IMAP connections stay open on NOOP for 24 h | imap | anonymous | reviewer PoC (scaled) |
| Med | M9 | IMAP transcripts capture FETCH output: mail content stored, size cap bypassed | imap+core | — / valid login | code re-verified; reviewer PoC |
| Med | M10 | Step-up window is not bound to the session it was earned in | admin | stolen admin cookie + any own login | code re-verified; reviewer PoC |
| Low | L1–L22 | See below | | | |
| Info | — | See below | | | |

Dependencies: `bundler-audit` clean in all four repos (advisory DB 17 Nov).
Brakeman: 0 warnings on the admin app.

---

## High

### [x] H1 — VT/FF before the colon defeats the trusted-header strip

**Repo:** smtp `lib/mail_on_rails/store/smtp_backend.rb:43, 312-318` · core
`lib/mail_on_rails/outbound_data.rb:12-19`,
`app/mailboxes/mail_on_rails/mailroom_mailbox.rb:166, 306, 357`

The Mail gem ends a field name with `name.rstrip!`, and Ruby's `rstrip`
removes `\v` (0x0B) and `\f` (0x0C) as well as space and tab.
`TRUSTED_HEADERS` tolerates only `[ \t]*` before the colon, and
`OutboundData.canonicalize` removes NUL and fixes line endings but leaves
VT/FF alone. So `X-Original-To\v: victim@…` is kept by the strip, covered by
the seal, and read by the mailroom as a real `X-Original-To`. This is the
sibling of the lone-CR bug (H1, 26 Sep).

- `X-Original-To` is read in full → delivery into any local mailbox from a
  message with one valid RCPT, and fan-out past `MAX_RECIPIENTS`.
- `Return-Path` is a singular field in the Mail gem, so the forged copy
  *replaces* the edge's value → vacation replies aimed at a third party, and
  rspamd is given the forged envelope sender.
- `X-MailOnRails-Authenticated` is not spoofable (`.first` is the edge's).

**Re-verified:** real SMTP session stores the VT line untouched and answers
250; `SmtpBackend#stamp` output parses as
`XOT=["u@local.test","victim@local.test"] RP=["<x@evil.test>"] seal_ok=true`;
end-to-end in the admin test env a message with RCPT `addressed@` only landed
in both `addressed@` and `victim@` INBOX (`verify/vt_e2e_test.rb`).

**Fix:** make the field-name boundary agree everywhere. Simplest: have the
strip (and `FromHeader`, see M1) treat any of `[ \t\v\f]` — better, any
byte ≤ 0x20 or 0x7F — before the colon as part of the name match; and/or
refuse at DATA any header line whose name contains a control byte. Read
`Return-Path` in the mailroom from the first physical occurrence rather
than through the Mail gem's singular-field collapse. Add VT/FF cases next
to the lone-CR tests.

### [x] H2 — The line-length cap is not enforced on TLS sockets

**Repo:** smtp `lib/mail_on_rails/smtp_server.rb:224` · imap
`lib/mail_on_rails/imap_server.rb:402`

Both servers read with `@socket.gets("\r\n", MAX_LINE)`. On a `TCPSocket`
the limit is honoured. On an `OpenSSL::SSL::SSLSocket`, `gets` is the
pure-Ruby `OpenSSL::Buffering#gets` (openssl 4.0.2, `buffering.rb:234`),
which keeps calling `fill_rbuff` until it finds the terminator and applies
`limit` only afterwards; each fill re-scans the whole buffer. A client on
465/993, or after STARTTLS on 25/587/143, that streams bytes with no CRLF
grows the buffer without bound with O(n²) CPU under the GVL. No login or
valid command is needed, the read timeout never fires (data keeps coming),
and during DATA the size cap is not reached because `gets` never returns.

**Re-verified** (`verify/ssl_gets.rb`): 16 MiB with no CRLF →
`gets(limit 4096)` did not return, internal buffer 16,777,216 bytes, 6.6 s
CPU; a plain socket returned 4096 bytes. Reviewer measured through the real
server: 32 MiB → +60 MiB RSS and 26.7 s CPU, and a concurrent session's
EHLO round-trip went from 47 ms to 2–3.7 s.

**Fix:** a bounded line reader shared by both gems (in core `netserv`):
`readpartial` in fixed blocks into a session buffer, and once the buffer
passes `MAX_LINE` with no CRLF take the over-long-line path. Add a
per-connection byte ceiling as a backstop.

### [x] H3 — IMAP lexer is quadratic; one pre-auth command can be 16 MiB

**Repo:** imap `lib/mail_on_rails/imap_server.rb:150-189, 425-465, 607`

- An unterminated quote followed by escaped quotes (`x NOOP "\"\"\"…`)
  makes every `"` retry the quoted-string regex to end of line; the bracket
  balancer re-counts `[`/`]` per step. The lexer runs before any state
  check, and NOOP ignores its arguments, so the reply is `OK` — no protocol
  error, no probe signature.
- The pre-auth literal caps bound literal octets and count, not the
  command: 256 `{0+}` literals each followed by another 64 KiB line is a
  16 MiB command, all tokenized.

**Re-verified** (`verify/lexer.rb`): 8/16/32/64 KiB lines take
0.14/0.49/2.01/8.04 s CPU. Reviewer: one unauthenticated 16 MiB command →
+544 MB RSS.

**Fix:** cap total command bytes and token count (tight before auth: about
8 KiB and 3 literals); answer BAD on an unterminated quote instead of
skipping a character and retrying; balance brackets in one scan; BAD on
trailing arguments to NOOP/CAPABILITY/LOGOUT.

### [x] H4 — IMAP "metadata" queries load every message's raw bytes

**Repo:** imap `lib/mail_on_rails/store/imap_backend.rb:95, 129-130, 158,
183-189`; callers `imap_server.rb:3063` (`resync`: every NOOP/CHECK and
every IDLE poll), `:1411`, `:1842`

`select_mailbox` is `mailbox.email_messages.order(:uid).map { … }` over
full rows, and `raw` is a `binary` column in the same table. `fetch(…,
with_raw: false)`, `store_flags` and `expunge` do the same. Every IDLE poll
on a selected mailbox re-reads the mailbox's entire contents to produce
`[uid, flags, modseq]` triples.

Anyone who can deliver mail controls the cost: N large messages (SMTP
accepts 24 MiB each) make every idle client connection re-read N × 24 MiB
every 30 s until the mail is deleted. Independent of any attacker, this is
also the server's steady-state memory cost for a large INBOX.

**Verified:** code re-read; reviewer measured 40 × 5 MiB → `SELECT
"mail_on_rails_email_messages".*` and +323 MB RSS per `select_mailbox`
(SQLite; expect worse on PG where bytea arrives hex-encoded).

**Fix:** `pluck(:uid, :flags, :modseq)` in `select_mailbox`; explicit
column list without `raw`/`body_text` unless `with_raw`; `select(...)` +
`find_each` in `store_flags`/`expunge`; byte-bound `each_message_batch`.
Longer term, have the IDLE poll compare `highest_modseq`/`uid_next` before
re-reading the snapshot.

### [x] H5 — Anonymous Active Storage direct uploads

**Repo:** admin `config/application.rb:3` (no
`config.active_storage.draw_routes = false`)

Rails' stock Active Storage routes are live and outside
`ApplicationController`. An unauthenticated visitor takes the CSRF token
from the login page, `POST`s `/rails/active_storage/direct_uploads`, `PUT`s
the bytes, and can read the file back at
`/rails/active_storage/blobs/proxy/<signed_id>/<name>` with no session; the
signed id never expires and nothing purges unattached blobs. The files land
on the volume shared with inbound-mail blobs and DB backups, on the same
host disk as Postgres: filling it stops mail. It also lets a stranger host
PDFs and images under the web hostname (HTML/SVG are forced to download, so
this is not XSS).

**Verified:** production answers 422 (CSRF) on a tokenless POST to
`/rails/active_storage/direct_uploads` and 404 on a nonexistent route, so
the route is live. Reviewer PoC in the test env with forgery protection on:
token from the anonymous login page → 200, PUT → 204, cookie-less read-back
→ `200 application/pdf inline`. The proxy's request-size cap was not
checked.

**Fix:** `config.active_storage.draw_routes = false`, deploy, then
`ActiveStorage::Blob.unattached.find_each(&:purge)` once and look at what
was there.

### [x] H6 — Replayed wildcard NSEC forges a secure NODATA (DANE stripping)

**Repo:** core `lib/mail_on_rails/dnssec/resolver.rb:243-256, 445-458`,
`dnssec/signature.rb:86, 106-110`, `dnssec/nsec_proof.rb:89-98`

`Signature.verify` rebuilds the signed owner as `*.<last Labels labels>`
whenever RRSIG Labels is below the owner's label count. That is right for
answers. For NSEC RRsets nothing checks that the verifying RRSIG was not a
wildcard expansion, so the genuine `*.example.com NSEC` + RRSIG verifies
under any owner beneath `example.com`, and `NsecProof.no_data` trusts that
owner.

An attacker on the path to the DNS upstream (or the upstream itself,
including the public fallbacks) answers `_25._tcp.mx.example.com TLSA` with
the zone's real SOA plus that NSEC and RRSIG, owners rewritten. Verdict:
`:secure`, `:no_data`. `host_policy` then leaves DANE mode and falls to
MTA-STS or opportunistic TLS; since MX-host A/AAAA are unvalidated the same
attacker can redirect the session. Precondition: the destination zone is
NSEC-signed with a wildcard whose bitmap lacks TLSA and CNAME. NSEC3 zones
and the zone apex are immune. Predates the dnsruby 2.x port.

**Re-verified** (`dnssec/poc1_wildcard_nsec.rb`, repo test signer,
unmodified validator): honest answer `status=:secure records=1`; forged
`status=:secure proof=:no_data records=0`; `Dns#tlsa → secure=true
records=0`.

**Fix:** accept an NSEC/NSEC3 (and SOA, DS, DNSKEY) RRset only when the
verifying RRSIG has `labels == owner.labels.length - (owner.wild? ? 1 :
0)`. The reviewer's `dnssec/fix_sketch.rb` turns the PoC into `:bogus` with
the resolver, NSEC and NSEC3 suites still green.

---

## Medium

### [x] M1 — VT/FF splits `From` between the evaluator and the parser

**Repo:** core `lib/mail_on_rails/sender_auth/from_header.rb:138, 153`;
consumers smtp `smtp_server.rb:1398, 1615-1628`, core
`outbound_deliverer.rb:700-709`, `mailroom_mailbox.rb:227`

`FromHeader` selects fields with `/\Afrom[ \t]*:/i`, so it ignores
`From\v: ceo@bank.test`; the Mail gem reads it as a second `From` and the
last one wins. Inbound: the edge's single-From gate and DMARC run against
the attacker's own passing domain while the stored and displayed sender is
the forged one (a hosted domain included). Submission: a stolen password
passes `from_alignment_problem` on an owned address and the DKIM-signed
message leaves with a second From.

**Re-verified** (`verify/from_split.rb`): `FromHeader.domain="evil.test"`,
`Mail.from=["ceo@bank.test"]` for both bytes. Whether rspamd's own parse
then files the inbound message in INBOX was not exercised.

**Fix:** closed by the H1 fix if it is applied at the field-name level for
all header scans; add `From\v:`/`From\f:` to the MSA alignment tests.

### [x] M2 — Account-scope auth throttle locks the owner out

**Repo:** core `app/models/mail_on_rails/auth_throttle.rb:58-66, 148-153,
184-199`, `lib/mail_on_rails/store/base.rb:44-46`

Ten wrong guesses for an address from any mix of sources block that account
for every source for 300 s, checked before the password. When the block
lapses the next ten re-arm it: about two guesses a minute sustain it
indefinitely, and SMTP, IMAP and the web second-factor share the budget.
The owner's new logins, right password from their usual address, are
refused; open sessions survive. An ordinary dictionary run against a real
address does this without meaning to.

**Verified:** code re-read; two reviewers independently got
`{throttled: true, retry_after: 300}` for the correct password from a
never-seen address.

**Fix:** let a throttle key with a recent successful login for that account
bypass the account scope (IP scope still applies), or count account
failures per source class so strangers cannot spend the owner's budget.

### [x] M3 — SMTP AUTH 454 replies spend no budget

**Repo:** smtp `lib/mail_on_rails/smtp_server.rb:714-717, 730-746,
844-853` · core `lib/mail_on_rails/store/base.rb:216-221`,
`app/models/mail_on_rails/auth_attempt.rb:81-84`

The locked-out, throttled and store-error paths use `reply`, not
`error_reply`, and never increment `@auth_attempts` (IMAP does spend an
attempt on the same outcomes). `AuthAttempt.record` exempts any address
that exists from the per-IP row cap, and throttled attempts are stored one
row each. With the account block from M2 in place, one 465/587 connection
can pipeline `AUTH PLAIN` for the owner's address for the whole session
lifetime, one DB read and one INSERT per attempt, rows kept 30 days.

**Verified:** code re-read; reviewer on localhost: 3000 pipelined AUTH in
3.46 s → 3000 × 454, connection still open, +3000 rows (cap is 50/h).

**Fix:** count every 454 auth outcome against `@auth_attempts`; roll
throttled attempts into a counter row; give real-address rows a cap.

### [x] M4 — Ban list scales linearly; automatic bans are unbounded

**Repo:** core `lib/mail_on_rails/netserv/denylist.rb:55, 97-101`,
`netserv/ops_sync.rb:179`, `app/models/mail_on_rails/banned_ip.rb:227-232,
316`

Only matters with `auth_auto_ban`, `protocol_auto_ban` or `idle_auto_ban`
on. `Denylist#banned?` is `@networks.any?` on the accept thread, the list
is re-parsed every 5 s per listener, the kick pass repeats the scan per
live session inside the lifecycle mutex, and `BannedIp.covering` loads the
table on every failed login. Automatic rows are permanent and uncapped.
With `auth_auto_ban` at threshold 1, one failed login per /64 across a /48
writes 65,536 rows.

**Verified:** code re-read; reviewer benchmark at 65,536 rows: reload
0.57 s, IPv6 lookup miss 67 ms.

**Fix:** prefix-keyed lookup (hash on masked /64, /48, /32 plus a short
list for odd prefixes); collapse many /64 bans in one /48; expire or cap
automatic rows; make `covering` an indexed query; run the kick matcher
outside the lock.

### [x] M5 — No per-command work cap on SEARCH / FETCH

**Repo:** imap `imap_server.rb:2555-2573, 2686, 2729, 2769-2781`
(SEARCH), `:1759-1767, 1902-1946` (FETCH), `imap/mime.rb:203-217`

Every sequence-set or pushed-down SEARCH key materializes its own Set at
parse time, and the FETCH item list is neither deduplicated nor capped, the
whole per-message response being built as one string. Reviewer: a 521 KB
SEARCH with 130,400 keys on 300 messages → +1.4 GB RSS; a 1.2 KB FETCH with
100 × `BODY.PEEK[]` on one 4 MiB message → 400 MiB response, +2.2 GB RSS.
Needs a login, or a canary session (M6).

**Fix:** cap search keys (about 64) and FETCH items (about 32,
deduplicated); resolve repeated sets once; cap or stream the per-message
response; Set for HEADER.FIELDS names.

### [x] M6 — Canary sessions are ordinary full-privilege sessions

**Repo:** imap `imap_server.rb:917, 1008-1010` · core
`app/models/mail_on_rails/honeypot_event.rb`,
`lib/mail_on_rails/junk_feedback.rb`

A canary exists to be guessed; whoever guesses it holds a normal session
for up to 24 h. That makes every "valid login" DoS here anonymous, lets the
attacker train the server-wide rspamd Bayes (APPEND into Junk → spam, MOVE
to INBOX → ham), and gives unlimited storage (`quota_bytes` nil).
Severity depends on whether a canary with a guessable password exists in
prod. Reviewer PoC at the store level.

**Fix:** make canary sessions read-only (or accept-and-discard writes),
skip `JunkFeedback` for honeypot accounts, force a small quota, short
session lifetime.

### [x] M7 — ENVELOPE address parsing cost

**Repo:** imap `lib/mail_on_rails/imap/mime.rb:285-344`; also under
`SORT (FROM|TO|CC)` at `imap_server.rb:2244`

`From` is parsed three times, character by character, and nothing caps
header size (SMTP enforces only 4096-byte lines and 24 MiB total). One
delivered message with megabytes of folded addresses costs every `FETCH …
ENVELOPE` 2.2 s CPU per MiB with an 8× response. Reviewer over the wire: a
4 MiB message → 8.6 s CPU, 32 MiB response, +322 MB RSS.

**Fix:** cap header bytes and address count that ENVELOPE will parse (for
example 64 KiB / 100 addresses), split with `StringScanner`, parse `From`
once. Consider a total-header cap at the SMTP edge.

### [x] M8 — Unauthenticated IMAP connections stay open on NOOP

**Repo:** imap `imap_server.rb:386-391, 585-638`

`session_timeout` is an inactivity timeout only and `@protocol_errors` is
counted but never acted on. Ten addresses (or ten /64s) with ten
connections each, sending NOOP every 100 s, hold all 100 slots for the 24 h
session lifetime; the owner's reconnects get `BYE Too many connections`.
Reviewer PoC with the timeout scaled to 1 s.

**Fix:** an absolute connect-to-auth deadline (60–120 s), a pre-auth
command/error budget, and a share of `imap_max_conn` reserved for addresses
with a recent successful login.

### [x] M9 — IMAP transcripts capture FETCH output

**Repo:** imap `imap_server.rb:516-520, 318-324` · core
`lib/mail_on_rails/netserv/transcript.rb:72`

`untagged` hands the whole response line, literals included, to the
transcript, and `over_cap?` never drops the last line. With
`imap_trace_capture` on, any authenticated session that ends by timeout,
dropped connection or protocol error stores up to 128 KiB of ENVELOPEs,
headers, PREVIEWs and small bodies in `session_transcripts` (7-day
retention, shown on the admin /imap page); a reset during a large FETCH
stores the entire literal. The model doc says "no message content".
Reviewer: a capture containing `Your one-time code is 493817.`, and a
5,200,055-byte capture.

**Fix:** render outbound literals as `{n}<omitted>` in the transcript,
hard-cap any single line, and make `Transcript#push` truncate an over-cap
line.

### [x] M10 — Step-up window is not bound to its session

**Repo:** admin `app/controllers/concerns/reauthentication.rb:27-30,
49-51`; set in `sessions_controller.rb:34`,
`two_factor/challenges_controller.rb:105`,
`reauthentications_controller.rb:68`

`reauthenticated_until` is a bare timestamp in the Rack session; identity
is a separate signed `session_id` cookie. Someone holding a resumed admin
`session_id` cookie plus any login of their own (a member, or a
password-only user parked on enrollment) logs in as themselves, swaps in
the admin's `session_id`, and every gated action passes.
`pending_totp_secret` is unbound in the same way. Not exploitable when the
owner is the only web user. Reviewer PoC: ban created and another admin's
password regenerated after the swap.

**Fix:** store `reauthenticated_at` on the `Session` row and compare
against `Current.session`; key `pending_totp_secret` and
`webauthn_challenge` to the session id.

---

## Low

**admin**

- **[x] L1 — TOTP can be ground down by someone holding the web password.**
  10 failures → 300 s block → counter resets, no escalation; about 1,440
  guesses a day per address against 3 valid codes (reviewer: ≈0.86 %/day).
  Loud: the account sits blocked. `two_factor/challenges_controller.rb:9,
  23, 49-56`. Fix: separate, escalating second-factor counter; drift ±1
  step → 0.
- **[x] L2 — Draft autosave logs message content.** `draft[to|cc|subject|
  body_html]` and search `q` match no entry in `filter_parameters`
  (re-verified against `config/initializers/filter_parameter_logging.rb`).
  Fix: add `:draft`, `:q`.
- **[x] L3 — Opening or prefetching a message notifies its sender.** BIMI
  lookup is enqueued from `email_messages/show.html.slim:56` on first view
  of a sender domain; the job queries `_dmarc.`/`default._bimi.` at the
  sender's DNS. Fix: evaluate BIMI at delivery; the view only reads the
  cache. Related, and part of todo M6: `bimi_fetcher.rb:29` reads the
  whole response body before the 32 KB check (re-verified).
- **[x] L4 — Sender-rule step-up is bypassable.** Import an `.eml` into
  Junk (deny rule), then "Not spam" (flips to allow), neither gated.
  `mailboxes_controller.rb:13, 163`, `email_messages_controller.rb:69-87`.
- **[x] L5 — REQUIRE_2FA redirect loop** for an un-enrolled user once the
  10-minute window lapses. Fix: add `"reauthentications"` to
  `second_factor_enrollment_surface?` (`application_controller.rb:37-45`).
- **[x] L6 — Enrolling or removing a factor leaves other sessions alive.**
  Fix: destroy the user's other sessions on any factor (and email) change.
- **[x] L7 — Web folder forms skip the IMAP mailbox-name rules:** CR/LF,
  a second `inbox`, trailing space, 5,000-char names (500), NUL (500),
  renaming Junk. No protocol injection. Fix: validate in
  `MailOnRails::Mailbox`.

**core — network/auth**

- **[x] L8 — Throttle check and failure record are not atomic.** 40
  parallel guesses from 40 addresses all adjudicated against a budget of
  10 (`store/base.rb:44-53`). Fix: reserve under the row lock before
  bcrypt, refund on success.
- **[x] L9 — Raw client username in the throttled log line**
  (`store/base.rb:217-218`): a newline in a SASL username forges a log
  line. Fix: the `loggable_user` sanitizer.
- **[x] L10 — Honeypot cap `LIKE` prefix stops at the first zero group**
  and a capped hit creates no row, so `protocol_auto_ban` is skipped for
  the whole neighbourhood (`honeypot_event.rb:160-171, 132`). Fix: exact
  `throttle_key` column; decide the ban before the storage cap.
- **[x] L11 — A store error after the password verdict leaves the guess
  uncounted everywhere** (`store/base.rb:74-79, 243-249`). Structural; no
  remote trigger found.

**core — DNSSEC**

- **[x] L12 — Over-iterated NSEC3 from an ancestor zone downgrades a
  signed child to insecure** (`resolver.rb:226-229`). Needs an ancestor
  signing with more than 100 iterations (rare). Fix: walk DS between the
  SOA owner and qname before returning `:insecure`.
- **[x] L13 — NSEC empty non-terminals:** valid proofs rejected (mail to
  an unsigned delegation beneath an ENT in an NSEC-signed parent is bogus
  and defers), and NXDOMAIN accepted for a name that exists
  (`nsec_proof.rb:74-111`). No downgrade found.
- **[x] L14 — Non-TempError exceptions escape DNS lookups and end the
  queue run:** `ArgumentError` from a malformed TLSA, `NoMethodError` from
  a truncated NSEC bitmap, `ResolvError` on a 246+ octet MX target
  (`transport.rb:71, 97, 119-123`). Any remote domain that can get one
  message queued to it can trigger it; a legitimately mistyped TLSA does
  too. Fix: rescue `StandardError` in `Transport#decode`; let the job
  continue the batch.
- **[x] L15 — NSEC3 hashing sits outside the crypto budget:** about 1.3 s
  CPU per hostile denial, uncached (`nsec3_proof.rb:49-63, 218-227`).

**imap**

- **[x] L16 — THREAD REFERENCES is quadratic in chain depth**
  (`imap_server.rb:2361-2408`): 1000 small messages → 34.5 s.
- **[x] L17 — A hostile `Date:` header breaks SORT (DATE), THREAD and
  SEARCH SENT\*** for the mailbox: `Time.parse`/`Date.parse` raise
  `RangeError`, which the rescue list misses (`:2232, 2320, 2809`). Fix:
  rescue `StandardError`, fall back to INTERNALDATE.
- **[x] L18 — PREVIEW raises on message bytes and aborts the whole FETCH**
  (`imap/mime.rb:356-371`, `imap_server.rb:1785`): QP `=\x89`, or PREVIEW
  joined with a binary item on ordinary UTF-8 mail. Fix: `.b` + scrub,
  return PREVIEW binary, rescue per message.
- **[x] L19 — LOGIN/AUTHENTICATE redaction bypass:** `a UID LOGIN u p`,
  `a "LOGIN" u p`, `"a 3" LOGIN u p` reach the trace log and transcript
  unredacted (`:569-581` vs `:607-622`). Fix: redact on lexer tokens;
  refuse `UID` before non-UID commands.
- **[x] L20 — SCRAM: a non-base64 reply after server-first is uncounted**
  (`:889-893`, rescue `:793-797`): unlimited credential lookups per
  connection, none logged.
- **[x] L21 — Probe signatures run on authenticated lines:**
  `a APPEND Drafts () {310}` matches "shellshock", the message is dropped
  and a honeypot event recorded against the logged-in user (`:591-605`).
  Fix: detect only before authentication.
- **[x] L22 — Unbounded keywords per message and mailboxes per account**
  (`:1964-1971`, `:1214-1229`).

---

## Info

- **Pre-TLS LOGIN with a synchronizing literal is solicited** (imap
  `:454`): the server answers `+ OK` and reads the password in cleartext
  before PRIVACYREQUIRED. Refuse at the first continuation while `!@tls`.
- **Lone CR in the IMAP trace log** (imap `:536` flattens `\r?\n` only).
- **Bignum partials** `BODY[]<99999999999999999999.5>` → `RangeError` →
  BAD plus an error log line (imap `:1932`).
- **NUL via encoded-word in `Subject`** reaches the `subject` column;
  PostgreSQL rejects NUL in text, so this may fail delivery on prod.
  Unverified on PG (SQLite only) — worth one test.
- **Settings:** integers declared without `min:` accept 0
  (`honeypot_collateral_days = 0` removes the working-address exemption);
  string ENV values skip the `validate:` lambda DB rows go through.
- **Per-account session cap as a lockout:** a stolen password can occupy
  all 16 SMTP / 32 IMAP slots.
- **Ban exemption is cheap to earn:** one delivered message exempts a
  source from probe and idle bans for `honeypot_collateral_days`.
- **DNSSEC:** only `mx_answer` and `tlsa` are validated — SPF/DKIM/DMARC/
  MTA-STS TXT and MX-host A/AAAA are plain stub queries. RRSIG cap is
  applied before filtering by signer (four junk RRSIGs make a valid answer
  bogus). Key cache is not bounded by signature expiry. Stale comment at
  `outbound_deliverer.rb:23-26` still describes AD-bit trust.
- **Secrets scope (admin `config/deploy.yml:164-182`):** the Cloudflare
  API token and the backup encryption key are injected into the
  internet-facing smtp and imap roles, which need neither.
- **Backup key lives on the droplet** (the web container encrypts with
  it), contrary to the comment in `.kamal/secrets-common:30-33`.
  Public-key encryption (age) would make the comment true.
- **Three unencrypted production dumps** (`*_20260818_*.dump`, mode 0644)
  sit in the admin working tree next to `config/master.key`. Gitignored;
  delete them.
- **CSP nonce is the Rack session id**, constant per session.
- **`POST /session` with `email_address[]=`** → 500 (`ArgumentError`).
- **Step-up covers bulk egress only:** `show`, `attachment` and search
  return the same content ungated; `mailboxes#destroy` and permanent
  delete are ungated.
- **`x-runtime` response header** is exposed on the public web host.

---

## Live posture (17 Nov)

| Check | Result |
|---|---|
| Web TLS / headers | HSTS 2 y + includeSubDomains, nonce CSP, `secure; httponly; samesite=lax`, HTTP→HTTPS; certificate valid to 21 Dec |
| SPF / DMARC | `v=spf1 mx -all`, `p=reject` on all three hosted domains |
| MTA-STS / TLS-RPT | `mode: enforce`, `max_age` 7 d; TLS-RPT published |
| DNSSEC | all three zones signed (AD set, alg 13) |
| Inbound DANE | **no TLSA record at `_25._tcp.<mx host>`** — not offered although the zones are signed |
| CAA | two domains allow five CAs (Cloudflare's default set); one domain has **no CAA** |
| Mail ports | not probed |

---

## todo.md (21 Aug) status

- Fixed in code but still unticked there: **H1** (FBL allowlist + DMARC),
  **M9**, **M10**, **M11**.
- Still open, confirmed in current code: **M2** (reset skips 2FA), **M3**
  (reset mailer not wired), **M5**, **M6** (BIMI fetch: no CGNAT/0.0.0.0
  refusal, no connect-time pin, unbounded body), **M8** (nil `scan_status`
  never backfilled), **L1** (svg cid inlined), **L2**, **L4** (accepted),
  **L5**, **L6**, **L7**, **L8**, **L9**.
- Not re-checked this round: **M12**.

---

## Checked and sound

Pattern aliases (anchored, 200-char cap, 0.1 s match timeout, tried last,
never send-as); open relay and outbound forging; SMTP smuggling and
BDAT framing; STARTTLS state reset on both servers; SCRAM / SCRAM-PLUS;
IngressSeal; IP attribution (accept(2) only) and v4-mapped handling;
login-name keying across SCRAM/PLAIN/LOGIN and SMTP/IMAP; TLS
configuration; DKIM/DMARC/ARC verifiers; DANE record handling and
fail-closed consumers; report parsers; vacation/DSN guards; HTML/CSS
sanitizer and the reader iframe; IMAP cross-account isolation, mailbox-name
handling, response quoting, SQL; admin RBAC/IDOR sweep (member → 404 on
every foreign resource, mass-assignment dropped), CSRF, redirects, cable
subscriptions, attachment downloads, WebAuthn, password-reset tokens,
client-IP derivation, backup job. DNSSEC: canonical form, RRSIG field
checks, algorithm downgrade, chain of trust, cross-zone denial replay,
NSEC3 mechanics, a 74k-mutation differential fuzz with no divergent
non-bogus verdict.
