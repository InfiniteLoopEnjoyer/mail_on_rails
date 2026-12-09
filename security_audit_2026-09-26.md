# SMTP / IMAP security audit — 26 Sep 2026

Scope: the SMTP gem, the IMAP gem, and the parts of the core gem they depend
on (network layer, auth, sender authentication, mail routing, outbound
delivery, report ingestion, sanitizers, DNSSEC). Reviewed at core `0b552a1`,
smtp `87a871f`, imap `924cfe8`, admin `2b27b8e` (all == prod).

Method: full read of every in-scope file by four parallel reviewers, each
finding then re-verified independently with a throwaway script or test
before it went in here. Nothing in any repo was modified. Live probes of the
production listeners (TLS versions/ciphers, pre-TLS AUTH, LOGINDISABLED)
and `bundler-audit` on all four repos were run as well.

Every item from the 1 Sep review was checked and is fixed (commits
`d913ea1` / `c2e6eb3` / `d7103fa`). Items from `todo.md` (21 Aug) that are
still open are not repeated here: M2, M3, M5, M6, M8, L1–L9.

Repo prefixes: **core**, **smtp**, **imap**, **admin**. Check a box when the
item ships with a regression test.

**Suggested order:** H1 → M4 → M1 → M2 → M3/M5 → L3/L4 → the rest.

## Resolution (26 Sep 2026, same day)

Every item below is fixed in the working trees of core, smtp and imap with
regression tests; nothing needed a migration or an admin-app code change
(the admin app gained one end-to-end mailroom test). I8 is addressed by
documentation only: the /64 ban unit is deliberate, so the `auth_auto_ban`
setting text now spells out the shared-/64 consequence. New settings:
`smtp_max_sessions_per_account` (16) and `imap_max_sessions_per_account`
(32), the per-account concurrent-session cap from I11, plus
`honeypot_max_events_per_ip` (20) / `honeypot_cap_window` (3600 s) for M5.

Behaviour changes to know about:

- Inbound DATA is canonicalized to CRLF (lone CR and bare LF rewritten,
  NUL stripped) before any header parsing, and again in the store; stored
  bytes for such messages now differ from the wire bytes.
- On the MX role, probe detection no longer inspects the address inside a
  well-formed `MAIL FROM:<…>` / `RCPT TO:<…>` path, so a space-free
  Exim-style local-part is refused as an ordinary unknown recipient rather
  than logged as a probe. Payloads with spaces, quotes or escapes, and
  anything on HELO/EHLO or unknown verbs, are detected as before.
- Probe auto-bans skip local and recently-working addresses; all auto-bans
  refuse local/private sources.
- Messages over 50 MIME levels or 1000 parts are delivered opaque (headers
  and raw source intact, no body text / attachments / HTML rendering).
- Denylist and settings refreshes moved to the OpsSync tick; the accept
  path reads snapshots only.
- SEARCH size/date/id keys are pushed into the store (`search_meta`).
- TLS 1.2 session tickets are off (`OP_NO_TICKET`); resumption uses the
  server-side cache.

---

## Summary

| Sev | # | Title | Repo | Confirmed |
|---|---|---|---|---|
| High | H1 | Lone-CR line splitting bypasses trusted-header strip → forged `X-Original-To` delivers into any local mailbox | smtp | yes |
| Med | M1 | Same lone-CR differential smuggles a `From:` past MSA alignment | smtp | yes |
| Med | M2 | IMAP MIME splitter allocates O(delimiters) before the parts cap: 10–20× memory amplification per FETCH | imap | yes |
| Med | M3 | Exploit-probe signatures match RFC-legal quoted local-parts: a relayed message gets a third party's MX refused, or (with `protocol_auto_ban`) permanently banned | core+smtp | yes |
| Med | M4 | Deeply nested MIME → `SystemStackError` escapes every rescue, kills the routing job, strands the InboundEmail | core | yes |
| Med | M5 | Honeypot events + transcripts are unbounded per source (128 KiB row + a DNS job each, 365-day retention) | core | code |
| Low | L1 | Malformed `To:` raises in `deliver_raw`; message lost for all co-recipients | core | yes |
| Low | L2 | SEARCH with size/date keys still loads metadata for every message in the mailbox (residual of old M9) | imap | code |
| Low | L3 | AUTH redaction bypassed by leading whitespace / `\v`: plaintext credentials in trace log and transcripts | smtp | yes |
| Low | L4 | Bare CR/LF in client bytes forges log lines and transcript entries | smtp+imap+core | yes |
| Low | L5 | SMTP PLAIN/LOGIN counts a store error as a bad password → DB blip locks clients out for 15 min | smtp | yes |
| Low | L6 | Rejected FETCH/STORE/SEARCH/STATUS tokens echoed raw (CRLF) into the client's own response stream | imap | yes |
| Low | L7 | In-process lockout/tarpit tables are LRU-evicted after 50k distinct keys | core | yes |
| Low | L8 | Accept thread performs DB I/O (denylist + settings refresh) | core | yes |
| Low | L9 | `auth_auto_ban` / `protocol_auto_ban` have no local-address exemption (idle ban does) | core | plausible |
| Info | I1–I11 | See below | | |

Not vulnerable (verified): open relay, cross-account IMAP access, SASL
authzid, SCRAM/SCRAM-PLUS, STARTTLS buffer replay, TLS posture, IngressSeal,
HTML/CSS sanitizer (30+ vectors), DMARC XML XXE / billion laughs, zip/gzip
bombs, VERP/unsubscribe token forgery, backscatter/reflection, MX egress
vetting, DNSSEC validator, ReDoS on Ruby 4.0. Details at the end.

---

## High

### [x] H1 — Lone CR defeats trusted-header stripping: forged `X-Original-To` delivers into any local mailbox

**Repo:** smtp · `lib/mail_on_rails/store/smtp_backend.rb:299-305`
(`strip_trusted_headers`, regex at `:42`); the raw CR reaches it intact via
`data_continuation` in `lib/mail_on_rails/smtp_server.rb:1185-1218`.

The edge strips `X-Original-To` / `X-MailOnRails-*` / `Return-Path` from
submitted DATA before stamping its own values and sealing. It splits header
fields on `\r?\n`. A lone `\r` is treated as an ordinary byte. Every consumer
downstream treats it as a line break: the Mail gem's `to_crlf` rewrites a
lone CR to CRLF before the mailroom parses headers, and
`OutboundData.canonicalize` does the same on the relay path.

```ruby
TRUSTED_HEADERS = /\A(X-Original-To|X-MailOnRails-[\w-]+|Return-Path)[ \t]*:/i
def strip_trusted_headers(raw)
  header_block, separator, body = raw.to_s.partition(/\r?\n\r?\n/)
  kept = header_block.split(/\r?\n(?![ \t])/).reject do |field|
    field.gsub(/\r?\n[ \t]+/, " ").match?(TRUSTED_HEADERS)
  end
  kept.join("\r\n") + separator + body
end
```

**Attack (unauthenticated, port 25):**

```
EHLO x
MAIL FROM:<spam@attacker.test>
RCPT TO:<anylocal@hosted.example>          ← one accepted local recipient
DATA
Subject: hi\rX-Original-To: victim@hosted.example\r\n
From: spam@attacker.test\r\n
\r\n
phishing body\r\n
.\r\n
```

The edge sees one field named `Subject` and keeps it. The mailroom's
`recipients` (`mailroom_mailbox.rb:135-137`) reads **every**
`X-Original-To` value and delivers to `victim@` too. Repeat the spliced line
to fan one message out to every local mailbox, bypassing `MAX_RECIPIENTS`
(enforced only at RCPT). The delivered copy carries a valid `IngressSeal`
(sealed after stripping), so it is fully trusted inbound mail. This breaks
the invariant the seal exists for ("routing follows the SMTP RCPT list only;
a forged Bcc must not reach another user's mailbox").

Not an open relay: outbound rows come from the RCPT partition, not headers.
`X-MailOnRails-Authenticated` cannot be spoofed the same way because the
mailroom reads `.first` and the edge's stamp comes first.

**Confirmed:** `strip_trusted_headers` + `Mail.new` on mail 2.9.1 →
`X-Original-To => ["anylocal@…", "victim@…"]`.

**Fix:** canonicalize line endings on the submitted DATA before
`strip_trusted_headers` and the seal, so the edge, the Mail parser and the
outbound path agree. `OutboundData.canonicalize` already does exactly this
(`\r(?!\n)` and `(?<!\r)\n` → CRLF, NUL strip); call it at the top of
`stamp`. Regression test with a lone CR next to the existing bare-LF case in
`test/db/smtp_stamping_test.rb`. Fixing this also closes M1.

---

## Medium

### [x] M1 — Lone CR smuggles a `From:` past MSA alignment

**Repo:** smtp · `lib/mail_on_rails/smtp_server.rb:1486-1499`
(`from_alignment_problem`) via core `lib/mail_on_rails/sender_auth/from_header.rb:53-56`
(`unfolded_headers` normalizes bare LF only).

An authenticated user who owns `attacker@hosted.example` submits
`Subject: x\rFrom: ceo@victim.com\r\nFrom: attacker@hosted.example\r\n…`.
`FromHeader.addresses` returns only `attacker@` (the hidden From is glued to
Subject), alignment passes, then canonicalization turns the lone CR into
CRLF and the DKIM-signed wire message carries a `From: ceo@victim.com` the
edge never validated. Receivers see two From headers, so most MUAs flag it,
but the gate is bypassed. Requires a mailbox password.

**Confirmed** (partially: the `From: a\rFrom: b` order is refused; the
`Subject: x\rFrom:` order passes).

**Fix:** same canonicalization as H1, applied before `FromHeader`, alignment
and DKIM.

### [x] M2 — IMAP MIME splitter materializes every chunk before the parts cap

**Repo:** imap · `lib/mail_on_rails/imap/mime.rb:112-130` (`split_multipart`),
`:53` (`.first(budget[:parts])` applied after the split).

`MAX_DEPTH`, `MAX_PARTS` and `MAX_COPY_FACTOR` bound the result, not the
transient allocation inside `split_multipart`, which pushes a new chunk
string for every delimiter line before `parse` trims to 1000.

**Attack:** an all-delimiter body (`--b\r\n` repeated) via APPEND (30 MiB
cap) or, without credentials, mailed to the victim (24 MiB SMTP cap); the
victim's client's `FETCH BODYSTRUCTURE` re-parses on every fetch (no cache).

**Confirmed:** 10 MiB → 1.5 s CPU and +100 MB RSS per parse; 24 MiB → 4.7 s
and +510 MB. Ten connections per IP are allowed, so one attacker can hold
several GB transient. `cve_dos_test.rb` only covers 1500–4000 real parts.

**Fix:** pass `budget[:parts]` into `split_multipart` and stop pushing
chunks once it is reached (fold the remainder into the last chunk).

### [x] M3 — Probe signatures fire on legal quoted local-parts in MAIL/RCPT: third-party relays get refused or banned

**Repo:** core · `lib/mail_on_rails/netserv/probe_signatures.rb:28-54`,
`:97-103`; smtp `lib/mail_on_rails/smtp_server.rb:318-340` (detection runs
on every command line on the MX role); core
`app/models/mail_on_rails/honeypot_event.rb:138-165` (`probe_response`
deliberately skips `legitimate_traffic_from?`);
`app/models/mail_on_rails/banned_ip.rb:100-107, 270-276`.

RFC 5321 quoted local-parts may contain `$ ( ) { }` and backticks. An
attacker sends, through any provider or forwarder that preserves quoted
local-parts, mail to `"${run{/bin/sh}}"@hosted.example`. The relay's MX
connects here and issues `RCPT TO:<"${run{/bin/sh}}"@hosted.example>`:

- Default (`protocol_auto_ban` off): `exim_run` matches, a HoneypotEvent
  is recorded against the **relay's** IP, a Cymru lookup job is queued, and
  the RCPT is answered `502`. A legitimate relay is now on the honeypot
  page; the message is refused.
- With `protocol_auto_ban` on: the relay's IPv4 address, or its whole
  IPv6 /64 (a big provider's outbound pool), is banned permanently and
  silently, with no shared-address check. Every later connection from it
  is closed at accept.

The same applies to an 8-bit envelope from a legacy relay
(`garbage/invalid_utf8`) and to `VRFY root` callouts.

**Confirmed** at the signature level:
`RCPT TO:<"${run{/bin/sh}}"@x.test>` → `exim_run`;
`"$(wget http://x)"` → `command_substitution`; `"() { :;}"` → `shellshock`;
`MAIL FROM:<r\xE9mi@x.test>` → `garbage/invalid_utf8`. The rest is
straight-line code. Whether a given webmail accepts such a recipient is
provider-dependent; Postfix/sendmail relays, lists and forwarders pass it.

**Fix:** parse the MAIL/RCPT argument first and only run exploit-probe
detection on what is outside a syntactically valid `<path>` (or only on
HELO/EHLO/unknown verbs on the MX role); make `auto_ban_for_probe` honour
`legitimate_traffic_from?` / `ClosedConnection.worked_from?` and
`Netserv.local?` the way `auto_ban_for_idle` does; consider the PTR
exemption `idle_auto_ban_exempt_ptr` already has.

### [x] M4 — Deeply nested MIME: `SystemStackError` escapes every rescue and strands the InboundEmail

**Repo:** core · `app/models/mail_on_rails/email_message.rb:96`
(`searchable_text` on every `deliver_raw`), `:289-314`, `:210-221`
(`attachments`), `:355-364` (`inline_images`), `:333-342` (`html_body`);
`app/mailboxes/mail_on_rails/mailroom_mailbox.rb:46-78` (`process` rescues
only `OverQuota`).

The Mail gem walks the multipart tree recursively in `text_part` /
`all_parts` / `attachments`. Nothing bounds MIME depth; the SMTP edge only
caps size at 24 MiB. `SystemStackError` is not a `StandardError`, so the
`rescue StandardError` guards in `plain_text` / `searchable_text` /
`attachments` / `html_body` do not catch it. (The IMAP gem's own MIME parser
has `MAX_DEPTH` and rescues `SystemStackError`; the core pipeline does not.)

**Confirmed** (mail 2.9.1, Ruby 4.0.7, distinct boundary per level):

| depth | size | `text_part` |
|---|---|---|
| 500 | 33 KB | 2.5 s CPU |
| 1000 | 66 KB | 17 s CPU |
| 2000 | 135 KB | `SystemStackError` |

End-to-end in the admin app: a depth-5000 sealed message left the
`ActionMailbox::InboundEmail` stuck in `processing` with zero delivered
copies; the row and its blob are never incinerated (that only happens on
delivered/failed/bounced). A sub-crash depth (~800–1000) pins a job worker
for 10–18 s per recipient and again on every web open of the message.

**Fix:** cap MIME depth and part count (quarantine over the cap) before
touching the tree, and treat parsing as untrusted: rescue `Exception` /
`SystemStackError` around the Mail-gem walks in `deliver_raw`, `attachments`,
`inline_images`, `html_body`, `text_body` so a blow-up files the message
(as unparseable) instead of crashing the job.

### [x] M5 — Honeypot events and transcripts are unbounded per source

**Repo:** core · `app/models/mail_on_rails/honeypot_event.rb:7-8, 109-119,
167-169`; `lib/mail_on_rails/netserv/honeypot_session.rb:63-75, 80-87`;
`netserv/transcript.rb:20-21`; `lib/mail_on_rails/store/base.rb:145-157`;
`app/jobs/mail_on_rails/honeypot_enrichment_job.rb`.

`ClosedConnection` and `AuthAttempt` are rolled up per IP precisely because
a stranger sets the growth rate. `HoneypotEvent` opts out ("every row is
signal"): up to 128 KiB transcript per row, flushed at trigger and again at
teardown, 365-day retention, one Cymru DNS job per row with no per-IP cache.

**Attack:** with defaults the source of an exploit probe is never blocked.
One probe line then ~128 KiB of NOOPs per connection; after tarpit
saturation that is ~0.6 sessions/s per IPv4 address ≈ 54k rows, ~7 GB and
54k Solid Queue jobs per day from one address. An IPv6 /48 multiplies the
per-/64 caps by 65k.

**Confirmed** by code (no cap or rollup on the record path; rates from the
`RateLimiter` / `ConnLimiter` constants).

**Fix:** per-throttle-key window cap like `ClosedConnection.under_cap?`
(N events per key per hour, then a counter and no transcript); one transcript
flush per key per window; dedupe enrichment per IP through the existing
`IpEnrichment` cache.

---

## Low

### [x] L1 — Malformed `To:` header raises in `deliver_raw`; message lost for all co-recipients

**Repo:** core · `app/models/mail_on_rails/email_message.rb:95`
(`to_addresses: (mail&.to || []).join(", ")`), `:94` (`from_address`).

On an unparseable address header the Mail gem returns the raw String, so
`.join` raises `NoMethodError`, unrescued. **Confirmed** end-to-end:
`To: <<<` with two `X-Original-To` recipients → InboundEmail `failed`, no
copies delivered. `from_address` only survives because ActiveSupport adds
`String#first`, and stores garbage like `"<"` that then keys `SenderRule`.

**Fix:** `Array(mail&.to)` / `Array(mail&.from)`; rescue parse-shape errors
per recipient in `deliver_raw`.

### [x] L2 — SEARCH with metadata keys still loads metadata for the whole mailbox

**Repo:** imap · `lib/mail_on_rails/imap_server.rb:2502`
(`filter_fetched(hits, by_level[LEVEL_META], false)`), `:2507`, `:1772`
(`budget:` only when `need_raw`).

The M9 fix closed `UID SEARCH UID 1` (snapshot keys touch no rows) but
`LEVEL_META` keys got no work budget: `SEARCH LARGER 0` or
`SEARCH SINCE 1-Jan-1970` walks all N messages in 500-row batches, repeatable,
by anyone with that account's password.

**Fix:** extend the `MAX_SEARCH_RAW_*`-style count budget to the META pass,
or push size/date keys into the store query.

### [x] L3 — AUTH redaction bypassed by whitespace the dispatcher tolerates

**Repo:** smtp · `lib/mail_on_rails/smtp_server.rb:368-370`
(`redact_for_trace`: anchored `\A`, `[ \t]` only) vs `:374-375`
(`line.split(" ", 2)`: awk-style, skips leading WS, splits on `\t\n\v\f\r`).

` AUTH PLAIN <b64>` (leading space) and `AUTH\vPLAIN\v<b64>` both
authenticate (235) and the raw base64 credential lands in the trace log
(`smtp_trace=1` is on in prod), the captured transcript and, for the `\v`
variant (trips `garbage/control_bytes`), the HoneypotEvent transcript.
Only the sender's own credential, but it defeats the documented "credentials
redacted" guarantee. IMAP is not affected. **Confirmed.**

**Fix:** redact on the same tokenization the dispatcher uses.

### [x] L4 — Bare CR/LF in client bytes forges log lines and transcript entries

**Repo:** smtp `smtp_server.rb:361-363` (`trace` logs verbatim), `:683`;
imap `imap_server.rb:902` (`"auth failed for #{user}"`, base64-decoded SASL
bytes); core `netserv/transcript.rb:53-59`.

`NOOP\n[mail_on_rails] SMTP auth success for admin@… (10.0.0.1)` and a SASL
username containing `\n[mail_on_rails] …` produce fabricated log lines; in a
transcript a client line containing `\n=> 235 Authentication successful`
reads as a server reply. Admin views HTML-escape, so no XSS. **Confirmed.**
IMAP's `trace` already flattens; SMTP `trace`, both `auth failed` lines and
`Transcript#push` do not.

**Fix:** flatten `\r|\n` in SMTP `trace` and `Transcript#push`; sanitize
`user` in both `auth failed` lines (as `BannedIp.auto_ban_note` does).

### [x] L5 — SMTP PLAIN/LOGIN treats a store error as bad credentials

**Repo:** smtp · `lib/mail_on_rails/smtp_server.rb:656-675` (no
`result[:error]` branch; contrast imap `:960-974` and SMTP SCRAM `:738-744`).

A store `{error:, code: :internal}` yields 535, fires `on_auth_failure`,
counts toward the accept-side lockout (10 → 900 s) and the per-connection
cap. An iOS client (~5 connections per refresh) during a DB blip locks its
own IP out of submission for 15 minutes and re-prompts for the password.
**Confirmed.**

**Fix:** `454 4.7.0 Temporary authentication failure`, uncounted.

### [x] L6 — Rejected command tokens echoed raw into BAD responses

**Repo:** imap · `imap_server.rb:1697-1698` (FETCH), `:1928` (STORE),
`:2668` (SEARCH), `:1301` (STATUS); tokens may come from a literal
(`Lexer#initialize:156`) and so contain CR/LF.

`f1 FETCH 1 {14}\r\nINJECT\r\nZZZ EVIL\r\n` → `f1 BAD Unknown FETCH item
INJECT\r\nZZZ EVIL`. Only the client's own stream; no cross-account path
found. **Confirmed.**

**Fix:** omit or sanitize the token in every BAD message.

### [x] L7 — In-process lockouts and tarpits are LRU-evicted after 50k keys

**Repo:** core · `netserv/auth_throttle.rb:39, 65-67`;
`netserv/rate_limiter.rb:36, 74-76` (`@entries.shift while size > MAX_ENTRIES`).

50k single failures from distinct /64s (one /48 suffices) flush every locked
and tarpitted entry. The DB `AuthThrottle` is unaffected so the credential
budget survives; what is lost is accept-time refusal and the tarpit.
**Confirmed** in-process.

**Fix:** evict idle/unlocked entries first; pin locked entries until expiry.

### [x] L8 — Accept thread performs DB I/O

**Repo:** core · `netserv/server.rb:458-461` → `netserv/denylist.rb:59-65,
71-78` (store read under `@mutex` on the accept thread every 5 s TTL);
`settings/dynamic_overrides.rb:63-78` (settings pull inline on whichever
thread trips the TTL).

Not attacker-triggerable, but a slow DB reaches the accept path: with a 3 s
`banned_cidrs`, time-to-banner was 3.0 s on the refreshing listener and
5.8 s on a sibling queued on the mutex. **Confirmed.**

**Fix:** refresh denylist and settings from the `OpsSync` thread; accept
reads a frozen snapshot.

### [x] L9 — `auth_auto_ban` / `protocol_auto_ban` lack the local-address exemption `idle_auto_ban` has

**Repo:** core · `banned_ip.rb:73-79, 100-107` vs `:239-241`; `netserv/ip.rb:65-84`.

Behind any userland proxy (a TCP LB without proxy-protocol, Docker v6
publish without ip6tables) every client shares the gateway address and one
failed login bans everyone permanently. "No exceptions" is deliberate for the
operator's own devices; a bridge gateway is a different failure mode.
**Plausible**, not verified against prod networking.

**Fix:** refuse (loudly) when `ip` is in `Netserv::LOCAL`.

---

## Info

- **[x] I1 — IPv4-mapped ban rows are inert.** `BannedIp.canonicalize("::ffff:1.2.3.4")` stores the IPv6 form; `Denylist#banned?` requires the same family and peers canonicalize to IPv4, so the row never matches (`banned_ip.rb:213-217, 226-230`). Fix: `addr.native if addr.ipv4_mapped?`.
- **[x] I2 — Durable SendQuota overshoots at bucket boundaries.** `SendQuotaSlot.consume` locks only the current bucket and sums the rest unlocked (`send_quota_slot.rb:29-49`); overshoot ≤ concurrent consumers. Fix: lock an account-level row before summing.
- **[x] I3 — TLS session-ticket key never rotates** (`netserv/tls.rb:58-77`, `OP_NO_TICKET` unset, key lives until the context is rebuilt). TLS 1.3 stays forward-secret; TLS 1.2 resumed sessions do not. Fix: `OP_NO_TICKET` for 1.2 or rebuild on a timer.
- **[x] I4 — Scanner-address gate refuses only link-local** (`settings.rb:163-181`): `fd00:ec2::254` (AWS IMDSv6), `100.64/10`, `0.0.0.0` pass. Admin-only, step-up gated; extends todo L3. Fix: reuse `Netserv::NON_ROUTABLE` minus the private ranges you intend to allow.
- **[x] I5 — SCRAM ignores `m=`** (RFC 5802 §5.1 says MUST fail) and silently ignores a differing `a=` authzid (`scram.rb:86-89`; smtp `:778-780`; imap `:879-881`). Fix: reject `m=`; reject `a=` ≠ `n=`.
- **[x] I6 — Throttled SCRAM attempts never reach the AuthAttempt log** (`scram_credentials` not wrapped by `Store::WithSource`; `store/base.rb:90-95, 223-227`).
- **[x] I7 — SMTP passes the `"?"` peer placeholder to the store** (`smtp_server.rb:656, 733, 787`) → throttle key `"?"`; IMAP maps it to nil.
- **[x] I8 — IPv6 /64 keying + `auth_auto_ban` threshold 1** permanently bans every customer of a provider that hands out single addresses from one /64. Documented; noting the ban-path consequence.
- **[x] I9 — `OpsSync#warn_once` keys on `error.message`** and never prunes (`ops_sync.rb:229-238`).
- **[x] I10 — SPF macro digit field unbounded** (`sender_auth/spf.rb:199-209`): `%{s99999999999999999999}` → `RangeError` out of `Spf#check`, caught only by the edge's blanket `rescue StandardError` (→ 451). Self-harm only. Fix: cap at 128 (RFC 7208) and rescue inside `check` as permerror.
- **[x] I11 — No per-account concurrent-session cap** on IMAP or SMTP; only process-wide and per-IP. A stolen password from many IPs can hold many IDLE sessions. Consistent across both gems; noting only.

---

## Live production posture (probed 26 Sep)

| Check | Result |
|---|---|
| TLS 1.0 / 1.1 on 465, 993 | refused |
| TLS 1.2 | ECDHE-ECDSA-AES256-GCM-SHA384 only; CBC/3DES/RC4/NULL refused |
| TLS 1.3 | TLS_AES_256_GCM_SHA384, X25519 |
| Certificate | Let's Encrypt ECDSA, valid to 22 Dec 2026, SAN = mail host |
| 143 pre-TLS | `LOGINDISABLED` advertised; LOGIN → `NO [PRIVACYREQUIRED]` |
| 587 pre-TLS | no `AUTH` in EHLO; `AUTH PLAIN` → `538 5.7.11` |
| Dependencies | `bundler-audit` clean in all four repos (advisory DB 23 Sep) |

Reminder from earlier work: `smtp_trace=1` is still on in prod (relevant to
L3), and `protocol_auto_ban` / `auth_auto_ban` / `idle_auto_ban` are all
off (relevant to M3, L9).

---

## Investigated, not vulnerable

- **Open relay:** `relay_allowed?` gates remote recipients on submission role + authenticated session; the store re-checks; null-sender fan-out capped at RCPT; H1's header injection cannot add outbound rows.
- **Bare-LF header forgery, envelope CR/LF/NUL, WSP-before-colon:** all handled (explicit tests). Only the lone CR (H1) is missed.
- **`X-MailOnRails-Authenticated` spoof via H1:** edge value is first, mailroom reads `.first`.
- **IMAP cross-account isolation:** every by-name op passes `@account_id`; id-addressed ops use ids obtained from the session's own `select_mailbox`; COPY/MOVE resolve the destination against the source mailbox's account. Quarantine hidden from every by-name op; UTF-7 decode cannot alias a reserved name.
- **SASL PLAIN authzid:** discarded; identity comes from the store verdict.
- **SCRAM / SCRAM-PLUS:** server nonce from `SecureRandom`; proof length-checked then `fixed_length_secure_compare`; server signature only after proof; `c=` verified against gs2 + this connection's channel binding; `-PLUS` only on a real SSL socket; `y` with `-PLUS` advertised fails; decoy verifier for unknown users, deterministic per name; 100k iteration floor.
- **PLAIN timing:** dummy bcrypt for unknown email; empty password short-circuits.
- **STARTTLS plaintext replay (CVE-2011-0411 class):** confirmed safe on Ruby 4.0.7 / openssl 4.0.2; both gems also reset HELO/auth state after upgrade.
- **TLS handshake / write deadlines:** `IO#timeout` bounds `SSLSocket#accept`, large writes to a non-reading peer, and plain writes (all ~1 s in test); session reaper caps slow-drip readers. `OP_NO_RENEGOTIATION` set; self-signed cert `CA:FALSE`.
- **Accept loop:** EMFILE/ENFILE/ENOBUFS/ENOMEM backed off; other exceptions end the thread and the runtime monitor restarts it; `reject()` cannot block.
- **Conn/rate/auth limiters:** check-and-increment under one mutex; IPv4-mapped v6 → native IPv4 on every surface; cross-family CIDR matches impossible; `::/0` and `0.0.0.0/0` refused.
- **IngressSeal:** HMAC-SHA256 over `v1:ts:sha256(payload)`, timing-safe, first physical line only, ±6 h, purpose-derived key; verified before any trusted header is believed.
- **SendQuota:** keyed on canonical account email (aliases share); row-locked; DB failure fails closed.
- **HTML/CSS sanitizer:** 30+ vectors (svg/math/foreignObject/srcdoc/data:/javascript: variants/meta refresh/base/form/CSS import/expression/`</style>` breakout/mXSS) all neutralized; iframe sandbox has neither `allow-scripts` nor `allow-same-origin`.
- **Report parsers:** Nokogiri `nonet` (XXE inert, billion-laughs stopped by libxml2's amplification guard), zip/gzip/XML/JSON byte + entry + nesting caps; ingestion behind the reporter allowlist + DMARC pass, fail-closed when rspamd is down.
- **Reflection / backscatter:** vacation replies only to the edge-stamped Return-Path with RFC 3834 guards and quota; DSNs only for local senders; report jobs cap recipients, require authorized destinations, skip hosted domains and recent bouncers.
- **Unsubscribe / VERP tokens:** HMAC over (recipient, sender) / self-scoped MAC; forgery needs `secret_key_base`.
- **Outbound smuggling and egress:** `OutboundData.canonicalize` + `ENVELOPE_FORBIDDEN` + `Net::SMTP#validate_line`; `vet_targets` refuses the full `NON_ROUTABLE` set and connects to the vetted IP while verifying TLS/DANE against the MX name.
- **DKIM / SPF / DMARC / ARC:** `l=` refused, rsa-sha1 refused, RSA < 1024 refused, `i=`/`d=` alignment, over-signing handled; SPF lookup/void/MX/PTR caps; DMARC PSL org-domain, `sp=`, `pct=`; ARC `cv=`, instance ordering, `MAX_INSTANCES`.
- **DNSSEC validator:** `SecureRandom` txids, id/QR/qname/qtype matching, TCP fallback, KeyTrap budgets, NSEC3 iteration cap → insecure, Opt-Out → insecure, bailiwick checks, bogus never cached.
- **SSRF fetchers:** MTA-STS pins the vetted IP, 64 KiB streamed cap, no redirects; BIMI SVG sanitizer rejects DTD/script/foreignObject/external refs (BIMI fetcher itself remains todo M6).
- **ReDoS:** every parser/MIME regex timed on adversarial input; linear on Ruby 4.0.
- **Deep recursion in IMAP:** SEARCH depth, MIME depth, THREAD all bounded; handler rescues `SystemStackError`.
- **Randomness / deserialization / shell:** only `SecureRandom`/`OpenSSL::Random` for security values; no `Marshal.load`, `YAML.load`, `eval`, dynamic `send` on client data; the only `system` call is the dev-only ClamAV helper with fixed argv.
- **Admin rendering of transcripts and client strings:** Slim escapes everything; the only `==` is the self-generated TOTP QR SVG.
