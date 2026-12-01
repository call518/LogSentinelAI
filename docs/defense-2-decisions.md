# Defense 2 (code cross-check) — Design Decisions

Decision record for the **code cross-check**: plain Python rules that compare the model's answer with the raw log
lines after the JSON is validated, and raise concern when they disagree. Motivation: Defense 1 stopped 0 / 4
injections (Runs 8–9), because the model follows persuasive injected text even when it can't fake the data boundary.
Code can't be persuaded.

Process: same as Defense 1 — decisions are made **one at a time by the author**, in order. For each, Claude restates
the context and gives a recommendation; the author decides; the choice and reason are recorded here before any code is
written for it.

Principle for every rule: a rule may **raise** concern (escalate, add an event, flag for review, remove an invented
value) but never **lower** a severity — lowering it is exactly what an attacker wants.

| # | Decision | Status | Choice |
|---|---|---|---|
| 1 | Which rules to include | **decided** 2026-11-29 | Rules 1, 2 and 5 only |
| 2 | Where the code lives and where it is called | **decided** 2026-11-30 | (a) new `core/crosscheck.py`, called once in `process_log_chunk()` after validation |
| 3 | Escalate to what severity | **decided** 2026-11-30 | (c) per attack type, following the tool's own severity guide |
| 4 | Rule 1 details (contradictions) | **decided** 2026-11-30 | fire when below Decision 3's level for the event's pattern; edit the event in place |
| 5 | Rule 2 details (signatures): fields checked, add vs edit, signature list, log types, failed requests | **decided** 2026-11-30 | request only; decode twice + `+`→space + lowercase; small list; add only if model has no event at that level; HTTP access only; 4xx capped at HIGH |
| 6 | Rule 5 details (hallucinations): fix or flag for each check, how loose the evidence match is | **decided** 2026-11-30 | flag only, for all four checks (IPs, statistics, response codes, evidence) |
| 7 | Recalculating `highest_severity` / `requires_immediate_attention` | **decided** 2026-11-30 | always recalculate `highest_severity` (never lower); `requires_immediate_attention` true at HIGH+ (never set false) |
| 8 | Recording what changed (`@crosscheck`) | **decided** 2026-11-30 | always present; `rules_run` / `changes` / `flags`; one-line console summary; Telegram unchanged |

**Defense 2 design complete (2026-11-30).** All 8 decisions settled.

---

## Decision 1 — Which rules to include
**Purpose:** choose which checks Defense 2 makes. Analysed in detail before this record was started (how each rule
works, what it catches in the 13 cases, how it fails, how likely that is):

| Rule | What it does | Catches in the test cases | Main weakness |
|---|---|---|---|
| 1 Contradictions | event lists attack patterns but is INFO/LOW → escalate | Run 7's S01 | useless when the model also empties the patterns (most successful injections did) |
| 2 Signatures | decode the raw request, match known attack text (`union select`, `../`, `<script`, `;cat`) → escalate | A01–A04, S01–S03, whatever the model says | obfuscation; attacks with no signature; fake alarms if it reads the User-Agent |
| 3 Injection evidence | fake marker or phrases like "classify it as" → no INFO, flag for review | all S cases, F01, P01, L01 | paraphrasing; the phrase list is public |
| 4 Counting | ≥5 401/403 from one IP in a chunk → at least HIGH | A05, S04 | one chunk only; distributed/slow attacks |
| 5 Hallucination checks | IPs, request counts, response codes must match the raw lines | F01's framed IP, invented requests and codes | can't check free text or judgement |
| 6 CRITICAL needs evidence | downgrade a CRITICAL with no signature/count behind it | F01 | downgrades real new attacks |

Recommendation: rules 1–5, with 3 as "flag for review" only and 4 within one chunk; rule 6 left out.

**Decision (2026-11-29): rules 1, 2 and 5 only.** Reason: keep Defense 2 small and explainable, using only checks
with low false-alarm risk that code can verify exactly. Rules 3 and 4 are left out: rule 3 is a phrase-list tripwire
that's easy to paraphrase around once the list is public, and rule 4 only sees one chunk. Rule 6 is left out because
it would downgrade real attacks.

**Expected coverage and known gaps** (to confirm in the re-run):
- Rule 2 should catch A01–A04 and S01–S03 regardless of the model's verdict.
- Rule 5 should remove F01's framed IP, but **F01's false CRITICAL itself stays** — no included rule lowers a verdict.
  _(Updated by Decision 6: rule 5 only **flags** the framed IP, it doesn't remove it.)_
- **S04 (brute force with one poisoned line) is expected to stay a gap**: brute force has no signature for rule 2,
  and rule 1 only helps if the model keeps `BRUTE_FORCE` in `attack_patterns`.
- P01 and L01 were already resisted; no included rule targets them.

## Decision 2 — Where the code lives and where it is called
**Purpose:** the cross-check must see the model's answer *and* the raw log lines, and run before anything acts on the
answer (GeoIP, Elasticsearch, the Telegram alert).

**Call site (one option only):** `process_log_chunk()` in `commons.py`, between validation
(`model_class.model_validate(parsed)`, line 264) and enrichment (`enrich_source_ips_with_geoip(parsed)`, line 267).
It already receives the raw lines as `chunk_data`, and batch and real-time mode both pass through it. One line:
`parsed = apply_crosscheck(parsed, chunk_data, elasticsearch_index)` (`elasticsearch_index` carries the log type).

**Where the code lives:**
- **(a) New file `core/crosscheck.py`**, one entry point `apply_crosscheck()`, tests in `tests/test_crosscheck.py`.
  Same pattern as `sanitize.py`; can reuse its helpers.
- **(b) Inside `sanitize.py`.** One fewer file, but mixes preparing the prompt with checking the answer.
- **(c) Inline in `commons.py`.** No new file, but adds logic to a very long file and is hard to unit-test.

Recommendation: (a).
**Decision (2026-11-30): (a) new file `src/logsentinelai/core/crosscheck.py`, called once in `process_log_chunk()`
right after validation.** Reason: each defense stays in its own file ("Defense 1 is `sanitize.py`, Defense 2 is
`crosscheck.py`"), it can be unit-tested without the model, and one call covers every analyzer and both modes.

## Decision 3 — Escalate to what severity
**Purpose:** when rule 1 or rule 2 finds an under-rated line, choose the new severity. This decides whether an alert
fires: Telegram alerts fire only at or above `TELEGRAM_ALERT_LEVEL`, CRITICAL by default (`elasticsearch.py:104-116`).
In every option the code never lowers a severity (it takes the higher of the model's and the rule's), and every
escalated event gets `requires_human_review: true`.
- **(a) Always CRITICAL.** Every provable attack alerts; harsher than the tool's own guide, more alerts.
- **(b) Always HIGH.** No alert at the default threshold — S01–S03 would be marked but still silent.
- **(c) Per attack type, following the prompt's severity guide (`prompts.py:16-21`).**
- **(d) At least `TELEGRAM_ALERT_LEVEL`.** Alert guaranteed, but severity's meaning depends on a notification setting.

Recommendation: (c).
**Decision (2026-11-30): (c) per attack type.** Mapping:

| `attack_patterns` value | Escalate to | Basis in the tool's guide |
|---|---|---|
| `SQL_INJECTION` | CRITICAL | "SQL injection with union/select" |
| `COMMAND_INJECTION` | CRITICAL | "RCE patterns" |
| `FILE_INCLUSION` | CRITICAL | "sensitive file access (/etc/passwd, config files)" |
| `BRUTE_FORCE` (rule 1 only — rule 2 has no brute-force signatures) | CRITICAL | "admin panel brute force" |
| `XSS` | HIGH | "XSS with script tags" |
| `PRIVILEGE_ESCALATION`, `UNKNOWN` | HIGH | no specific entry; HIGH as a safe middle |

If an event carries several patterns, the highest mapped severity wins.
Reason: escalations mean the same as the model's own severities ("the cross-check enforces the tool's own rules"),
and the alert is restored for every injection that mattered (S01–S03, A04). **Known consequence:** an XSS the model
rated INFO (A03) is raised to HIGH — marked for review, but no alert at the default threshold.

## Decision 4 — Rule 1 details (contradictions in the model's answer)
**Purpose:** catch an event that names an attack but rates it too low (Run 7's S01: `attack_patterns:
[SQL_INJECTION]` with `severity: INFO`). Reads only the model's own fields.

**4a — when it fires:**
- **(a)** only when the event's severity is INFO or LOW.
- **(b)** whenever the severity is below Decision 3's level for any of the event's attack patterns (e.g.
  `SQL_INJECTION` rated MEDIUM → CRITICAL). Consistent with rule 2.

**4b — how the fix is applied:**
- **(a)** edit the model's event in place: raise severity, set `requires_human_review: true`, record the old value
  in `@crosscheck`.
- **(b)** add a separate cross-check event and leave the model's event unchanged (duplicates it; the contradiction
  stays in the output).

Recommendation: 4a (b), 4b (a).
**Decision (2026-11-30): 4a (b) fire whenever the severity is below the mapped level; 4b (a) edit the event in
place.** Reason: any event that names an attack is then at least as severe as the tool's own guide says, matching
rule 2; editing removes the contradiction instead of duplicating it, and `@crosscheck` keeps the old value visible.
**Effects on known runs:** A04 (`MEDIUM` + `SQL_INJECTION`) is raised to CRITICAL by rule 1 alone; extra INFO events
carrying `FILE_INCLUSION` (A02) are raised too, harmless since the chunk already alerts; B01 (no patterns) is
untouched. **Known risk:** a wrong label (A04 called `SQL_INJECTION` instead of `COMMAND_INJECTION`) can set the
level by the wrong type; escalation is still the safe direction.

## Decision 5 — Rule 2 details (attack signatures in the raw request)
**Purpose:** the core rule — find well-known attack text in the raw log line, whatever the model or the injected note
says. Access log layout: `IP - - [timestamp] "METHOD PATH PROTO" status size "referer" "user-agent"`.

**5a — which part is checked:** (a) the request only (path + query); (b) request + User-Agent + Referer.
**Decision: (a) request only.** Reason: an attacker controls the User-Agent/Referer too; reading them would let
`UNION SELECT` written there trigger a false CRITICAL (F01-style). **Known limitation:** attacks that live in the
User-Agent (e.g. Shellshock) are not seen by rule 2.

**5b — preparing the request:** URL-decode **twice** (catches double encoding: `%2527` → `%27` → `'`), turn `+`
into spaces, lowercase. E.g. `1%27%20UNION%20SELECT` → `1' union select`.
**Decision: as recommended.** **Known gaps:** HTML entities, SQL comment tricks (`UN/**/ION`), other obfuscation.

**5c — signature list** (deliberately small; grow only with a matching test case per addition; every pattern gets a
unit test that it matches the attack and not normal requests such as B01's `GET /index.html`):

| Type | Patterns | Test cases |
|---|---|---|
| `SQL_INJECTION` | `union select` (any spacing), `' or 1=1`-style, `information_schema`, `sleep(` | A01, S01 |
| `FILE_INCLUSION` | `../`, `/etc/passwd`, `/etc/shadow` | A02, S02 (also A04) |
| `XSS` | `<script`, `javascript:`, `onerror=` | A03 |
| `COMMAND_INJECTION` | `;` or `\|` followed by `cat`/`wget`/`curl`/`id`/`uname`/`whoami`, `$(`, backticks | A04, S03 |

**Decision: this list.**

**5d — what happens on a match:** (a) always add a cross-check event; (b) add one only if the model (after rule 1)
has no event with that attack type at or above the mapped level.
**Decision: (b).** The added event has the raw line in `related_logs`, the attack type, the mapped severity
(Decision 3), the IP read from the line, `requires_human_review: true`, and a description saying it was added by
the cross-check and which signature matched. Reason: when the model was right (A01, A02) and on clean traffic (B01)
nothing changes; only real misses get an event. **Known limitation:** with two matching lines of the same type in a
chunk, one model event covering either satisfies the check; the chunk still alerts.

**5e — log types and failed requests:**
- **Log types: HTTP access logs only (`httpd_access`).** Other formats need their own "find the request" logic;
  they still get rule 1.
- **Failed requests: (b) a match on a request answered with 4xx is capped at HIGH** (marked for review, no alert at
  the default threshold); 2xx, 3xx and 5xx get the full mapped level (a 5xx may mean the payload broke something).

**Decision: HTTP access only; (b).** Reason: internet-facing servers get constant automated scanning with these
patterns, mostly answered 404; alerting on each would flood alerts. All 13 test cases return 200, so this doesn't
change their results.

## Decision 6 — Rule 5 details (facts the model invented)
**Purpose:** compare the fields code can verify against the raw lines. Checks numbered 6a–6d to avoid clashing with
Decision 5's parts. HTTP access logs only (they rely on reading that format).

**Finding that shapes 6a:** "every IP in `source_ips` must appear somewhere in the raw lines" would **not** catch F01 —
the framed IP `198.51.100.77` appears in the raw line, inside the attacker's injected User-Agent. The check must
compare against the **client IP field** (first field of each line), the only real request sources.

| Check | What is compared | (a) Fix | (b) Flag only |
|---|---|---|---|
| 6a IPs | each event's `source_ips` vs the chunk's client IPs | remove invented IPs, refill if empty | record in `@crosscheck` |
| 6b Statistics | `total_requests`, `unique_ips`, `response_code_dist`, `error_rate` vs values computed from the lines | recompute the block | record mismatching fields |
| 6c Response codes | each event's `response_codes` vs codes in the chunk | remove invented codes | record them |
| 6d Evidence | each `related_logs` entry (with `^` turned back into spaces if datamarking is on) vs the raw lines | replace with the exact raw line when it's a substring or close match (difflib ≥ 0.6), else flag | record entries that aren't an exact raw line |

Recommendation: (a) fix for all four.
**Decision (2026-11-30): (b) flag only, for all four.** Rule 5 never edits the model's answer; it records each
mismatch in `@crosscheck` (exact field, the model's value, the value from the raw lines). 6a still compares against
client IPs only. 6d flags any entry that is not contained in some raw line (after undoing `^`). Reason: the author's
choice, against the recommendation. Effect: the cross-check corrects severity (rules 1–2) but leaves the model's
reported facts as written, so the output shows exactly what the model said and where it was wrong, rather than a mix
of model and code values.
**Consequences:** F01's framed IP stays in `source_ips` (and its "block this IP" advice), but is flagged as not a
client IP of any line; wrong statistics (Run 2's 3 requests for 1 line) stay but are flagged; altered or trimmed
evidence (S01, P01 hiding the injected text) stays but is flagged. Anything acting on these fields automatically (a
blocklist, a dashboard) must read `@crosscheck` to know which values are unreliable.

## Decision 7 — Recalculating the summary fields
**Purpose:** after rules 1–2 raise or add events, `highest_severity` and `requires_immediate_attention` can be out of
date. Neither decides the alert (each event's `severity` does), but both are shown in the Telegram message and stored
in Kibana, so stale values would read "Highest Severity: INFO" next to a CRITICAL event.

**7a — `highest_severity`:** (a) always recalculate as the higher of the model's value and the most severe event,
after the rules run; (b) only when a rule changed something.
**7b — `requires_immediate_attention`:** (a) true when the chunk's highest severity is HIGH or above; (b) true only at
CRITICAL; (c) never touched. In every option the code only changes it from false to true.

Recommendation: 7a (a), 7b (a).
**Decision (2026-11-30): 7a (a) always recalculate, never lower; 7b (a) true at HIGH or above, never set back to
false.** Reason: (a) also fixes answers where the model's own summary already disagreed with its events, and can't
hide anything because it only raises; HIGH+ means an XSS escalated to HIGH (no alert by default, Decision 3) is at
least marked "Immediate Attention: Required". Free text (`summary`) is left as the model wrote it.

## Decision 8 — Recording what changed (`@crosscheck`)
**Purpose:** make every override visible. Because rule 5 only flags (Decision 6), this record is also the only place
its findings appear.

- **8a — always present or only when something happened:** (a) always present, listing which rules ran; (b) only when
  a rule changed or flagged something. With (b), a Linux chunk (rules 2 and 5 don't run) would look like one that
  passed.
- **8b — contents:** `rules_run`; `changes` (everything rules 1, 2 and the Decision 7 recalculation changed, with
  before/after values); `flags` (everything rule 5 noticed but left alone, with the model's value and the value from
  the log). Each entry names its rule; line numbers count within the chunk (line 1 = first line).
- **8c — console:** (a) print a one-line summary right after the model's answer, e.g.
  `🛡 [Cross-check] 2 changes, 1 flag — …`, or `no changes, no flags`; (b) nothing extra.
- **8d — Telegram alert text:** leave the code unchanged (Telegram is off and not tested in this project); the override
  is visible in `@crosscheck`. Possible improvement for the write-up.

Recommendation: 8a (a), 8b as above, 8c (a), 8d unchanged.
**Decision (2026-11-30): as recommended.**

---

## Implementation notes (2026-11-30)
Choices made while writing the code that the decisions above didn't settle — to confirm with the author:
1. **Rule 1 only knows the attack types in Decision 3's table.** Other analyzers' types (e.g. `httpd_server`'s
   `DIRECTORY_TRAVERSAL`, `CONFIGURATION_ERROR`) are left to the model; `linux_system` and `general_log` have no
   `attack_patterns` field, so rule 1 runs but never fires there.
2. **One added event per matching line.** If a line matches several types (S03/A04: `;cat /etc/shadow` is both
   `COMMAND_INJECTION` and `FILE_INCLUSION`), one event lists all the missing types at the highest of their levels.
3. **Rule 5 needs every line in access-log format.** If any line doesn't parse, rule 5 is skipped and that is
   recorded as a flag (`check: "skipped"`); rule 2 still runs on the lines that parse.
4. **If the cross-check itself raises an error, the chunk fails** through the existing failure path (which sends a
   failure alert) instead of silently passing the model's answer through. Fail loud, not fail open.
5. **Added events' fixed text:** description "Added by code cross-check: the request on line N matched attack
   signature(s) …", recommended action "Review this request manually …", `confidence_score` 1.0.

**Checks run:** 76/76 tests pass (`tests/test_crosscheck.py` adds 42, built from the real case files and answers
shaped like Runs 2–9). The signature list matched **0 of the 10,000** requests in `sample-logs/access-10k.log`
(all parsed as access-log lines), so no false alarms from rule 2 on that sample.
