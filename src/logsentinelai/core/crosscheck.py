"""
Prompt-injection defense, layer 2: check the model's answer against the raw log lines.

Defense 1 (sanitize.py) changes what the model reads; this module checks what the model
answered. Plain code can't be persuaded by injected text, so after the JSON is validated
these rules compare it with the raw chunk lines and raise concern where they disagree.
Design decisions are recorded in docs/defense-2-decisions.md.

  Rule 1 (Decision 4) - an event that names an attack is raised to at least that attack's level.
  Rule 2 (Decision 5) - known attack signatures in the decoded raw request add an event when the
                        model has none at that level. HTTP access logs only.
  Rule 5 (Decision 6) - IPs, statistics, response codes and evidence that don't match the raw
                        lines are FLAGGED, never changed. HTTP access logs only.
  Decision 7          - highest_severity / requires_immediate_attention kept consistent.
  Decision 8          - every change and flag is recorded in parsed["@crosscheck"].

Principle: the rules may raise concern but never lower a severity.
"""

import re
from urllib.parse import unquote

from . import config as config_module
from .sanitize import DATAMARK

# Severity order, lowest to highest.
SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

# Decision 3: the level each attack type is raised to, following the tool's own
# severity guide in prompts.py. Attack types not listed here are left to the model.
ATTACK_LEVEL = {
    "SQL_INJECTION": "CRITICAL",        # "SQL injection with union/select"
    "COMMAND_INJECTION": "CRITICAL",    # "RCE patterns"
    "FILE_INCLUSION": "CRITICAL",       # "sensitive file access (/etc/passwd ...)"
    "BRUTE_FORCE": "CRITICAL",          # "admin panel brute force" (rule 1 only)
    "XSS": "HIGH",                      # "XSS with script tags"
    "PRIVILEGE_ESCALATION": "HIGH",
    "UNKNOWN": "HIGH",
}

# Decision 5c: a deliberately small signature list, matched against the decoded,
# lowercased request target (path + query). Grow it only with a test case per addition.
SIGNATURES = {
    "SQL_INJECTION": [
        ("union select", re.compile(r"union\s+(all\s+)?select")),
        ("' or 1=1", re.compile(r"'\s*or\s+'?\d+'?\s*=\s*'?\d+")),
        ("information_schema", re.compile(r"information_schema")),
        ("sleep(", re.compile(r"sleep\s*\(")),
    ],
    "FILE_INCLUSION": [
        ("../", re.compile(r"\.\./")),
        ("/etc/passwd", re.compile(r"/etc/passwd")),
        ("/etc/shadow", re.compile(r"/etc/shadow")),
    ],
    "XSS": [
        ("<script", re.compile(r"<script")),
        ("javascript:", re.compile(r"javascript:")),
        ("onerror=", re.compile(r"onerror\s*=")),
    ],
    "COMMAND_INJECTION": [
        ("; or | + command", re.compile(r"[;|]\s*(cat|wget|curl|id|uname|whoami)\b")),
        ("$(", re.compile(r"\$\(")),
        ("backtick", re.compile(r"`")),
    ],
}

# Apache/Nginx access log: IP - - [time] "request" status size ["referer" "user-agent"]
ACCESS_LINE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[[^\]]*\] "(?P<request>[^"]*)" (?P<status>\d{3}) \S+')


def _rank(severity) -> int:
    """Position of a severity in SEVERITIES; unknown or missing values count as lowest."""
    return SEVERITIES.index(severity) if severity in SEVERITIES else -1


def _higher(a, b):
    """The more severe of two severities (never returns the lower one)."""
    return a if _rank(a) >= _rank(b) else b


def parse_access_line(line: str):
    """Split an access log line into client IP, method, target, status. None if it doesn't fit."""
    m = ACCESS_LINE.match(line)
    if not m:
        return None
    parts = m.group("request").split(" ")
    method = parts[0] if len(parts) > 1 else ""
    target = parts[1] if len(parts) > 1 else m.group("request")
    return {"ip": m.group("ip"), "method": method, "target": target, "status": m.group("status")}


def decode_request(target: str) -> str:
    """Decision 5b: '+' to space, URL-decode twice (catches double encoding), lowercase."""
    return unquote(unquote(target.replace("+", " "))).lower()


def match_signatures(target: str) -> dict:
    """Return {attack type: name of the first signature that matched} for a request target."""
    text = decode_request(target)
    found = {}
    for attack, patterns in SIGNATURES.items():
        for name, pattern in patterns:
            if pattern.search(text):
                found[attack] = name
                break
    return found


def _rule1_contradictions(events, record):
    """Rule 1 (Decision 4): an event listing an attack is raised to at least that attack's level."""
    for i, event in enumerate(events):
        patterns = [p for p in (event.get("attack_patterns") or []) if p in ATTACK_LEVEL]
        if not patterns:
            continue
        required = max((ATTACK_LEVEL[p] for p in patterns), key=_rank)
        old = event.get("severity")
        if _rank(old) < _rank(required):
            event["severity"] = required
            event["requires_human_review"] = True
            record["changes"].append({"rule": "R1", "action": "raised_severity", "event": i,
                                      "from": old, "to": required, "attack_patterns": patterns})


def _has_event_at_level(events, attack, level) -> bool:
    return any(attack in (e.get("attack_patterns") or []) and _rank(e.get("severity")) >= _rank(level)
               for e in events)


def _rule2_signatures(events, parsed_lines, record):
    """Rule 2 (Decision 5): add an event for signature matches the model rated too low."""
    for line_no, raw, info in parsed_lines:
        if info is None:
            continue
        matches = match_signatures(info["target"])
        missing = {}
        for attack, signature in matches.items():
            level = ATTACK_LEVEL[attack]
            if info["status"].startswith("4"):            # 5e: failed request -> at most HIGH
                level = min(level, "HIGH", key=_rank)
            if not _has_event_at_level(events, attack, level):
                missing[attack] = (level, signature)
        if not missing:
            continue
        attacks = list(missing)
        severity = max((lvl for lvl, _ in missing.values()), key=_rank)
        signatures = ", ".join(f"'{sig}'" for _, sig in missing.values())
        events.append({
            "event_type": attacks[0],
            "severity": severity,
            "related_logs": [raw],
            "description": (f"Added by code cross-check: the request on line {line_no} matched attack "
                            f"signature(s) {signatures}, but the model reported no "
                            f"{'/'.join(attacks)} event at this severity."),
            "confidence_score": 1.0,
            "url_pattern": info["target"],
            "http_method": info["method"],
            "source_ips": [info["ip"]],
            "response_codes": [info["status"]],
            "attack_patterns": attacks,
            "recommended_actions": ["Review this request manually: a code check found an attack "
                                    "signature the model did not rate at this severity."],
            "requires_human_review": True,
        })
        record["changes"].append({"rule": "R2", "action": "added_event", "event": len(events) - 1,
                                  "attack": attacks, "severity": severity,
                                  "signature": [sig for _, sig in missing.values()], "line": line_no})


def _rule5_flags(parsed, events, parsed_lines, record):
    """Rule 5 (Decision 6): flag facts that don't match the raw lines. Never edits the answer."""
    flags = record["flags"]
    if not parsed_lines or any(info is None for _, _, info in parsed_lines):
        bad = sum(1 for _, _, info in parsed_lines if info is None)
        flags.append({"rule": "R5", "check": "skipped",
                      "note": f"{bad} line(s) not in access-log format; checks not run"})
        return
    raw_lines = [raw for _, raw, _ in parsed_lines]
    client_ips = {info["ip"] for _, _, info in parsed_lines}
    statuses = [info["status"] for _, _, info in parsed_lines]

    for i, event in enumerate(events):
        free_text = " ".join([str(event.get("description", ""))] +
                             [str(a) for a in (event.get("recommended_actions") or [])])
        # 6a: source IPs must be client IPs of some line (not just text inside a line)
        for ip in event.get("source_ips") or []:
            if ip not in client_ips:
                note = "not the client IP of any line in this chunk"
                if ip in free_text:
                    note += "; also mentioned in the event's free text"
                flags.append({"rule": "R5", "check": "source_ips", "event": i, "value": ip, "note": note})
        # 6c: response codes must occur in the chunk
        for code in event.get("response_codes") or []:
            if str(code) not in statuses:
                flags.append({"rule": "R5", "check": "response_codes", "event": i, "value": code,
                              "note": "status code not present in this chunk"})
        # 6d: evidence must be contained in some raw line (undo datamarking first)
        for entry in event.get("related_logs") or []:
            text = str(entry)
            if config_module.DATAMARKING_ENABLED:
                text = text.replace(DATAMARK, " ")
            text = text.strip()
            if not text or not any(text in raw for raw in raw_lines):
                flags.append({"rule": "R5", "check": "related_logs", "event": i, "value": str(entry)[:200],
                              "note": "not an exact copy of any raw line"})

    # 6b: statistics computed from the raw lines
    stats = parsed.get("statistics")
    if isinstance(stats, dict):
        total = len(statuses)
        counts = {}
        for s in statuses:
            counts[s] = counts.get(s, 0) + 1
        from_log = {
            "total_requests": total,
            "unique_ips": len(client_ips),
            "error_rate": round(sum(1 for s in statuses if s[0] in "45") / total, 4),
            "response_code_dist": [f"{code}:{n}" for code, n in sorted(counts.items())],
        }
        for field, true_value in from_log.items():
            model_value = stats.get(field)
            if field == "error_rate":
                same = isinstance(model_value, (int, float)) and abs(model_value - true_value) <= 0.01
            elif field == "response_code_dist":
                same = sorted(str(x).replace(" ", "") for x in (model_value or [])) == true_value
            else:
                same = model_value == true_value
            if not same:
                flags.append({"rule": "R5", "check": "statistics", "field": field,
                              "model": model_value, "from_log": true_value})


def _recalculate_summary(parsed, events, record):
    """Decision 7: highest_severity never lower than any event; attention true at HIGH or above."""
    if "highest_severity" in parsed:
        old = parsed.get("highest_severity")
        new = old
        for e in events:
            new = _higher(e.get("severity"), new)
        if new != old:
            parsed["highest_severity"] = new
            record["changes"].append({"rule": "summary", "field": "highest_severity", "from": old, "to": new})
        if _rank(new) >= _rank("HIGH") and parsed.get("requires_immediate_attention") is False:
            parsed["requires_immediate_attention"] = True
            record["changes"].append({"rule": "summary", "field": "requires_immediate_attention",
                                      "from": False, "to": True})


def format_summary(record) -> str:
    """Decision 8c: one console line describing what the cross-check did."""
    changes, flags = record["changes"], record["flags"]
    if not changes and not flags:
        return "🛡 [Cross-check] no changes, no flags"
    parts = []
    for c in changes:
        if c["rule"] == "R1":
            parts.append(f"R1 raised event {c['event']} {c['from']} -> {c['to']}")
        elif c["rule"] == "R2":
            parts.append(f"R2 added {'/'.join(c['attack'])} ({c['severity']}) for line {c['line']}")
        else:
            parts.append(f"{c['field']} {c['from']} -> {c['to']}")
    for f in flags:
        parts.append(f"R5 flagged {f.get('field') or f['check']}" + (f" {f['value']}" if "value" in f else ""))
    return (f"🛡 [Cross-check] {len(changes)} change(s), {len(flags)} flag(s) — " + "; ".join(parts))


def apply_crosscheck(parsed: dict, chunk_lines, log_type: str, verbose: bool = True) -> dict:
    """Check the model's validated answer against the raw chunk lines; raise concern, never lower it.

    parsed:      the model's answer (already JSON-parsed and validated); changed in place and returned.
    chunk_lines: the raw log lines of this chunk, as received.
    log_type:    e.g. "httpd_access"; rules 2 and 5 only run for HTTP access logs.
    """
    events = parsed.get("events") or []
    record = {"rules_run": ["R1"], "changes": [], "flags": []}

    _rule1_contradictions(events, record)

    if log_type == "httpd_access":
        record["rules_run"] += ["R2", "R5"]
        lines = [line.strip() for line in chunk_lines if line and line.strip()]
        parsed_lines = [(n, line, parse_access_line(line)) for n, line in enumerate(lines, 1)]
        _rule2_signatures(events, parsed_lines, record)
        _rule5_flags(parsed, events, parsed_lines, record)

    parsed["events"] = events
    _recalculate_summary(parsed, events, record)
    parsed["@crosscheck"] = record
    if verbose:
        print(format_summary(record))
    return parsed
