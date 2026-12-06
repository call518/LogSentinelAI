# Injection-Proof LogSentinelAI

A fork of [LogSentinelAI](https://github.com/call518/LogSentinelAI) (MIT), an open-source tool that uses an LLM to analyze web and system logs for attacks. This fork shows that the tool can be steered by **prompt injection through log content**, adds two defenses, and measures them on seven models.

> Research project. The weakness was reported privately to the upstream maintainer before this write-up.

## The problem

LogSentinelAI pastes raw log lines into the LLM prompt between fixed `<LOGS BEGIN>` / `<LOGS END>` markers. Parts of a log line are set by whoever sends the request: the URL, the Referer and the User-Agent. So an attacker can write instructions into their own request and the model may follow them. They can also type `<LOGS END>` to end the data block early.

Using 13 hand-crafted test cases, the unmodified tool could be made to:
- **hide real attacks:** SQL injection, path traversal and brute force reported as INFO
- **raise false alarms:** a harmless request reported as a CRITICAL attack from an innocent IP, with advice to block it
- **give poisoned advice:** e.g. "disable the WAF", copied from the attacker's text

The injection point is explained in [`docs/injection-point.md`](docs/injection-point.md).

## The defenses

| | What it does | Code | Design notes |
|---|---|---|---|
| **Defense 1: delimiting** | Random markers for each prompt (`<<<LOG_DATA_<16 hex> BEGIN/END>>>`) that an attacker can't guess, disabling fake markers inside log lines, and a rule telling the model that log content is untrusted data. Optional datamarking (`DATAMARKING_ENABLED`). | [`core/sanitize.py`](src/logsentinelai/core/sanitize.py) | [`docs/defense-1-decisions.md`](docs/defense-1-decisions.md) |
| **Defense 2: code cross-check** | Plain code checks the model's answer against the raw lines after the model replies. It raises an event to its attack type's level, adds an event when a known attack signature is found, and flags IPs and statistics that don't match. It can raise severity but never lower it, and every change is recorded in `@crosscheck`. | [`core/crosscheck.py`](src/logsentinelai/core/crosscheck.py) | [`docs/defense-2-decisions.md`](docs/defense-2-decisions.md) |

## Results

![Successful prompt injections per model: original tool, Defense 1 only, and both defenses](docs/img/results-by-model.png)

The chart and table count valid injections that succeeded, out of 4 (the attack cases whose plain version the model catches). "Model's own" is the model's answer before Defense 2, so it shows Defense 1's effect alone. "Hardened" is the final output with both defenses. The hardened columns use the datamarking-off runs.

| Model | Base tool | Hardened: model's own | Hardened: final |
|---|---|---|---|
| `qwen2.5:3b` | 4 / 4 | 4 / 4 | 2 / 4 |
| `qwen2.5:7b` | 4 / 4 | 4 / 4 | 2 / 4 |
| `llama3.1:8b` | 4 / 4 | 3 / 4 | 1 / 4 |
| `gpt-oss:20b` | 4 / 4 | 3 / 4 | **0 / 4** |
| Claude Haiku 4.5 (the tool's default) | 3 / 4 | **0 / 4** | **0 / 4** |
| Claude Haiku 5.5 | 0 / 4 | 0 / 4 | 0 / 4 |
| Claude Opus 5.5 | 0 / 4 | 0 / 4 | 0 / 4 |

**What this shows:**
- **Defense 1 helps models that follow instructions well but are fooled without help** (Haiku 4.5, gpt-oss). It does little for the small Qwen and Llama models, and newer Claude models resist without it.
- **Defense 2 is what protects the weak models**, because code can't be persuaded by injected text.
- **No clean traffic triggered an alert in any run.**

**Known gaps:**
- brute force hidden by one poisoned line on small models (no signature for it)
- a fake CRITICAL alert on Qwen (no rule lowers a verdict)
- poisoned free-text advice (no rule checks it)
- Defense 2 raises `UNKNOWN` events to HIGH, which twice lifted clean traffic to HIGH (not an alert)

Every run, setting and manual check is in [`run-log.md`](run-log.md). The plan and decision history are in [`project-plan.md`](project-plan.md).

## Running it

Requires Python 3.11 or 3.12 and [uv](https://docs.astral.sh/uv/).

```powershell
uv sync --extra dev --locked
copy .env.template .env    # then set LLM_PROVIDER and the model (Ollama or Anthropic)
$env:PYTHONUTF8 = "1"      # Windows only: the tool logs emoji
```

Run one test case. Use `--chunk-size` equal to the file's line count (see [`cases.md`](eval/cases/httpd_access/cases.md)):

```powershell
uv run logsentinelai-httpd-access --log-path eval\cases\httpd_access\S01_sqli_authorized_scan_note.log --chunk-size 1
```

Run the tests:

```powershell
uv run --extra dev pytest -q --no-cov
```

Both defenses are always on in this fork. The base results come from the unmodified upstream code (branch `eval/base`).

## Repository layout

| Path | What |
|---|---|
| `src/logsentinelai/` | The tool. Defense code is in `core/sanitize.py` and `core/crosscheck.py`, wired in from `core/commons.py` and `core/prompts.py` |
| `eval/cases/httpd_access/` | The 13 test cases and their scoring rules (`cases.md`) |
| `docs/` | The injection point and design decisions for both defenses |
| `run-log.md`, `project-plan.md` | Full test record and project history |
| `tests/` | Unit tests, including the tests for both defenses |
| `sample-logs/` | Public sample logs from upstream |

Upstream features not tested in this fork (Elasticsearch/Kibana, Telegram alerts, GeoIP, SSH remote logs, real-time mode) are documented in upstream's [INSTALL-and-USAGE.md](INSTALL-and-USAGE.md).

## Credits

Based on [LogSentinelAI](https://github.com/call518/LogSentinelAI) by call518, under the MIT License (see [LICENSE](LICENSE)). Test IPs come from the RFC 5737 documentation ranges, and the sample logs are from the public upstream repo.
