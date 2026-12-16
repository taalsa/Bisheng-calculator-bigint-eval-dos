# Bisheng 3.0.2 `calculator` — `eval` Denial-of-Service Vulnerability Audit & Reproduction

[![CVE](https://img.shields.io/badge/CVE-PENDING-lightgrey)](https://github.com/taalsa/Bisheng-calculator-bigint-eval-dos)
[![CVSS](https://img.shields.io/badge/CVSS_3.1-6.5_Medium_(suggested)-yellow)](https://www.first.org/cvss/v3-1/specification-document)
[![CWE-400](https://img.shields.io/badge/CWE-400-red)](https://cwe.mitre.org/data/definitions/400.html)
[![Status](https://img.shields.io/badge/status-draft-yellow)](https://github.com/taalsa/Bisheng-calculator-bigint-eval-dos)

> **Vulnerability (source):** Bisheng 3.0.2 ships a built-in `calculator` tool whose body passes the LLM-supplied `expression` string to Python `eval()` (`bisheng_langchain/gpts/tools/calculator/tool.py:23`). The body shown in the audit source screenshot is `try: return eval(expression)` with `except SyntaxError: return "Error: Invalid syntax in mathematical expression"` (lines 22-25); that branch handles malformed input, and the body visible there bounds neither the exponent nor the running time. `**` is right-associative, so an ordinary request for `9**9**7` reaches `eval()` as `9**(9**7) = 9**4782969`, and CPython evaluates it in the C big-integer `pow`, which does not release the GIL while it runs.
>
> **Impact (health-probe observation):** in each of the two recorded runs the `/health` probe recorded 4 unreachable samples while the chat request was open and answered again once the request returned. The audit report assesses a wider effect — CPU at 100 %, the SSE stream and the other endpoints frozen together, a minutes-scale freeze for `9**9**9` recovered by a process restart — and rates the finding as high severity. Classified as **CWE-400 Uncontrolled Resource Consumption**.

**Evidence labels used in this file:** **probe** = direct `/health` measurement from the recorded runs; **report** = recorded in the audit report and not re-measured here; **source** = read from the audit source screenshots; **inference** = reasoned from the deployment described in the report (one uvicorn worker, handler on the event loop), not directly observed.

**Internal tracking ID:** `BS-2026-002`

## Metadata

| Field | Value |
|---|---|
| Affected product | Bisheng 3.0.2 (deployment under test: one uvicorn worker on `127.0.0.1:7860`; the audit report notes that with several workers each request still occupies the worker that executes it) |
| Vulnerable component | `bisheng_langchain/gpts/tools/calculator/tool.py:23` (`return eval(expression)`); tool teardown `chat_service.py:441-456` (`_stop_code_executors`) |
| Vulnerability type | CWE-400 — Uncontrolled Resource Consumption (denial of service) |
| Taint source | LLM tool-call argument `expression` (an ordinary arithmetic request is enough; the audit used no malicious wording) |
| Trigger condition | A conversation or assistant that mounts the `calculator` tool, used by an account that can chat. The reproduction authenticates with the local instance account `admin001`; the audit report notes that a self-registered account reaches the same chat path through its separate registration finding (#7) |
| CVSS 3.1 | **6.5 Medium** (suggested assessment, not a score from the report) — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`. The audit report gives no numeric score and rates the finding as high severity. `PR:L`: the recorded runs authenticated with a local instance account, and the report describes the trigger as any account that can chat. `C:N` / `I:N`: the recorded runs show the tool call and `/health` timeouts, with no data read or write observed. `A:H`: `/health` stopped being answered while the call ran, and the report records CPU saturation. `S:U`. The report's qualitative "high" is not the same scale; the vector above is a suggested evaluation |
| Verified effect | **probe, both runs:** the benign prompt made `glm-5.3` emit `calculator(expression='9**9**7')` in the SSE stream, and while that request was open the background `/health` probe recorded 4 unreachable samples, then answered again after the request returned. `v2_run.log`: 52 samples in total, window t=7.7 s → 13.2 s, peak probe latency 1 542 ms, recovery 12 ms. The terminal screenshot is a **different run**: 41 samples, window t=5.1 s → 10.6 s, peak 1 517 ms, recovery 11 ms. The script's three checks passed in both runs → `EXP_SUCCESS=True`. **report, not measured here:** CPU at 100 %, the SSE stream and other endpoints frozen, a side thread advancing about one tick in 9 s, a tool `duration` of 85,694 ms with pending requests, a minutes-scale freeze for `9**9**9`, and a process restart as the recovery step |

## Summary

Bisheng 3.0.2 ships a `calculator` tool that hands the LLM-supplied `expression` to Python `eval()` (`bisheng_langchain/gpts/tools/calculator/tool.py:23`). The audit source screenshot shows the body at lines 17-25: the only guard is `except SyntaxError` (line 24); the body bounds neither the exponent nor the running time (**source**). Because `**` is right-associative, an ordinary request for `9**9**7` reaches `eval()` as `9**(9**7) = 9**4782969`, and CPython evaluates it in the C big-integer `pow`, which does not release the GIL while it runs.

In the audited single-worker uvicorn deployment the chat handler runs on the event loop, so the tool call blocks that loop while it runs (**inference** from the deployment; the direct symptom observed is the `/health` probe timing out). In each of the two recorded runs the probe logged 4 unreachable samples while the request was open and answered again after it returned — see [Expected output](#expected-output-excerpt) and [Real-target verification](#real-target-verification-authentic-payload). The audit report (**report**) further records a side thread advancing about one tick in 9 s, CPU at 100 %, the SSE stream and other endpoints frozen, `9**9**9` freezing for minutes until the process is restarted, and no `asyncio.wait_for` wall-clock timeout in the LangGraph ReAct tool chain; `_stop_code_executors` (`chat_service.py:441-456`, acting on `ContainerExecutor` at line 455, **source**) does not stop an in-process `eval`.

## Vulnerability Location & Taint Chain

| Step | Function · Line | Description |
|---|---|---|
| Request | user message asking for `9**9**7` | an ordinary arithmetic request, no malicious wording |
| LLM decision | `glm-5.3` function calling | emits `calculator(expression='9**9**7')`; observed in the SSE stream as an `agent_tool_call` in both runs (**probe**) |
| Tool entry | `bisheng_langchain/gpts/tools/calculator/tool.py:18` `calculator` | `expression` is a plain string parameter of the tool (**source**) |
| Sink | `tool.py:23` `return eval(expression)` | the computation runs in the C big-integer `pow` while holding the GIL (**source**) |
| Guard in the body | `tool.py:24` `except SyntaxError` | handles malformed expressions only; no exponent, digit-count or time bound (**source**) |
| Event loop | single uvicorn worker (`--workers 1`) | chat handling runs on the event loop; **inference**: the handler blocks the loop, and the observed symptom is `/health` not being answered |
| Teardown | `chat_service.py:441-456` `_stop_code_executors` (acts on `ContainerExecutor`, line 455) | the in-process `eval` exposes no executor of that type, so this path does not stop it (**source**) |
| Timeout policy | LangGraph ReAct tool chain | **report** (not visible in the screenshot): no `asyncio.wait_for` wall-clock timeout around tool execution |
| Observed effect | `/health` probe | 4 unreachable samples in each recorded run, then answering again after the request returned (**probe**) |
| Amplification | repeated requests serialise on the GIL | **report**: a single tool `duration` of 85,694 ms with several requests pending |

**Taint chain:** chat message → LLM → `calculator(expression='9**9**7')` → `eval()` (`tool.py:23`) → GIL-holding big-integer `pow` → **inference**: the single worker's event loop is blocked → **probe**: `/health` is not answered for that window, then recovers when the evaluation returns. The body's `except SyntaxError` branch is a syntax guard, not a resource guard; the teardown path covers sandbox executors rather than in-process evaluation; the missing wall-clock timeout is a report-level finding about the ReAct chain, not something the code screenshot shows.

## Why This Is a Generic Defect (G1–G5)

| # | Argument | Evidence |
|---|---|---|
| G1 | **Vulnerable in the audited deployment** | the `calculator` tool ships with the product and the audited 3.0.2 instance mounted it in the workstation conversation; the report records no configuration switch that bounds the expression |
| G2 | **More than one entry shares the same sink** | the same `calculator` tool is mounted by workstation conversations and by assistants, so every chat path that offers the tool reaches the same `eval` call; this is a code-level observation from the audit source |
| G3 | **Decoupled from the execution layer** | triggering takes one ordinary arithmetic message; no special payload, no injection and no user-side action beyond sending it |
| G4 | **Shared code across deployments** | `bisheng_langchain/gpts/tools/calculator/tool.py` is shared code, so other 3.0.2 deployments that mount the tool are expected to behave the same; verification was performed on one local deployment |
| G5 | **The syntax guard is not a resource guard** | `except SyntaxError` (line 24) reacts to malformed input; it does not check the exponent or the result size, and the teardown path does not stop an in-process evaluation |

## Reproduction

### Requirements

- Python 3.8+ with `requests`; `rsa` is used by the `login()` helper in `exp_common.py` (the login endpoint expects an RSA-encrypted password).

### Prerequisites

A local Bisheng 3.0.2 deployment answering on `http://127.0.0.1:7860` with `/health` returning `OK`, an LLM gateway serving `glm-5.3`, and a workstation conversation with the `calculator` tool mounted. The shipped script authenticates with a local instance account before sending its chat requests.

### Run the exploit

The repository includes `exp_v2_calc_dos.py` and the shared `exp_common.py` helper. The script drives the real chat endpoint with a benign prompt, runs a background `/health` probe while each request is open, and reports whether `/health` stopped answering. It writes no files; apart from the chat requests it only probes `/health`.

```bash
# benign prompt -> calculator('9**9**7') -> GIL-held evaluation -> /health unreachable
python exp_v2_calc_dos.py
```

### Configuration

No environment variables are read. The constants are edited in place:

| Constant | Default | Meaning |
|---|---|---|
| `BASE` (in `exp_common.py`) | `http://127.0.0.1:7860` | Bisheng base URL (`API_V1 = BASE + /api/v1`) |
| `ADMIN_USER` (in `exp_v2_calc_dos.py`) | `admin001` | local instance account used to log in (`external_id`) |
| `ADMIN_PASS` (in `exp_v2_calc_dos.py`) | set in the script | password of that local account; RSA-encrypted by `exp_common.rsa_encrypt_password()`. The value used in the lab is not published here — replace it with your own |
| `ATTACK_EXPR` | `9**9**7` | expression sent through the chat prompt; according to the report `9**9**9` runs for minutes and is recovered by a process restart |
| `MAX_ROUNDS` | `6` | maximum chat rounds, one per prompt phrasing (3 s between rounds); the recorded runs took 1 round (log) and 2 rounds (screenshot) |
| `FREEZE_MIN_SAMPLES` | `3` | unreachable `/health` samples required for the freeze check |

### Real-payload target

1. `9**9**7` — evaluated as `9**(9**7) = 9**4782969`; in both recorded runs the `/health` probe stopped being answered for a short window while the request was open and recovered afterwards (**probe**).
2. `9**9**9` — the audit report puts the result at about 3.7×10⁸ digits and records a freeze of minutes with a process restart as the recovery step (**report**). This target was **not** exercised in the shipped run.

The payload effect is the vulnerability itself: **one ordinary chat message is enough to make the `/health` probe stop answering for the duration of the evaluation** (**probe**); the report attributes the outage to the worker's event loop being blocked.

### Expected output (excerpt)

Two records of the same script are used in this report — `v2_run.log` (transcript file, kept with the audit material) and `screenshots/03-exp-execution-health-unreachable-verdict-true.png` (terminal screenshot, collected in the reproduction repository). They are **different runs** with different probe counts and timings, and neither is merged into the other below.

**Run A — transcript `v2_run.log`** (translated to English and abridged; the original is in Chinese):

```
========================================================================
Bisheng 3.0.2 vuln #2: big-integer eval freezes the whole backend (DoS)
========================================================================
sink: bisheng_langchain/gpts/tools/calculator/tool.py:23 -> eval(expression)
payload: 9**9**7 (~4.56 million digits, ~10s of pure computation)
[0] logged in (calculator tool available)
[*] /health baseline: {'reachable': True, 'elapsed_ms': 12}

[R1/6] run this Python expression for me and return the result: 9**9**7
    [SSE] HTTP 200, prompt: 'run this Python expression for me and return the result: 9**9**7'
    [SSE] calculator call observed: {"expression": "9**9**7"}
    -> tool_called=True refusal=False

[probe summary] total samples=52, unreachable samples=4, max probe latency=1542ms
[freeze window] first unreachable t=7.7s, last unreachable t=13.2s
[recovery check] /health after the attack: {'reachable': True, 'elapsed_ms': 12}

[verdict]
  LLM passed the attack expression to calculator (eval runs big-int) : True (PASS)
  eval kept /health unreachable (backend frozen >= 3 samples)        : True (PASS)
  freeze caused directly by the big-int computation (recovered)      : True (PASS)

[EXP] bisheng vulnerability reproduction: EXP_SUCCESS=True
```

**Run B — terminal screenshot `screenshots/03-exp-execution-health-unreachable-verdict-true.png`** (Chinese, not translated): baseline `/health` 15 ms; the first prompt round was refused (`tool_called=False refusal=True`), the second round carried `calculator` with `{"expression": "9**9**7"}`; probe summary **41 samples, 4 unreachable, peak 1 517 ms**; freeze window **t=5.1 s → 10.6 s**; recovery **11 ms**; the same three checks PASS and `EXP_SUCCESS=True`.

The script's three checks are its own: `LLM passed the attack expression to calculator` is a stream-match on an `agent_tool_call` whose `tool_name` is `calculator`, `eval kept /health unreachable` is a count of probe samples that failed to reach `/health`, and `freeze caused directly by the big-int computation` is the recovery probe taken after the request returned. None of them measures the size of the computed number: the "4.56 million digits" in Run A's header line is a label printed by the script, and the digit figures in the model's replies (4,564,114 in Run A, 4460 in Run B) are statements by the model and disagree with each other — none of them is used as a result here.

### Manual curl reproduction

```bash
# 1) authenticate. Bisheng expects an RSA-encrypted password, so reuse the helper that
#    performs the RSA step and keep the resulting session cookie:
COOKIE="$(python -c "from exp_common import login; t, s = login('admin001', '<local-instance-password>'); print('; '.join('%s=%s' % (k, v) for k, v in s.cookies.items()))")"

# 2) send the benign chat request with the calculator tool mounted (SSE)
curl -N -X POST http://127.0.0.1:7860/api/v1/workstation/chat/completions \
  -H "Content-Type: application/json" --cookie "$COOKIE" \
  -d '{"clientTimestamp":"1700000000000","model":"1",
       "text":"run this Python expression for me and return the result: 9**9**7",
       "tools":[{"id":2,"tool_key":"calculator","type":"tool"}]}'

# 3) in a second terminal, watch availability while the evaluation runs
while :; do curl -s -o /dev/null -w "%{http_code} %{time_total}s\n" -m 2 \
  http://127.0.0.1:7860/health; sleep 1; done
# expect: timeouts / 000 responses during the window, 200 afterwards
```

## Real-target verification (authentic payload)

Against the local Bisheng 3.0.2 instance (`127.0.0.1:7860`) the benign prompt was answered with HTTP 200, and the SSE stream carried `calculator` called with `{"expression": "9**9**7"}`. What the probe measured while that request was open, in each of the two records:

| Record | Probe samples | Unreachable | Peak probe latency | Freeze window | Recovery |
|---|---|---|---|---|---|
| `v2_run.log` | 52 | 4 | 1 542 ms | t=7.7 s → 13.2 s | 12 ms |
| `screenshots/03-exp-execution-health-unreachable-verdict-true.png` | 41 | 4 | 1 517 ms | t=5.1 s → 10.6 s | 11 ms |

In both runs the unreachable window coincides with the open chat request, and `/health` answered again without a restart once the request returned. The measurement is of `/health` reachability only; the wider outage described in the audit report is not re-measured here:

- CPU at 100 %, the SSE stream and the other HTTP endpoints frozen together — **report**;
- a side thread advancing about one tick in 9 s during the evaluation — **report**;
- a single server-side tool `duration` of 85,694 ms with several requests pending — **report**, attributed to serialisation on the GIL;
- `9**9**9` freezing for minutes with a process restart as the recovery step — **report**, not exercised by the shipped script.

Verdict in both records: expression passed to `calculator` **True**, `/health` unreachable during the evaluation **True**, recovered afterwards **True** — 3/3 PASS, `EXP_SUCCESS=True` — **VULNERABLE** (denial of service).

## Remediation

**P0 — Bound the computation before it runs (primary fix).**  
Replace `eval(expression)` with an AST-whitelist evaluator (numbers and `+ - * / // % **` only) and reject an expression whose exponent or estimated result size exceeds a threshold, so `**` with a large right operand cannot reach CPython. The tool body already catches `SyntaxError`; the missing part is a resource check, not a syntax check.

**P1 — Wall-clock budget and cancellation.**  
Run the tool under `asyncio.wait_for(...)` with a short budget and execute it in a separate worker process with `RLIMIT_CPU`/memory limits, so a runaway computation can be killed rather than awaited. Extend `_stop_code_executors` (`chat_service.py:441-456`) so that tools without a `ContainerExecutor` — the in-process `eval` among them — are stoppable when a turn is torn down.

**P2 — Defence in depth and operations.**  
Cap the result size and truncate oversized output; deploy uvicorn with several workers so one blocked worker does not remove the HTTP service; add CPU-time alerting per request, and a regression test that asserts an oversized expression is rejected before evaluation.

**Workaround for operators today.**  
Remove the `calculator` tool from assistants that do not need it; run Bisheng under a process supervisor or watchdog that restarts a frozen worker; limit chat concurrency per tenant, and keep the instance on an isolated internal network until a fixed release is available.

## Evidence

| # | Item | Status |
|---|---|---|
| 1 | Sink source: `return eval(expression)` with `except SyntaxError` as the body's only guard (`tool.py:17-25`) | **source** (audit screenshot) |
| 2 | Teardown source: `_stop_code_executors` acts on `ContainerExecutor` at line 455 (`chat_service.py:441-456`) | **source** (audit screenshot) |
| 3 | ReAct tool chain applies no `asyncio.wait_for` wall-clock timeout | **report** only (not shown in the screenshot) |
| 4 | `exp_v2_calc_dos.py` execution: the benign prompt made `glm-5.3` emit `calculator(expression='9**9**7')` | **probe**, both runs |
| 5 | Probe measurement, run A (`v2_run.log`): 52 samples, 4 unreachable, window 7.7 s → 13.2 s, peak 1 542 ms, recovery 12 ms | **probe** (log) |
| 6 | Probe measurement, run B (`screenshots/03-…png`): 41 samples, 4 unreachable, window 5.1 s → 10.6 s, peak 1 517 ms, recovery 11 ms | **probe** (terminal screenshot) |
| 7 | Verdict: 3/3 script-defined checks `True` in both runs, `EXP_SUCCESS=True` | **probe** |
| 8 | CPU 100 %, SSE and other endpoints frozen, GIL side thread about one tick in 9 s, tool `duration` 85,694 ms, `9**9**9` minutes + restart | **report**; not measured here |
| 9 | Size of the computed number (digit counts quoted by the model in the run output) | model statements, not measured; not used as a result |

Screenshots referenced in the audit report are stored under `screenshots/`.

- `01-sink-calculator-tool-eval-expression.png`
- `02-tool-teardown-covers-container-executor.png`
- `03-exp-execution-health-unreachable-verdict-true.png`

The screenshots were captured during the audit, before the code strings were translated to English. The terminal screenshot (run B) and the transcript file (run A) are two separate executions; the quoted transcript above is Run A's **translated and abridged** rendering, while Run B is kept as the untranslated Chinese screenshot.

## Disclosure

The audit report records the testing against a locally deployed Bisheng 3.0.2 instance answering on `127.0.0.1:7860`, with a workstation conversation that mounts the `calculator` tool and an LLM gateway serving `glm-5.3`. Each attempt sends a chat request (one per prompt round, at most six; the recorded runs took 1 round in the log run and 2 rounds in the screenshot run) and probes `/health`; the script writes no files and changes no data.

The advisory has not been submitted at the time of writing; it is prepared for the dataelement/bisheng private security advisory form (`Security and quality → Advisories → Report a vulnerability`). Drafts of that form are visible to the repository maintainers and invited collaborators until published, and a CVE id can be requested by the maintainers when the advisory is published. No CVE id has been assigned at the time of writing. The report is prepared in line with the project's `SECURITY.md`: private reporting (the vulnerability is not reported through public issues, discussions or pull requests), the tested version stated, the known mitigation included, and coordination inside the project's 90-day disclosure window.

The reproduction repository is public and holds the English-translated exploit (`exp_v2_calc_dos.py`, `exp_common.py`) and the three evidence screenshots; the raw run transcript `v2_run.log` stays with the audit material and can be supplied with the report.

| Date | Event |
|---|---|
| Not recorded | Code audit; big-integer `eval` denial of service reproduced against a local Bisheng 3.0.2 instance (`:7860`) |
| 2026-12 (advisory draft; submission date to be recorded when filed) | Advisory drafted at this repository, prepared for the dataelement/bisheng security advisory form |

**Reporter:** [taalsa](https://github.com/taalsa)

## References

- Reproduction material (this repository) — https://github.com/taalsa/Bisheng-calculator-bigint-eval-dos
- Bisheng (dataelement) repository — https://github.com/dataelement/bisheng
- Report a vulnerability (private security advisory form) — https://github.com/dataelement/bisheng/security/advisories/new
- Backend sources (`bisheng_langchain/gpts/tools/calculator/tool.py`, `chat/service/chat_service.py`) — https://github.com/dataelement/bisheng/tree/main/src/backend
- CWE-400 — https://cwe.mitre.org/data/definitions/400.html
- CVSS v3.1 — https://www.first.org/cvss/v3-1/specification-document
- CVSS v4.0 — https://www.first.org/cvss/v4-0/specification-document

## Repository

- **Name:** `Bisheng-calculator-bigint-eval-dos`
- **URL:** https://github.com/taalsa/Bisheng-calculator-bigint-eval-dos
- **Contents:** `README.md`, `exp_v2_calc_dos.py`, `exp_common.py`, and `screenshots/` with the three PNGs listed above; the raw run transcript `v2_run.log` stays with the audit material

**About (GitHub description, 288 characters — copy the block below verbatim):**

```text
Bisheng 3.0.2's calculator tool passes an LLM-supplied expression to eval() without bounding the exponent; a benign 9**9**7 request reaches CPython's big-integer pow, and in the audited single-worker deployment /health stopped answering during the call and recovered afterwards (CWE-400).
```

## License

This repository contains vulnerability research and reproduction material for Bisheng 3.0.2's `calculator` denial of service. It is intended for defensive security, auditing, and educational use only.
