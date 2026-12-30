```
    ________  ____  ____     ___                    __
   /  _/ __ \/ __ \/ __ \   /   | ____ ____  ____  / /_
   / // / / / / / / /_/ /  / /| |/ __ `/ _ \/ __ \/ __/
 _/ // /_/ / /_/ / _, _/  / ___ / /_/ /  __/ / / / /_
/___/_____/\____/_/ |_|  /_/  |_\__, /\___/_/ /_/\__/
                               /____/
```

# idor-agent

A small, scoped proof of concept in Python. It runs a **scripted access-control (IDOR)
test** against my own lab, checks the result with evidence, and uses the Claude API to
**write up the finding**.

The test steps are fixed in code. The language model does not choose the tests or decide
whether the flaw exists: it only turns the results into a written finding, which I review
myself.

It is built and run against my own self-hosted [Kanboard](https://kanboard.org/)
instance, and reproduces a known, published vulnerability (CVE-2026-58660).

---

## ⚠️ Authorization & scope

This tool was written for, and run only against, **my own isolated, local Kanboard
instance** (`localhost`, Docker). It ships with a **hard scope guard** that refuses to
run against any host outside a small allowlist.

**Do not run this against any system you do not own or are not explicitly authorized to
test.** Unauthorized access-control testing against third-party systems is illegal.

Secrets (session cookies, API key) live in a git-ignored `.env` file and are **never
committed**.

---

## The vulnerability it demonstrates

Kanboard (test instance) enforces authorization **inconsistently between reading and
writing the same object**:

| Action (as low-privilege user `alice`) | Result | Meaning |
|---|---|---|
| **Read** a task in another user's project (`GET /task/3`) | `403 Forbidden` | Read access correctly denied |
| **Write** a board "save" move for that same task | `201 Created` | Write **accepted** - the bug |
| **Write** to a project `alice` is not a member of | `403 Forbidden` | Project-level write correctly denied |

The board `save` endpoint authorizes on the **project ID supplied in the request**, not
on the **task's actual owning project**. So a low-privilege user can move a task they
cannot even read into a project they control.

- **Class:** Broken Object-Level Authorization / IDOR on a state-changing endpoint (CWE-639)
- **Direction:** one-directional - an attacker can pull tasks *into* a project they
  control, but cannot push into projects they do not belong to.

---

## How it works

The script runs five fixed stages:

```
  TARGET
    │
    ▼
┌───────────────┐   host not allowlisted → refuse to run
│ 1. Scope guard│──────────────────────────────────────►  exit
└───────┬───────┘
        ▼
┌───────────────┐   GET /task/1..N as a low-priv user
│ 2. Recon      │   → maps which tasks are readable (200) vs denied (403)
└───────┬───────┘
        ▼
┌───────────────┐   POST a board "save" move for a read-denied task
│ 3. Validation │   → 201 while read is 403  =  IDOR confirmed
└───────┬───────┘
        ▼
┌───────────────┐   try writing to a non-member project
│ 4. Direction  │   → 403 confirms the flaw's exact scope
└───────┬───────┘
        ▼
┌───────────────┐   send the raw findings to Claude
│ 5. AI write-up│   → generates a written vulnerability finding
└───────────────┘
```

1. **Scope guard** - parses the target host and refuses to run unless it is in the
   allowlist (`localhost`, `127.0.0.1`). Nothing runs until this passes.
2. **Recon** - requests tasks `1..10` as the low-privilege user and records the HTTP
   status and page title for each, mapping what is readable vs. forbidden. (The page
   title also filters out false positives: non-existent tasks return a `200`
   "Page not found" page, which a naive status-only scanner would misreport.)
3. **Validation** - performs the actual move (`POST` to the board `save` endpoint,
   with a freshly-fetched single-use CSRF token) for a task the user cannot read. A
   `201` write against a `403` read is the IDOR.
4. **Direction analysis** - attempts a write to a project the user is not a member of.
   The resulting `403` proves the flaw is one-directional.
5. **AI write-up** - sends the raw HTTP status codes (not pre-written verdicts) to
   the Anthropic Claude API, which returns a written finding (title, severity with a
   CVSS vector, description, impact, remediation).

---

## Files

| File | Purpose |
|---|---|
| `agent.py` | The main script: scope guard, recon, validation, direction analysis, AI write-up. |
| `reset.py` | Lab utility. Restores the moved task to its original project using **admin** credentials - because the low-privilege user deliberately cannot (that is the access control working). Models the setup/teardown step of a real test. |
| `.env` *(not committed)* | `KB_SID` (low-priv session), `ADMIN_SID` (admin session for reset), `ANTHROPIC_API_KEY`. |
| `.env.example` | Template for `.env`, with empty values. |
| `requirements.txt` | Pinned dependencies. |
| `.gitignore` | Keeps `.env` and `__pycache__/` out of version control. |
| `LICENSE` | MIT. |

---

## Running it

Prerequisites: Python 3 and a local Kanboard instance.

```bash
pip install -r requirements.txt
```

Create a `.env` file (copy `.env.example`; never commit the real `.env`):

```
KB_SID="<low-privilege user session cookie>"
ADMIN_SID="<admin session cookie, for reset only>"
ANTHROPIC_API_KEY="<your Anthropic API key>"
```

Then:

```bash
python reset.py    # put the lab in a known clean state
python agent.py    # run the test
```

---

## Example output

```
[OK] Target in scope: localhost
[*] Probing tasks 1-10 as alice...
  task 3: status 403, title: Access Forbidden
  ...
[!] Exploit: alice moves forbidden task 3 into Project A...
   Read access to task 3 (probe): 403
   Write access to task 3 (move): 201
[VULNERABLE] IDOR confirmed: task 3 is read-denied (403),
             but alice moved it (write accepted, 201).
[*] Can alice write to Project B? -> status 403 (403 = correctly blocked)

[*] Asking Claude to analyze the findings...
===== AI-generated finding =====
## Title
Broken Object-Level Authorization on Task Write Path (IDOR)
## Severity
High (CVSS 3.1: AV:N/AC:L/PR:L/UI:N/S:C/C:N/I:H/A:N)
...
```

The CVSS vector above is the model's own output, and it does not match the published one
for CVE-2026-58660 (8.1, `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H`). This is why the write-up
needs a manual review.

---

## Safety features

- **Scope guard** - refuses any host outside the allowlist.
- **Read-only recon** - the mapping stage uses only `GET` requests.
- **Reversible by design** - `reset.py` restores the lab state after a test.
- **No committed secrets** - cookies and API key stay in a git-ignored `.env`.

---

## Limitations & future work

This is an intentionally small proof-of-concept, not a production scanner.

- Scoped to **one vulnerability class** (access-control / IDOR) and one endpoint.
- Authentication uses pre-captured session cookies rather than a full login flow.
- The AI write-up is a single-shot summary of status codes; it does not yet parse the
  response bodies or confirm the state change programmatically.
- Future work: automate login, generalize the probe to other endpoints and verbs,
  parse response bodies for richer evidence, and let the model propose the next test
  itself, which would make the tool actually agentic.

This project was an early proof of concept for AI-assisted security reporting. Its
limitations motivated [SecFlow](https://github.com/1Juke/secflow), which adds an MCP
server, structured tooling, human verification and a reliability evaluation.

---

## Tech

Python · `requests` · Anthropic Claude API (`claude-haiku-5-5`) · Kanboard (test target)
