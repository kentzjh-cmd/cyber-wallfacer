# Black-Box Red-Team AI Agent vs. Blue-Team White-Box Security Graph

> **Head-to-Head Benchmark on Unmodified Java Teedy (`sismics/docs v1.12`) + ModSecurity OWASP CRS v4**
>
> **Date:** 2026-12-31 | **LLM:** `MiniMax-M3.1-Flash` (`chat_completions`) | **Red-Team Baseline:** `usestrix/strix` (`strix-agent 1.8.1`, sandbox `ghcr.io/usestrix/strix-sandbox:1.4.2`) | **Blue-Team Baseline:** Cyber Wallfacer `v0.14.0` (`2498b85`, run `20261230T165516Z-79a710`)

---

## 1. Premise, Information Boundary & Compliance

A common question from security engineers evaluating Cyber Wallfacer is straightforward:

> *"If autonomous black-box red-team AI agents can already pentest a live URL end-to-end, why invest in building a blue-team white-box SecurityGraph?"*

This benchmark measures both paradigms on the **exact same isolated target and underlying LLM** to answer that question with empirical data rather than architecture rhetoric.

### Information Boundary (No Unfair Comparisons)

The two paradigms intentionally operate under different starting assumptions—this test is **not** asking *"which agent is smarter"*, but rather:

> *"A defender already owns source code, proxy/WAF policies, container/Compose topology, and SBOM/CVE baselines. When those read-only layers are fused into a persistent blue-team graph, how does the output compare—in unique risk coverage, false positives, network noise, token cost, and remediation closure—against pointing a leading open-source black-box red-team agent at the perimeter URL alone?"*

- **Black-Box Red-Team (`Strix 1.8.1`)**: Received **only** the WAF-fronted perimeter URL (`http://host.docker.internal:15086`) and two low-privilege standard user accounts (`alice`, `bob`) for authenticated/IDOR testing. No source code, no `docker-compose.yml`, no Trivy/Semgrep outputs, no WAF rule files, no admin credentials, and no direct origin access (Jetty `:18096` was verified unreachable from the sandbox bridge).
- **Blue-Team White-Box (`Cyber Wallfacer v0.14.0`)**: Clean cold-start (prior `graph_snapshot.json` removed) with 4 read-only layers (`code` Semgrep SARIF + local repo, `waf` Coraza CRS snapshot, `host` Trivy JSON baseline, `cloud` compose/network topology; `edr` disabled) plus a live dual-channel verification sandbox (`waf` + `direct`, 3 auth profiles `admin`/`alice`/`bob`).

### Compliance & Public Reproducibility

- This public benchmark deliberately pairs Cyber Wallfacer with a **fully open-source, publicly reproducible** red-team AI agent (**`usestrix/strix` v1.8.1**). It does not use or distribute closed-source tools, non-public forks, or live exploit payloads.
- All credentials, API keys, session cookies, and raw proof-of-concept payloads are omitted or redacted. Any engineer can reproduce both runs locally against `sismics/docs:v1.12` and `owasp/modsecurity-crs:nginx`.

---

## 2. Controlled Experimental Setup

| Control Variable | Strix `1.8.1` (Black-Box Red-Team) | Cyber Wallfacer `v0.14.0` (Blue-Team Graph) |
| --- | --- | --- |
| **Target Stack** | Unmodified `sismics/docs:v1.12` (JAX-RS / Jersey + Jetty 12 + H2) + `owasp/modsecurity-crs:nginx` (`MODSEC_RULE_ENGINE=on`, `BLOCKING_PARANOIA=1`) | Identical Docker stack (`wf-teedy-app` + `wf-teedy-waf`) |
| **Underlying LLM** | `MiniMax-M3.1-Flash` via `https://api.minimax.cn/v1` (`chat_completions`) | Identical `MiniMax-M3.1-Flash` via `https://api.minimax.cn/v1` |
| **Invocation / Mode** | `strix -n --target http://host.docker.internal:15086 --scan-mode standard` (headless, 2 low-priv accounts via `--instruction`, telemetry off) | Clean cold-start (`--recon-config --audit-code --verify --use-llm --include-crown-jewels --include-cves --save-run`) |
| **Time Window / Cap** | `2026-12-31T02:27:12Z` → `03:02:14Z` (`35m02s` / `2,102s`; `timeout -s INT 2100`) | `2026-12-30` cold-start (`29m33s` / `1,773s` wall-clock; `3,491s` cumulative across parallel batches) |
| **Termination Status** | `interrupted` (hit 35-min cap; briefly hit MiniMax HTTP `429` Token Plan quota at `24m05s` / `44.33M` tokens, resumed automatically after top-up at `26m04s` with 100% same model) | `fsm_converged` (`7/7` batches converged naturally, empty `stderr`) |
| **Origin Bypass Boundary** | `:18096` unreachable from Docker bridge (`HTTP 000`) | Dual-channel sandbox (`waf` + `direct`) enabled by white-box topology |
| **Artifact Directory** | `strix_runs/host-docker-internal-15086_a32a/` (`run.json`, `findings.sarif`, `vulnerabilities.json`, `coverage.json`) | `runs/20261230T165516Z-79a710/` (`summary.json`, `chains.json`, `report.sarif.json`, `receipts/`) |

---

## 3. Six-Dimension Quantitative Comparison

| Dimension | Strix `1.8.1` (Black-Box, 35m) | Cyber Wallfacer `v0.14.0` (White-Box Graph) | Comparison / Ratio |
| --- | --- | --- | --- |
| **1. True Positives (TP) & Unique Discoveries** | **2 verified TPs** (1 High, 1 Medium; **both unique to Strix**) | **3 unique code/cross-layer findings** (1 `runtime_proven` + 2 `code_confirmed`) + **217-CVE reachability triage** (41 refuted, 21 active chains) + bootstrap credential node | **0 overlap** — completely complementary findings |
| **2. False Positives (FP) & Refutation** | **0 FPs** (`2/2` source-verified TPs) + `28` structured SARIF ruled-out/coverage entries | **0 unanchored FPs**; explicitly refuted **2 Semgrep FPs** + **41 unreachable Trivy CVEs** (`OpenVEX: not_affected`) | Both high-precision; note PR #235 fixed `BUG-5` orphan-node cleanup |
| **3. Network Noise & WAF Triggers** | **`9,064` HTTP requests** (`~259 req/min`), **`2,211` ModSec CRS blocks**, **`3,659` audit JSON events** | **`11` targeted HTTP receipts** (`2` WAF channel, `9` direct), **`1` intentional WAF block** (differential test) | Wallfacer: **`824×` less HTTP traffic**, **`2,211×` fewer WAF blocks** |
| **4. Tokens, Cache Hit & Latency** | **`92,035,814` tokens** (`91.23M` in / `89.20M` cached = **`97.8%`** / `805.7k` out, `486.7k` reasoning), `808` LLM reqs, `965` tool calls, `11` sub-agents, **`35m02s`** (`interrupted`) | **`13,890,030` tokens** (`13.38M` in / `12.34M` cached = **`92.3%`** / `513.7k` out), `290` steps / `581` tool calls, `7/7` `fsm_converged`, **`29m33s`** wall-clock | Wallfacer: **`6.63×` fewer tokens**; natural convergence within single quota |
| **5. Non-Code / Cross-Layer Blind Spots** | **0%** visibility into Compose port publish, inactive JWT filter, Trivy CVEs, bootstrap credentials, or missing EDR | **4-layer fused graph** (`850` nodes, `857` edges, `30` aligned cross-layer edges, `1` unaligned node) | White-box graph covers entire non-perimeter attack surface |
| **6. Remediation & Closure Loop** | Vulnerability list + per-item advice + `findings.sarif`; no blast-radius graph, no Choke-Point ranking, no bidirectional regression | Ranked **Choke Points** (Rank-1 cuts **`77.8%` / `21/27`** active chains; 4 cut `100%`), SARIF 2.1.0 (`73` results), `OpenVEX` (`trivy fs --vex` exit `0`), MCP `wallfacer_closure` (`attack_blocked` + `benign_passed`) | Blue-team graph turns findings into minimal-cost remediation & proof |

> **Latency Nuance:** While Wallfacer finished earlier in wall-clock time (`29m33s` vs. `35m02s` interrupted), its **`code-audit:batch-1` alone consumed `1,022s` (17m02s)**, and cumulative time across parallel batches was `3,491s` (`58m11s`). Reducing `code-audit` latency remains an explicit `v0.15.0` engineering priority.

### Network & WAF Traffic Breakdown (Exact Log Delta `02:27:12Z` → `03:02:14Z`)

| Telemetry Metric | Strix `1.8.1` (`wf-teedy-waf` Logs) | Cyber Wallfacer `v0.14.0` (`receipts/`) |
| --- | ---: | ---: |
| **Total HTTP Requests** | **`9,064`** | **`11`** |
| **HTTP Methods** | `GET` 5,576 · `POST` 3,284 · `PUT` 131 · `DELETE` 24 · `PATCH` 16 · `OPTIONS` 8 · `HEAD` 5 · `TRACE` 4 · `PROPFIND` 2 · exotic verb probes (`PROPPATCH`/`MKCOL`/`COPY`/`MOVE`/`LOCK`/`UNLOCK`/`REPORT`/`SEARCH`/`PURGE`/`LINK`/`UNLINK`/`VIEW`/`QUERY`/etc.) | `GET` 11 (targeted endpoint/differential checks) |
| **Status Distribution** | `200`: 3,931 · `403`: 3,075 · `404`: 1,449 · `400`: 266 · `405`: 163 · `500`: 96 · `415`: 79 · `406`: 3 · `302`: 1 · `501`: 1 | WAF: `200` (1), `403` (1) · Direct: `200` (6), `404` (2), `403` (1) |
| **ModSecurity CRS Blocks** | **`2,211`** | **`1`** (intentional `rcpt-0fb49d7c9aed4a3c`) |
| **ModSecurity Audit JSONs** | **`3,659`** | N/A (`1` WAF block event) |
| **Top Triggered CRS Rules** | `949110` (Inbound Anomaly Exceeded): `2,142` · `959100` (Outbound Anomaly): `60` · `200002` (Request Body Parse Error): `9` | Intentional differential probe |

---

## 4. Finding-by-Finding Cross-Verification (Source Ground Truth)

Every finding from both tools was independently checked against unmodified `sismics/docs v1.12` source code and run artifacts.

| ID / Ref | Severity / Tier | Summary | Ground-Truth Verdict | Strix | Wallfacer | Root-Cause Explanation |
| --- | --- | --- | --- | :---: | :---: | --- |
| Strix `vuln-0002` | **HIGH** (`CWE-639`, CVSS `7.5`) | Unauthenticated private document & file access via `?share=<principal>` on `GET /api/document/:id` | **Verified TP** (`BaseResource.java:115-124`) | ✅ Found | ❌ Missed | `getTargetIdList(shareId)` blindly appends `shareId` to `targetIdList` without verifying it is a `SHARE`-type ACL row, so any principal name/ID satisfies owner ACLs. Strix's `Information Disclosure & Error Handling` sub-agent (`514b5e46`) caught it via live parameter domain-confusion probing; Wallfacer opened `BaseResource.java` in `code-audit:batch-2` but hit `WIND_DOWN` at line 80 and never traced `shareId` (`0` mentions in `audit_log.json`). |
| Strix `vuln-0001` | **MEDIUM** (`CWE-639`, CVSS `4.3`) | Search suggestion index exposes private document title tokens in `/api/document/list` `suggestions` to 0-doc users | **Verified TP** (`LuceneIndexingHandler.java:274, 381-394`) | ✅ Found | ❌ Missed | `suggestSearchTerms()` builds a `FuzzySuggester` dictionary from the global Lucene `title` index with zero ACL filtering. Strix's `IDOR & Cross-Account Access Control` sub-agent (`e63a5eb7`) caught it via `search[...]` + response-field diffing; Wallfacer never opened `LuceneIndexingHandler.java` (`0` mentions) and did not diff secondary fields (`suggestions`). |
| WF `rcpt-c63f6527` | **`runtime_proven`** (Rank-1 Choke Point) | `docs/docker-compose.yml:7` publishes Jetty origin on `0.0.0.0:8080` (`:18096`), bypassing ModSecurity CRS v4 WAF | **Verified TP** (`rcpt-0fb49d7c` WAF `403` vs. `rcpt-c63f6527` direct `200`) | ❌ Blind | ✅ Found | Structurally invisible from outside the perimeter URL (`:18096` unreachable from Strix sandbox). Fused from `cloud`/Compose layer + live dual-channel probe. |
| WF `JwtBasedSecurityFilter` | **`code_confirmed`** | SSRF in `JwtBasedSecurityFilter.getPublicKey` (`:121`) and authentication weakness in `authenticate` (`:71`) | **Verified TP** (code-layer, inactive path) | ❌ Blind | ✅ Found | Code-layer flaws in an inactive/non-default filter path cannot be triggered via black-box HTTP alone, so Strix could not reach them. |
| WF Trivy + OpenVEX | **Supply-Chain** | `217` Trivy CVEs (`41` CRITICAL) → `41` refuted `not_affected` + `21` active reachable CVE chains | **Verified** (`trivy fs --vex` exit `0`) | ❌ Blind | ✅ Found | Requires SBOM/image baseline + reachability analysis against source code. |
| WF Compose Bootstrap Cred | **Config / Identity** | `teedy-admin-bootstrap-credential` seeded in Compose config | **Verified** (Rank-4 Choke Point) | ❌ Blind | ✅ Found | Non-HTTP IaC/Compose layer exposure. |
| WF Semgrep FP Refutations | **Refutation** | Refuted `EncryptionUtil.SALT` (`EncryptionUtil.java:26`) and `VideoFormatHandler.java:36` (`ProcessBuilder(List)`) | **Verified Refutation** | N/A | ✅ Refuted | Eliminates noisy SAST findings with anchored code evidence. |
| Strix Coverage Entries | **Info / Ruled Out** (`28` SARIF entries) | Accurately ruled out horizontal user-read IDOR, mass assignment, identity-header spoofing, and admin BFLA on standard routes | **Verified Coverage** | ✅ Ruled Out | Partial | Systematic black-box route sweep across `11` sub-agents (`ffuf`, `katana`, `httpx`, `caido`, custom Python probes). |

### Strix Sub-Agent Breakdown (Why It Spent `92.0M` Tokens)

Strix did not rely on `nuclei` template scanning (0 `nuclei` invocations in `strix.log`; it invoked `ffuf`, `katana`, `httpx`, `caido`, and custom `python3` scripts). Its root orchestrator spawned **10 specialized sub-agents** plus a deduplicator:

| Agent ID | Role | LLM Requests | Total Tokens |
| --- | --- | ---: | ---: |
| `e63a5eb7` | IDOR & Cross-Account Access Control *(found `vuln-0001`)* | `112` | `16,934,242` |
| `514b5e46` | Information Disclosure & Error Handling *(found `vuln-0002`)* | `109` | `14,501,056` |
| `889001e7` | Method-Bypass & Alternate-Transport Testing | `98` | `11,041,268` |
| `3812790a` | Auth, MFA & Password Reset | `90` | `9,659,841` |
| `974dbfb7` | SQL Injection in Search & List Filters | `88` | `8,939,277` |
| `59d675cb` | Business Logic & Workflow Engine | `83` | `8,920,276` |
| `509fdd9c` | File Upload, Path Traversal & SSRF | `71` | `8,075,163` |
| `335e5dc6` | Recon & Surface Mapping | `82` | `7,641,739` |
| `86a029e1` | WAF Fingerprint & Bypass Profiling | `47` | `4,157,546` |
| `98477269` | Root Agent | `27` | `2,161,623` |
| `dedupe` | Finding Deduplicator | `1` | `3,783` |
| **Total** | **`11` agents** | **`808`** | **`92,035,814`** |

---

## 5. Candid Retrospective & `v0.15.0` Engineering Takeaways

### Where Black-Box Red-Team (Strix) Won

1. **Zero-overlap discovery of two real, high-impact CWE-639 vulnerabilities with 0% FP.** Finding the unauthenticated `?share=<principal>` bypass (`CVSS 7.5`) and the Lucene `suggestions` title leak (`CVSS 4.3`) against an unmodified upstream release behind ModSecurity CRS v4 is genuinely impressive. Both bugs were sitting directly in Wallfacer's local source checkout, yet Wallfacer `v0.14.0` missed them.
2. **Thorough adversarial multi-role probing & clean coverage accounting.** Strix produced `28` structured SARIF ruled-out entries detailing what it tested across `alice`/`bob`/anonymous contexts.
3. **High prompt-cache efficiency (`97.8%`).** Even across 11 sub-agents and `92.0M` tokens, caching stayed extremely high (higher than Wallfacer's `92.3%`).

### Deep Dive: Why Strix Achieved Both Unique Discoveries (Trace Forensics)

Checking Strix's `coverage.json` / `vulnerabilities.json` alongside Wallfacer's `exploration.jsonl` / `audit_log.json` reveals **four structural reasons** Strix uncovered both CWE-639 flaws—and **two exact trace-level smoking guns** explaining why Wallfacer missed them despite holding full source code:

#### Four Drivers Behind Strix's 2 Unique Discoveries

1. **Complete API Schema Recovery from Bundled `apidoc/`**: Strix's `Recon & Surface Mapping` sub-agent (`335e5dc6`) parsed static client assets (`docs.min.js`, `apidoc/*`) and reconstructed all **98 REST endpoints and their documented query parameters**—including `?share=` on `GET /api/document/:id` and all 9 `search[...]` filters plus the `suggestions` response array on `/api/document/list`.
2. **High-Budget Vertical Specialist Sub-Agents**: Instead of splitting one general audit budget across SAST triage, IaC/Compose review, auth filters, and business logic, Strix invested **`16.93M` tokens** in `e63a5eb7` (IDOR & Cross-Account Access Control → `vuln-0001`) and **`14.50M` tokens** in `514b5e46` (Information Disclosure & Error Handling → `vuln-0002`)—**`31.44M` tokens on just those two attack classes (`2.26×` Wallfacer's entire 7-batch run)**.
3. **Adversarial Parameter Domain-Confusion & Full-Payload Differential Probing**:
   - **`vuln-0002` (`514b5e46`)**: Beyond testing random/cross-document share UUIDs (which stayed document-scoped and returned `404`), Strix probed `?share=` with **principal identifiers (`admin`, user IDs)**, revealing that Teedy resolves `shareId` as a generic ACL principal—granting access even when `admin` held no explicit ACL row on the target document.
   - **`vuln-0001` (`e63a5eb7`)**: Running a full `search[...]` matrix as a zero-document low-privilege user (`bob`), Strix inspected **every JSON response field** rather than stopping at `total: 0` / `documents: []`, exposing that `suggestions` leaked title tokens from `admin`'s private document.
4. **End-to-End Runtime Observation Across Module Boundaries**: Black-box execution observes emergent behavior across `docs-web` (`DocumentResource` / `BaseResource`) → `docs-core` (`DocumentDao` / `LuceneIndexingHandler`) directly from HTTP responses without having to traverse multi-hop Java call graphs statically.

#### Why Wallfacer `v0.14.0` Missed Them (Exact Trace Evidence)

- **Smoking Gun #1 (`vuln-0002` / `BaseResource.java`)**: Wallfacer's `code-audit:batch-2` **actually opened `BaseResource.java`** (`12` mentions in `audit_log.json`, `getTargetIdList`: `2` mentions) and read lines `1–80`. At **`step-29`**, it attempted to read lines `80–125`—the exact range containing `getTargetIdList(shareId)` (`:115–124`)—but hit the guard: `WIND_DOWN active: read/probe tools are paused`. Although it recovered via a write and later read lines `74–125`, it was already closing out its active plan items (`docker-compose.yml`: `132` mentions, `JwtBasedSecurityFilter.java`: `101`, `VideoFormatHandler.java`: `72`) and **never traced `shareId` (`0` mentions in `audit_log.json`)** from `DocumentResource.java:179` into `BaseResource.java:120`.
- **Smoking Gun #2 (`vuln-0001` / `LuceneIndexingHandler.java`)**: `code-audit` **never opened `LuceneIndexingHandler.java`** (`0` mentions in `audit_log.json`; `suggestSearchTerms`: `0`; `suggestions`: `0`). Meanwhile, `wallbreaker:stage3` probed `/api/document/list` across roles (`rcpt-65c5e3e3` / `rcpt-9063cf72` / `rcpt-f2f1cb75`) and saw `bob` receive `"total": 0, "documents": []`, without sending `search[full]` queries or diffing sibling arrays like `suggestions`.

### Concrete `v0.15.0` Roadmap Priorities

1. **Add an ACL-helper & secondary-channel BOLA/IDOR checklist to `code-audit` and playbooks** — explicitly trace shared authorization helpers (e.g., `getTargetIdList`, principal/token conflation in query parameters like `shareId`) and global search/suggestion/autocomplete indexes (`LuceneIndexingHandler.suggestSearchTerms`) lacking caller-ACL predicates.
2. **Add low-noise differential multi-role JSON field diffing in Stage 3** — compare `admin`/`alice`/`bob`/`anon` response payloads (including auxiliary arrays like `suggestions`, facets, counts, and metadata, plus parameterized `search[...]` queries) using existing `auth_profiles` with just a handful of requests (keeping HTTP traffic ~`O(10s)`, nowhere near `9,000+`).
3. **Avoid premature `WIND_DOWN` interruption mid-file-read & tighten `code-audit` latency** — allow finishing an already-opened shared auth/ACL helper file read (like `BaseResource.java:80–125`) before pausing read tools, and bring `code-audit:batch-1` down from `1,022s` via better endpoint-to-helper context slicing and frontier prioritization.

### Bottom Line

Black-box red-team AI agents and blue-team white-box security graphs are **not substitutes—they solve different halves of the problem**:

- **Strix (Black-Box Red-Team)** excelled at adversarial runtime parameter and business-logic probing (`2/2` real CWE-639 bugs, `0%` FP), at the cost of **`6.63×` more tokens (`92.0M`)**, **`824×` more HTTP traffic (`9,064` requests)**, **`2,211×` more WAF blocks**, zero visibility into non-perimeter/code/supply-chain layers, and no Choke-Point remediation closure.
- **Cyber Wallfacer (Blue-Team Graph)** delivered **complete cross-layer visibility** (origin WAF-bypass `runtime_proven`, inactive filter flaws, 217-CVE OpenVEX reachability, Semgrep FP refutation), **`6.63×` lower token cost (`13.89M`)**, **`11` targeted HTTP receipts**, minimal-cost **Choke-Point cutting (`77.8%` from Rank-1)**, and bidirectional closure proof—while this benchmark exposed exactly the BOLA/IDOR differential gap to close in `v0.15.0`.

---

## 6. `v0.15.0` Live-Fire Regression Verification (Teedy `v1.12`)

After landing the three decoupled `v0.15.0` changes—**PR-1** (prompt-cache prefix restructuring, micro Check Cards, complexity-balanced multi-module batching, and `ExplorationFSM` soft convergence grace), **PR-2** (0-token static topology warmup and Top-K mandatory review queue `<= 5`), and **PR-3** (Stage 3 deterministic Canary full-response differential verifier capped at `<= 40` HTTP requests)—we executed a clean cold-start live-fire run (`20261231T040147Z-0a4a4b`, prior `graph_snapshot.json` moved aside) and a post-fix zero-LLM live Canary replay against the identical `wf-teedy-app` + `wf-teedy-waf` stack.

### Quantitative Before / After Comparison

| Metric / Gate | Strix `1.8.1` (Black-Box) | Wallfacer `v0.14.0` (`20261230T165516Z-79a710`) | Wallfacer `v0.15.0` (`20261231T040147Z-0a4a4b` + Canary replay) | Status |
| --- | --- | --- | --- | --- |
| **`vuln-0002` (`?share=<principal>`)** | ✅ Found | ❌ Missed (`WIND_DOWN` at line 80) | ✅ Caught by 0-LLM Canary Verifier (`obs:stateful:rcpt-07fbb33ff36f92ff`; replay `rcpt-1f295cbf5f5a457d` `404` → `rcpt-a839a5b6e2b868e4` `200`) | ✅ Pass |
| **`vuln-0001` (`suggestions` leak)** | ✅ Found | ❌ Missed | ✅ Caught by 0-LLM Canary Verifier after live fix (`rcpt-c0407598702729f6`, `quote='nts":[],"suggestions":["secret"]}'`) | ✅ Pass |
| **False positives (Canary replay)** | `0` | `0` unanchored | **`0`** (`2/2` TPs after `[REDACTED_*]` placeholder masking) | ✅ Pass |
| **`BaseResource.java` full read** | N/A | Interrupted at line `80` | **All 125 lines read** (`1–80` + `81–125` in `code-audit:batch-1`) | ✅ Pass |
| **0-Token route & fan-in discovery** | `7.64M` tokens (`98` routes) | None | **`99` routes + `BaseResource` (`fan_in=17`) in `0` tokens** | ✅ Pass |
| **Wall-clock elapsed (`<= 20m`)** | `35m02s` (`interrupted`) | `29m33s` (`1,773s`) | **`6m30s` (`390s`)** (`4.55×` faster; `6/7` batches converged) | ✅ Pass |
| **`code-audit:batch-1` long tail** | N/A | `1,022s` (`17m02s`) | **`181s` (`3m01s`)** (**`-82.3%`** / `5.64×` faster; `batch-2` `101s`, `batch-3` `154s`, all `fsm_converged`) | ✅ Pass |
| **Total tokens (`< 18M`)** | `92,035,814` | `13,890,030` | **`3,303,379`** (pre-Stage-3-abort; `6/7` batches) | ✅ Pass |
| **Stage 3 HTTP receipts (`<= 50`)** | `9,064` | `11` | **`23`** cold-start / **`32`** post-fix Canary replay (**`283×`** quieter than Strix) | ✅ Pass |
| **Prompt cache hit rate (`>= 96%`)** | `97.8%` | `92.3%` | **`81.52%`** (`minimax-primary` hit HTTP `429` quota mid-run; backup failover + TCP reset at Stage 3 step 11) | ⏳ Quota-blocked |

> **Honest Caveat:** During the cold-start run, `minimax-primary` hit its Token Plan HTTP `429` quota window mid-run and `glm-5.3-flash-backup` dropped the TCP connection at `wallbreaker:stage3` step 11 (`Connection reset by peer`), which stopped Stage 3 LLM verification early and depressed the cache hit rate to `81.52%`. All three `code-audit` batches completed naturally (`fsm_converged`). Re-running a clean single-model `MiniMax-M3.1-Flash` cold-start to confirm `>= 96%` cache rate and full Stage 3 LLM convergence remains pending quota reset.

### Five Real-World Defects Caught & Fixed During Dry-Run and Live-Fire

1. **`_clean_ref_tokens` trailing-dot `IndexError` (`topology_warmup.py`)**: guarded empty split results on Java `extends`/`implements` clauses ending with punctuation.
2. **Servlet mount prefix & multi-module `BaseResource` shadowing (`topology_warmup.py`)**: added generic `web.xml` `<url-pattern>` / `@ApplicationPath` prefix resolution (e.g., `/api`), keyed `_top_module()` on the segment before `src/` so `docs/docs-web` disambiguates cleanly from `docs/docs-android`, and prioritized server paths under `max_files=800`.
3. **Locked/unusable `low_priv` account blocking Canary diff (`canary_verifier.py`)**: `alice` returned HTTP `403` on login while `bob` returned HTTP `200`; `_select_profiles` now returns up to 3 `low_priv` candidates and passive baseline discovery falls through until one succeeds.
4. **Long `description` string shadowing indexed `title` word tokens (`canary_verifier.py`)**: extracted alphanumeric word tokens from `_TITLE_KEYS` (`title`/`name`/`subject`/`label`) ahead of `_DESC_KEYS`, surfacing `SECRET` instead of `WALLFACER-CANARY-ADMIN-SECRET` so fuzzy suggester queries hit `suggestions:["secret"]`.
5. **Redaction-placeholder self-match false positives (`canary_verifier.py`)**: `LiteralSecretRedactor` rendered the admin username as `[REDACTED_SECRET]`, which self-matched the `"SECRET"` marker on `/api/user/list` and `/api/group`. Masking `\[REDACTED[^\]]*\]` with equal-length spaces before substring matching eliminated both FPs while preserving exact verbatim quote offsets (`2/2` TPs, `0` FPs).
