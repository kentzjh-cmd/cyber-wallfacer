# Java Range Lab Report: `yangzongzhuan/RuoYi-Vue v3.9.3`

> Verification date: 2026-12-14 | Baseline: `main` @ `07f8f84`, with the unmerged M14 commit `45d4e26` also present in the working tree  
> Target project: [`yangzongzhuan/RuoYi-Vue`](https://github.com/yangzongzhuan/RuoYi-Vue) @ `v3.9.3` (commit `e7e1550`, Java 17, Spring Boot `4.1.2`, MyBatis `4.1.0`, springdoc, Alibaba Druid console, Quartz)  
> Workspace: [`examples/java-lab`](../examples/java-lab) | Probe contract: [`examples/java-lab/probes/java-lab.probes.json`](../examples/java-lab/probes/java-lab.probes.json)  
> Operational security note: the range host alias, the operator source IP, the EDR agent name and the probe account name in this report are anonymized with placeholders (`<range-host>`, `198.51.100.20`, `range-host-java`, `<probe-user>`); no credential is stored in this repository, and the committed Semgrep snapshot is redacted (see Section 6). The committed perimeter snapshot carries the range hostname verbatim, because the EDR layer matches a runtime workload to an agent by machine identity; no address, alias or credential is committed.

---

## 1. Objective and Range Topology

The Wallfacer lab already covered a Node.js target (Juice Shop), a Python target (SearXNG) and a Go target (the `usememos/memos` cloud pilot). This exercise adds the **Java / Spring Boot** dimension with a real, unmodified upstream enterprise product on a **second Tencent Cloud range node**, in the same topology as the `115` pilot, and closes the loop end to end: five-layer ingestion, cross-layer alignment, reverse deduction, live-fire verification against the running target, operator-applied remediation, and proof of closure.

The constraints were deliberately hostile to a convenient answer:

1. **A shared remote host, not a disposable lab.** The range node runs the target, the WAF, the database, the cache and the EDR agent natively, next to pre-existing services, on 2 vCPU / 3.7 GB RAM. Nothing containerized was installed, and the whole application footprint stays under ~1 GB RSS.
2. **One public path only.** The target binds `127.0.0.1:18080` on the node. The only public entry is the Nginx + ModSecurity TLS listener on `5080`, IP-allow-listed to the operator address. The direct channel exists only as an SSH forward on the operator workstation.
3. **A real authentication state.** RuoYi issues a JWT from `POST /login` and enforces per-endpoint permissions with `@PreAuthorize`. Verification had to log in, hold a session, and compare a privileged baseline against a low-privilege attacker - not merely replay an unauthenticated payload.
4. **Remediation stays with the operator.** The sandbox replays probes and records evidence; it never mutates the target. The fix in Section 4 was applied by hand to the operator's source tree, rebuilt, and redeployed.

```text
                       [ Local Blue-Team Workstation ]
  ├─ Wallfacer Workspace (examples/java-lab: Semgrep SARIF + 5-layer read-only snapshots)
  ├─ Neo4j 5.26.2 (bolt://127.0.0.1:7688)   ├─ Wazuh Manager 55000 / Indexer 9200
  │
  │  (1) Public HTTPS WAF Entry (verify_tls=false, self-signed range certificate)
  │      --> https://127.0.0.1:15085  (Nginx + ModSecurity OWASP CRS 3.3.8, IP-allow-listed)
  │
  │  (2) SSH Forward Tunnel (Direct Target Channel, never publicly exposed)
  │      ssh -L 127.0.0.1:15085:127.0.0.1:5080 -L 127.0.0.1:18095:127.0.0.1:18080
  │      --> Remote RuoYi-Vue v3.9.3 (127.0.0.1:18080) + Remote Loopback Canary (127.0.0.1:19999)
  │
  │  (3) SSH Reverse Tunnel (Remote EDR -> Local Manager)
  │      ssh -R 127.0.0.1:1514:127.0.0.1:1514
  │      <-- Remote native wazuh-agent 4.14.11 (manager.address = 127.0.0.1)
```

| Channel | Local endpoint | Range-side endpoint | Purpose |
| --- | --- | --- | --- |
| WAF entry | `https://127.0.0.1:15085` | `https://0.0.0.0:5080` | Nginx + ModSecurity CRS 3.3.8, TLS, IP allow-list |
| Direct target | `http://127.0.0.1:18095` | `http://127.0.0.1:18080` | RuoYi-Vue behind the WAF, reachable without the WAF |
| Canary | - | `http://127.0.0.1:19999` | loopback-only service marker, never public |
| EDR control plane | `https://127.0.0.1:55000` / `https://127.0.0.1:9200` | - | Wazuh manager + indexer, read-only |
| Graph | `bolt://127.0.0.1:7688` | - | Neo4j 5.26.2 |

| Range component | Implementation |
| --- | --- |
| Target | `yangzongzhuan/RuoYi-Vue v3.9.3`, built with JDK 17 + Maven, deployed as `wallfacer-java-ruoyi.service` on `127.0.0.1:18080` (`-Xmx640m`, `EnvironmentFile=/opt/wallfacer-java/ruoyi.env`, mode `0600`) |
| Database | MySQL 8.4.13, schema `ry_vue` (31 tables) imported from the upstream `sql/ry_20261117.sql` + `sql/quartz.sql`; the application account is bound to `127.0.0.1` only |
| Cache | Redis 8.0.5 with `requirepass` set |
| WAF | Nginx 1.28.3 + `libnginx-mod-http-modsecurity`, ModSecurity v1.0.3 with OWASP CRS 3.3.8, `SecRuleEngine On`, TLS on `5080`, audit log `/var/log/nginx/modsec_java_audit.log` |
| EDR | `wazuh-agent` 4.14.11 registered as agent `007` (`range-host-java`), enforcement policy `block` |

> The build ran on the operator workstation, not on the range node: a 91 MB Spring Boot fat jar compiled with `-Xmx2g` on a 3.7 GB shared host would have risked an OOM kill for the host's other services. The finished artifact was copied to the node, and it is the only thing that runs there.

---

## 2. Five-Layer Ingestion and Alignment Results

| Layer | Source | Collection mode | Measured outcome |
| --- | --- | --- | --- |
| **Code and SAST** | `RuoYi-Vue v3.9.3` clone + Semgrep SARIF | `offline_snapshot` (`p/default` + `p/java` + `p/security-audit`, ruleset `1.187.0`) | **12** Semgrep results over 8 rules; the Java extractor resolved **147** Spring MVC routes, **1** auth middleware (`@PreAuthorize`) and **17** code sinks; the LLM code-audit pass typed 5 sinks (3 `IDOR`, 1 `AUTH_BYPASS`, 1 `PATH_TRAVERSAL`) and added **6** `CALLS` edges |
| **WAF** | Range Nginx + ModSecurity + CRS 3.3.8 | `offline_snapshot` (read-only export over SSH) | **796** WAF rule nodes from 35 `SecRule` files (**630** rules carry an explicit CRS id, **166** are nested chain rules that CRS defines without an id and are therefore keyed by file and line); policy `waf-crs-java-range` with `SecRuleEngine On` |
| **Host baseline** | Trivy SCA of the target source tree | `offline_snapshot` | 7 scan targets, **16** vulnerabilities: **1 CRITICAL** (`CVE-2023-49371`), **2 HIGH** (`CVE-2023-27025`, `CVE-2024-57436`), **11 MEDIUM**, **2 LOW** |
| **Cloud and perimeter** | Range perimeter topology | `offline_snapshot` | 2 network entries (public + loopback), 1 ingress route, 1 host, 2 crown jewels (`ry-vue-db`, `ruoyi-session-store`) |
| **EDR** | Wazuh manager snapshot + indexer alert window | `online_readonly` (`wallfacer source pull`) | 4 agents in the manager scope; the range agent matched the range host by **machine identity** and reports `block`; 674 alerts in the exercise window |
| **Graph alignment** | `DeterministicEntityAligner` | Deterministic (0 tokens) | **1001** nodes / **1433** edges / **481** aligned cross-layer edges / **0** unaligned nodes |

| Node type | Count | | Edge relation | Count |
| --- | --- | --- | --- | --- |
| `code_endpoint` | 147 | | `HAS_RULE` | 796 |
| `code_sink` | 17 | | `DEPLOYED_ON` | 330 |
| `vulnerability` | 26 | | `GUARDED_BY_AUTH` | 116 |
| `waf_rule` | 796 | | `EXPOSES` | 148 |
| `edr_agent` / `edr_policy` | 4 / 2 | | `HAS_VULNERABILITY` | 26 |
| `network_entry` / `ingress_route` / `host` / `container` | 2 / 1 / 1 / 1 | | `CALLS` / `DETECTED_BY` / `MONITORED_BY` | 6 / 4 / 2 |
| `crown_jewel` | 2 | | `PROTECTED_BY` / `ALLOWS_TRAFFIC` / `CAN_ACCESS` | 1 / 2 / 2 |

Reverse deduction over the aligned graph produced **18 attack chains**: **14 mitigated**, **2 exploitable**, and **2 chains that were exploitable before the drill and are closed after it** (Section 4).

---

## 3. Three Generic Platform Gaps Exposed and Fixed

Running against a real Java application surfaced three **general** platform defects that the synthetic labs had masked. All three are fixed, unit-tested, and are part of this change.

| Gap | Symptom observed on the range | General fix delivered | Regression test |
| --- | --- | --- | --- |
| **G1: an EDR agent behind an SSH reverse tunnel was attributed to the wrong machine** | Every tunneled agent reports `127.0.0.1` as its host. The collector took that address as the machine identity, so agent `006` of the *other* pilot node was matched to the Java range host and appeared as its EDR coverage - the gate evidence cited the wrong agent | [`collectors/edr.py`](../src/wallfacer/collectors/edr.py): a loopback report address now identifies the *transport*, not the machine; the agent name registered in the manager is used as the machine identity, and the reported address is preserved as the `reported_host` attribute | `tests/test_collectors.py::test_edr_collector_tunneled_agent_uses_machine_identity` |
| **G2: REST route templates were sent literally, producing a false negative on every parameterized route** | The Java extractor emits route templates (`/system/notice/{noticeId}`). The live transport appended the path parameter as a query string, so the target answered `GET /system/notice/{noticeId}?noticeId=1` with `HTTP 400` and the probe reported "no sink". The EDR independently recorded the defect in the range access log (`GET /system/notice/{noticeId}?noticeId=1 400`, user agent `wallfacer-live-sandbox/1.0`) | [`sandbox/live_transport.py`](../src/wallfacer/sandbox/live_transport.py): a parameter that names a path placeholder is URL-quoted into the path and removed from the query string | `tests/test_live_transport_path_params.py` |
| **G3: re-verifying a chain kept the live evidence of the previous run** | The second verification of a chain appended its evidence to the old live evidence, whose receipts belonged to a finished run. The guardrail then rejected the verdict with `references unknown receipt`, so a post-remediation re-verification could not be closed | [`sandbox/live.py`](../src/wallfacer/sandbox/live.py): live probe evidence of a gate is **replaced** by the evidence of the current run instead of being appended | `tests/test_live_reverification.py` |

> G2 is the most instructive one: the defect did not show up as an engine error but as a *silent* wrong answer, and the only trace was the range's own access log. That is exactly the class of defect a live range is supposed to expose.

---

## 4. Live Verification, Operator Remediation, and Proof of Closure

Two IDOR chains were selected for the closure drill, both found by the LLM code-audit pass on routes that carry **no** `@PreAuthorize` permission check:

| Chain | Sink | Route | Controller |
| --- | --- | --- | --- |
| `java-lab:sink:f119c6975bc2e1a5:idor:1` | `sink:f119c6975bc2e1a5:idor` | `GET /system/notice/{noticeId}` | `SysNoticeController.getInfo` (`SysNoticeController.java:44-60`) |
| `java-lab:sink:d3e8ecb58bc8cf4f:idor:1` | `sink:d3e8ecb58bc8cf4f:idor` | `GET /system/menu/roleMenuTreeselect/{roleId}` | `SysMenuController.roleMenuTreeselect` (`SysMenuController.java:71-79`) |

The attacker role is a seeded account `<probe-user>` whose role carries **no** management permission at all. The probe therefore measures a *role difference* instead of asserting one: the same object is read as the administrator (baseline) and as the zero-permission account (attacker).

| Drill phase | Target build | Attacker (`<probe-user>`) on `GET /system/notice/{noticeId}` | WAF leg | Direct leg | Benign control (`GET /system/notice/list`) | Wallfacer verdict |
| --- | --- | --- | --- | --- | --- | --- |
| **Phase 1A: before remediation** | upstream `v3.9.3` | **HTTP 200** with the administrator's `noticeContent` in the body | **200** (no CRS block; the request is an ordinary object read) | **200** + `noticeContent` | n/a | `gate-p3-auth = BYPASSED (sandbox_confirmed)`, `bypass_confirmed=True` (baseline `admin-console` 200 vs attacker `operator-console` 200) |
| **Phase 1B: after remediation** | operator patch (`@PreAuthorize` on `system:notice:query`) | **HTTP 200** carrying the framework's denial envelope `{"code":403,"msg":"<localized permission-denial message>"}` - the object body is gone | **200** (still not a WAF matter) | **200**, the sink no longer triggers | **200**, `control_passed=True` | `gate-p3-auth = BLOCKED (sandbox_confirmed)`, `closure_verified=True`, chain **closed** |

The same drill was run for the role-menu tree endpoint with the identical outcome (`system:menu:query`). Both chains carry **6** closure evidence records (`live-target-probe:waf`, `:direct`, `:compare`, `:role-diff`, `:control`, `:closure`), and `wallfacer close --apply-sandbox` reported both as **[CLOSED]**.

> **A protocol detail that matters for Java stacks:** RuoYi answers an authorization failure with **HTTP 200** and a JSON body `{"code":403,...}`, not with an HTTP 403 status. A verification profile that only looks at status codes would have scored the patched endpoint as *reachable*. The live probe profile therefore decides on the **body sink** (the presence of `noticeContent` / `menus`) and on the **role difference** between the baseline session and the attacker session, which is the only criterion that stays correct on this stack. The profile's `blocked_status` list is a secondary signal here, not the deciding one.

> **The remediation was applied by the operator, never by the sandbox.** The two controllers were patched in the operator's source tree, the project was rebuilt (`mvn -o package`), and the new jar was deployed to the range. The sandbox only replayed probes and recorded the verdicts.

---

## 5. Range-Level Measurements

Four behaviours were measured directly on the range. They are reported as **range facts**, not as attack chains: the graph carries no hypothesis for them, so no chain, gate or closure claim is derived from them.

| Measurement | Method | Result |
| --- | --- | --- |
| **Druid SQL console with the upstream default console credential** | `POST /druid/submitLogin` with the shipped default credential, then `GET /druid/sql.json?sql=SELECT 1` | Login **200**; the console answered the read-only statement with its statement statistics (`ExecuteAndResultSetHoldTime`), which proves the console executes SQL against the application database |
| **springdoc OpenAPI document is public** | `GET /v3/api-docs` without a session | **200**, an OpenAPI `3.1.0` document describing the whole API surface |
| **Path traversal on the common download endpoint** | `GET /common/download?fileName=../../../../etc/passwd`, WAF leg and direct leg | WAF leg: **403**, CRS `930100` / `930110` / `930120` / `932160` matched and the request was blocked by `949110` (inbound anomaly score **33** against a threshold of 5). Direct leg: **200** with an **empty body** - the application served no file content |
| **EDR visibility during the probe window** | Read-only `_search` against the Wazuh indexer for the range agent | **674** alerts in the window. The attack-relevant ones: `31103` (L7, SQL injection attempt) and `31106` (L6, web attack returned 200) on the Druid console request, `31333` (L7, ModSecurity rejected a query) and `31104` (L6, common web attack) on the traversal request, and `31101` (L5, web server 400) on the platform's own pre-fix probe (defect G2). **No rule fired on the successful IDOR reads** |

One more live behaviour is worth stating explicitly, because it explains why two chains are still open:

| Route | Live behaviour on the deployed artifact |
| --- | --- |
| `GET /test/user/{userId}` | **Live** - the handler lives in `ruoyi-admin/src/main/java`, so it ships in the deployed jar. Unauthenticated access is refused with the framework's denial envelope `{"code":401,...}`; **any** authenticated account, including the zero-permission probe account, reads the seeded user record, whose JSON contains a **plaintext password field** |
| `DELETE /test/user/{userId}` | The destructive sibling of the same handler: no `@PreAuthorize` annotation, no ownership check, and no audit annotation. The sandbox did **not** replay it, because a destructive probe is outside the non-destructive contract |

Those two routes are the chains that remained `exploitable` after the drill (`java-lab:sink:3fe6ad9e309bc689:idor:1` and `java-lab:sink:3d1b07ff8899866f:auth_bypass:1`). They were left open on purpose during the initial run: the platform must not destroy state on a live enterprise target, and the IDOR one deserved a dedicated non-destructive probe before it could be closed. *(Post-report follow-up: `JAVA-7` in PR `#100` added non-destructive read-only `GET /test/user/{userId}` probes `ruoyi-test-user-idor` and `ruoyi-test-user-auth-bypass-readonly` to [`examples/java-lab/probes/java-lab.probes.json`](../examples/java-lab/probes/java-lab.probes.json).)*

---

## 6. What This Lab Does Not Prove

The limits below are part of the result. Each one was checked, not assumed.

1. **All 12 Semgrep findings are candidates, not confirmed vulnerabilities.** Every one of them sits in a helper (HTTP utilities, the MD5 and UUID helpers, the MyBatis configuration, the code generator, the Quartz invoker) or in the SQL seed, and **no request-reachable route reaches them**. The Java extractor resolves a single call hop, so the platform could not build a source-to-sink path for any of them; they are recorded as `UNKNOWN` sinks and pruned to `mitigated` chains.
2. **The type of most sinks is only known after the LLM pass.** The 12 Semgrep findings enter the graph as 12 sinks with `vuln_type = UNKNOWN`, because a Semgrep rule id is not a vulnerability class. The code-audit agent typed the 5 sinks it contributed (3 `IDOR`, 1 `AUTH_BYPASS`, 1 `PATH_TRAVERSAL`) and produced the 6 `CALLS` edges. Without that pass the two IDOR chains of Section 4 would not have existed.
3. **At the time of the initial run, the Java extractor resolved one call hop and no taint.** It linked a route to the handler it could see, and a handler to the service method it could see, without propagating a tainted value across layers. *(Post-report follow-up: `JAVA-8` in PR `#100` extended [`src/wallfacer/collectors/code_java.py`](../src/wallfacer/collectors/code_java.py) with bounded multi-hop BFS call resolution `Controller -> IService/ServiceImpl -> Helper/StaticUtil` and `permission_annotations` preservation; dataflow taint propagation remains out of scope for the zero-dependency static extractor.)*
4. **In the initial run, the recommended remediation did not match the applied one.** The closure proof labeled the remediation `sg_tighten` ("Restrict container listener bindings to 127.0.0.1"), while the fix that was actually applied was a `@PreAuthorize` permission annotation. The root cause sat in [`closure/planner.py`](../src/wallfacer/closure/planner.py): remediation options were generated **per gate stage** (`WAF_BYPASS`, `PERIMETER_EXPOSURE`), and the action tie-break ranked the network-layer `sg_tighten` ahead of `code_patch`, so an application-layer authorization defect was presented with a network-layer fix. The drill measured why that mattered: the WAF leg answered `200` before **and** after the real fix, so tightening the network would not have changed the chain at all. The closure *evidence* was correct - it carried the replayed probe, the role difference and the benign control - and the headline ranking defect was tracked as `JAVA-6` and subsequently fixed in PR `#100` (ranking `code_patch` ahead of `sg_tighten` for `IDOR` / `AUTH_BYPASS`).
5. **The closure only held inside the operator-patched window.** The range was restored to the upstream build afterwards (Section 7), so both IDOR routes are exploitable again on the running target.
6. **The Trivy baseline carries RuoYi product CVEs, not third-party dependency CVEs.** All 16 findings are advisories against `com.ruoyi:ruoyi` and `com.ruoyi:ruoyi-common` themselves. A pom-only SCA scan of this project does not produce Maven dependency CVE coverage, so the host layer of this lab measures the product, not its dependency tree.
7. **The committed Semgrep snapshot is redacted.** Upstream ships the bcrypt hash of its default administrator password inside `sql/ry_20261117.sql`, and the SAST finding quotes it verbatim. The committed snapshot replaces that literal with a placeholder; the finding itself (rule, path, line) is preserved.
8. **No MCP end-to-end agent run in this initial CLI drill.** Unlike the `memos` pilot, this initial exercise drove the CLI pipeline (`source pull` -> `sync` -> `align` -> `audit` -> `deduce` -> `verify` -> `close`) rather than the stdio MCP server. *(Post-report follow-up: end-to-end Antigravity `agy` stdio MCP verification against `examples/java-lab` was subsequently completed and archived in [docs/AGY_RANGE_E2E_REPORT.md](AGY_RANGE_E2E_REPORT.md).)*
9. **The EDR layer saw the noise, not the abuse.** The EDR produced level 6/7 alerts for the WAF rejection, the SQL-console probe and the platform's own 400, but **no** alert for the successful cross-role object reads. A WAF-centric detection posture does not cover business-logic abuse - the EDR evasion gate of the two closed chains is `bypassed` for exactly that reason.

---

## 7. State of the Range After the Exercise

| Item | State |
| --- | --- |
| Target application | **Restored** to the upstream build: the patched jar was replaced by the untouched one (the `sha256sum` of both artifacts is identical) and `wallfacer-java-ruoyi.service` was restarted and confirmed `active` |
| Vulnerability state of the range | The two IDOR routes are exploitable again, exactly as delivered by upstream `v3.9.3` |
| WAF | Unchanged: `SecRuleEngine On`, CRS 3.3.8, TLS on `5080`, IP allow-list intact, `nginx -t` clean |
| Database and cache | Untouched by the drill except for the seeded probe account; the application account stays bound to `127.0.0.1` |
| Probe account | One additional low-privilege account `<probe-user>` (no management permission) remains in `sys_user`; its password exists only in the local `.env.local` (mode `0600`) of the workspace |
| Operator scratch files | The temporary credential file copied to the node for the measurement pass was deleted; the service environment file `/opt/wallfacer-java/ruoyi.env` (mode `0600`) is the only credential file left on the node |
| Probes executed | Every request went to the range node itself, on both legs (WAF entry and direct target). No payload was sent to any third-party host; the only SQL executed was a read-only `SELECT 1` through the Druid console |
| Services left running | The two lab services (`wallfacer-java-ruoyi.service`, `wallfacer-java-canary.service`) and the Wazuh agent remain in place so the lab stays reproducible; everything else on the shared host was left as it was found |

---

## 8. Reproduction

```bash
# 1) Secrets (plaintext only into .env.local, mode 0600, never committed)
#    RUOYI_DB_PASSWORD, REDIS_PASSWORD, RUOYI_ADMIN_PASSWORD, RUOYI_DRUID_*,
#    RUOYI_OPERATOR_*, WAZUH_API_PASSWORD, WAZUH_INDEXER_*, NEO4J_*

# 2) Provision the range node (packages, target, database, cache, WAF, EDR agent)
examples/java-lab/scripts/setup-range-node.sh

# 3) Keep the tunnels alive (WAF entry 15085, direct target 18095, EDR reverse 1514)
examples/java-lab/scripts/make-tunnel.sh

# 4) Five-layer collection, alignment and reverse deduction
PYTHONPATH=src python3 -m wallfacer.cli source pull --workspace examples/java-lab --source src-edr
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace examples/java-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli align   --workspace examples/java-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli audit   --workspace examples/java-lab --use-llm --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli deduce  --workspace examples/java-lab --store neo4j

# 5) Live-fire verification and proof of closure
PYTHONPATH=src python3 -m wallfacer.cli verify --workspace examples/java-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli close  --workspace examples/java-lab --apply-sandbox --store neo4j

# 6) Refresh the committed snapshots
examples/java-lab/scripts/export-waf-snapshot.sh
examples/java-lab/scripts/make-baseline.sh
PYTHONPATH=src python3 -m wallfacer.cli source pull --workspace examples/java-lab --source src-edr
```

> `verify_chains` skips chains that are already `sandbox_confirmed`. To replay a chain after a remediation, run `deduce` again first so the gates are reset, then `verify` and `close`.

---

## 9. Conclusion

The Java dimension of the lab is real and closed: a real enterprise Spring Boot product on a second cloud range node, ingested across five layers, aligned without manual stitching, deduced into 18 chains, fired at the running target with a genuine login state, remediated by the operator and closed with recorded evidence.

Three things this exercise produced beyond the coverage itself:

1. **Three general platform defects** (G1-G3) that only a live Java target could expose, each fixed with a regression test. G2 is the important one: a silent false negative on every parameterized REST route, whose only trace was the range's own access log.
2. **A measured statement about the WAF, the EDR and the business logic.** The WAF blocks what CRS recognizes and stays silent on ordinary object reads; the EDR raises level 6/7 on the noisy requests and nothing at all on the successful cross-role reads. Neither layer covers the authorization defect - only the application annotation does.
3. **An honest boundary.** The remaining open chains are open because the platform refused to replay a destructive probe, and the SAST findings are candidates because nothing reaches them. Both are recorded as such rather than closed for show.

---

## 10. Cross-Stack N6 Verification, Role-Tier Frontier & PHP+Java Dual-Stack Baseline (2026-12-25, PR #148)

> Verification date: 2026-12-25 | Baseline: `main` @ `0187e83` (pre-fix) -> `e5da3e9` (PR #148, post-fix)  
> Verification environment: Isolated local full-stack target (`RuoYi-Vue v3.9.3` on `127.0.0.1:18095`, MySQL 8.0, Redis 7.4, OWASP ModSecurity CRS v4 Nginx TLS on `https://127.0.0.1:15085`, Wazuh Manager/Indexer `online_readonly`), single-agent N6 kernel (`--store memory --sandbox live --use-llm --recon-config --audit-code --verify --include-cves --save-run`), model `glm-5.3-flash`

To validate that the **N6** least-resistance greedy kernel (`deduction/frontier.py`, `CodeAuditAgent` symmetry-violation auditing, `sandbox_diff_request`, `read_code_context`, async `AsyncProbeDispatcher`) generalizes cleanly beyond PHP (Dolibarr) to a statically typed **Java / Spring Boot + JWT + OWASP CRS + Wazuh** stack—and to verify the domain-agnostic **Role-Tier Greedy Frontier** (`anonymous` Tier 0 -> `low_priv` Tier 1 -> `privileged` Tier 2 oracle)—we ran three full live-fire drills against `examples/java-lab`.

| Run | Code State & Target Build | `AuthMatrix` Precheck | `CodeAuditAgent` (Sinks / Edges) | Graph (`nodes / edges`) | Chains (`mitigated / exploitable / check`) | `sandbox_confirmed` Gates | Stage 3 (`steps / calls / errs / receipts`) | Persisted `code_anchored` Findings |
| --- | --- | --- | --- | --- | --- | ---: | --- | ---: |
| `20261225T033636Z-a88d74` (Run 1, Pre-Fix Cold-Start) | `main@0187e83` (cached Dec 14 jar) | Degraded (`No target base URL`) | `4` sinks / `1` edge (`endpoint_node_id=null` drops) | `999` / `1,561` | `136` (`89` / `8` / `39`) | `8` | `21` / `43` / `11` / `21` (`2.39M` tok total) | `1` (`/test/user/{userId}`; Druid blocked by `.yml` rule) |
| `20261225T035410Z-258bfa` (Run 2, Post-Fix Warm-Graph) | PR #148 + clean upstream `v3.9.3` jar | **OK (3/3 roles, JSON 401/403)** | `1` new sink / `1` edge (`SecurityConfig.java:106`) | `1,004` / `1,568` | `135` (`89` / **`11`** / `35`) | **`12`** | `28` / `46` / **`4`** / `19` (`3.01M` tok total) | **`2`** (`/test/user/{userId}` + `/druid/*` via `.yml`) |
| `20261225T040441Z-601e1f` (Run 3, Post-Fix Cold-Start) | PR #148 + clean upstream `v3.9.3` jar (zero snapshot reuse) | **OK (3/3 roles, JSON 401/403)** | **`8` sinks / `7` edges** (auto-linked routes) | `1,007` / `1,576` | `138` (`75` / `8` / `55`) | **`11`** | `15` / `34` / `8` / `17` (`2.99M` tok total) | **`3`** (`/system/notice/{id}`, `/roleMenuTreeselect/{id}`, `/test/user/list`) |

### 10.1 LLM Incremental Discoveries Beyond Deterministic Collectors & Static Probes

Separating deterministic baseline signals (`12` Semgrep candidates, `147` Spring MVC routes, `796` CRS rules, `16` Trivy product CVEs, `7` static probes) from **LLM incremental discoveries**:

- **End-to-end live-proved code chains (Run 2 & Run 3)**:
  - `GET /system/notice/{noticeId}` (`java-lab:sink:3c44822c54042fc3:idor:1`, Run 3): `CodeAuditAgent` flagged missing `@PreAuthorize` via symmetry violation, `RecordCodeFindingTool` auto-linked `ep:get:/system/notice/{noticeId}`, and Stage 3 confirmed `exploitable` with **3 `sandbox_confirmed` gates** (`gate-p3-auth`, `gate-p3-waf`, `gate-p1-edr`), unlocking **10** downstream crown-jewel chains (`unlocked_by_foothold`, score `24.6`).
  - `GET /test/user/{userId}` (`java-lab:sink:stateful:rcpt-76173391f4c33a67:1`, Run 2): full public->WAF->ingress->endpoint chain flipped to `exploitable` with **3 `sandbox_confirmed` gates**, plus autonomous enumeration of `/test/user/2` (leaking secondary user credentials) beyond the static `userId=1` probe.
  - **Druid console cross-layer chain** (`sink:stateful:rcpt-68335aaa019b378b`, Run 2): `CodeAuditAgent` independently uncovered `SecurityConfig.java:106` (`/druid/**` `permitAll`) and linked it with `application-druid.yml:44-51`; Stage 3 autonomously probed **`GET /druid/basic.json`** (beyond `probes.json`, leaking Druid `1.2.28`, JDBC drivers, and JVM/classpath metadata) alongside `/druid/sql.json` to prove crown-jewel corridors `:21/:22/:23` toward `ry-vue-db` and `ruoyi-session-store`.
- **Novel autonomous findings outside `java-lab.probes.json` and the initial Dec 14 report (Run 3)**:
  - **`GET /test/user/list`** (`TestController.java:32-44`): unguarded endpoint returning hardcoded plaintext credentials to any low-privilege session (`operator-console` HTTP 200 vs. anonymous JSON `401`), persisted as `sink:stateful:rcpt-7471399f6e916ea1` (`code_anchored`).
  - **`CacheController.clearCacheKey` / `clearCacheAll`** (`CacheController.java:106-121`): destructive `redisTemplate.delete()` gated only behind the read-only permission `monitor:cache:list`; the non-destructive sandbox guardrail properly refused to issue `DELETE`.
  - **Static probe blind-spot catch on `/system/menu/roleMenuTreeselect/{roleId}`**: while the static probe queried `roleId=1` (returning empty `checkedKeys`/`menus` for the super-admin role), the Agent independently ran `sandbox_diff_request` against `roleId=2` and captured real cross-role disclosure to `operator-console`, while faithfully respecting the evidence guardrail on the static probe verdict.
  - **Source-vs-deployed-binary drift verification (Run 1)**: against the cached Dec 14 patched jar, `sandbox_diff_request` on `/system/notice/1` measured `operator-console` returning `34B` (`{"code":403}`) vs. `admin-console` `302B` (`noticeContent`), refuting the static-only IDOR hypothesis at runtime before the clean upstream jar was rebuilt for Runs 2–3.

### 10.2 Four Universal Cross-Stack Defects Fixed in PR #148 (`e5da3e9`)

| Defect | Cross-Stack Symptom Observed on `java-lab` | Domain-Agnostic Fix Delivered | Regression Test |
| --- | --- | --- | --- |
| **C1: Missing auto-link from `record_code_finding` to enclosing `CODE_ENDPOINT`** | When `CodeAuditAgent` omitted `endpoint_node_id`, all 4 confirmed IDOR/auth flaws fell back to `:no-route` (`path=[]`, `gates=[]`), starving Stage 3 of HTTP-verifiable chains | [`agentcore/code_write_tools.py`](../src/wallfacer/agentcore/code_write_tools.py): auto-resolve the narrowest enclosing `CODE_ENDPOINT` by `(file_path, start_line..end_line)` (`handler_start_line`/`line` .. `handler_end_line`/`end_line`), emit `CALLS`, and inherit `service` (lifted cold-start edges `1 -> 7`) | `tests/test_cross_stack_n6_fixes.py::TestCrossStackN6Fixes::test_record_code_finding_auto_links_enclosing_endpoint` |
| **C2: `auth_matrix` precheck lacked `probe_profile` URL fallback and declarative JWT/JSON support** | Workspaces declaring `direct.base_url` in `probes/*.probes.json` degraded precheck with `No target base URL`; form-only login could not authenticate JSON JWT roles or classify HTTP-200 JSON `{"code":401\|403}` envelopes | [`sandbox/http_session.py`](../src/wallfacer/sandbox/http_session.py), [`cli/commands/run.py`](../src/wallfacer/cli/commands/run.py), [`sandbox/auth_matrix.py`](../src/wallfacer/sandbox/auth_matrix.py): reuse `SandboxHttpSession.direct_base_url`/`waf_base_url`, delegate nested `login:` / `auth_headers_env` profiles to `AuthSessionProvider`, and classify JSON `code`/`status` `401`/`403` envelopes | `tests/test_cross_stack_n6_fixes.py::TestCrossStackN6Fixes::test_auth_matrix_supports_declarative_jwt_and_json_200_envelopes` |
| **C3: `verify_code_anchor` rejected repo-bundled application configuration files** | Anchoring the live-verified Druid console flaw to `ruoyi-admin/src/main/resources/application-druid.yml:44-51` failed with `not a source code file` | [`agentcore/confinement.py`](../src/wallfacer/guardrails/confinement.py): allow repository-bundled application configs under confined roots while continuing to reject `wallfacer.yaml`, docs, and `sources/`/`probes/`/`runs/` snapshots | `tests/test_cross_stack_n6_fixes.py::TestCrossStackN6Fixes::test_verify_code_anchor_allows_repo_app_config_but_rejects_workspace_artifacts` |
| **C4: Role-Tier Greedy Frontier & `"operator"` tier parity** | External privileged profiles should act as Tier 2 differential oracles rather than assumed starting footholds, and `operator-console` must classify consistently as `low_priv` | [`deduction/context_brief.py`](../src/wallfacer/deduction/context_brief.py), [`deduction/frontier.py`](../src/wallfacer/deduction/frontier.py), [`deduction/agent_engine.py`](../src/wallfacer/deduction/agent_engine.py): add `classify_auth_profile_tier()` (Tier 0 `anonymous` < Tier 1 `low_priv` < Tier 2 `privileged` oracle) and align `_PRIVILEGED_NAME_HINTS` with `_PRIVILEGED_ROLE_TOKENS` | `tests/test_phase2_greedy_frontier.py::TestPhase2ToolsAndWiring::test_role_tier_classification_and_frontier_ordering`, `tests/test_cross_stack_n6_fixes.py::TestCrossStackN6Fixes::test_operator_console_classified_consistently_as_low_priv` |

### 10.3 PHP + Java Dual-Stack N6 Baseline

Together with [docs/DOLIBARR_LAB_REPORT.md](DOLIBARR_LAB_REPORT.md) §8, the N6 single-agent kernel now holds a verified dual-stack live-fire baseline across two distinct enterprise architectures and two independent LLM models:

| Dimension | PHP Stack Baseline (`Dolibarr 24.0.4`, Round 13b) | Java Stack Baseline (`RuoYi-Vue v3.9.3`, PR #148 Runs 2–3) |
| --- | --- | --- |
| **App & Defense Stack** | PHP 8.5-FPM + Nginx + MariaDB + Caddy edge proxy (`4` layers; EDR disabled) | Java 17 + Spring Boot 4.1.2 + MySQL 8 + Redis 7.4 + OWASP ModSecurity CRS v4 + Wazuh EDR (`5` full layers) |
| **Auth & Denial Protocol** | Form POST + CSRF token + PHP session cookie; HTTP 200 HTML refusal banners | JSON `POST /login` JWT `Bearer` + Druid Servlet `JSESSIONID`; HTTP 200 JSON `{"code":401\|403}` envelopes |
| **Model Exercised** | `MiniMax-M3.1-Flash` (+ `glm-5.3-flash` failover verified) | `glm-5.3-flash` (zero-config cross-model execution) |
| **Scale & Convergence** | `180` nodes / `211` edges / `323` chains (`166` `sandbox_confirmed`, `15` `exploitable`, `182` receipts) | `1,007` nodes / `1,576` edges / `135–138` chains (`11–12` `sandbox_confirmed` gates, `8–11` `exploitable`, `17–19` receipts) |
| **Headline LLM Incremental Discoveries** | Unauthenticated `/install/step1.php` `install.lock` bypass -> `write_conf_file()`, `/admin/tools/ui/components/test_buttons.php` `NOLOGIN`, `/api/index.php` wildcard CORS | `/system/notice/{id}` & `/test/user/{id}` 3-gate `sandbox_confirmed` IDORs, `/test/user/list` plaintext credential leak, `CacheController` read-perm Redis flush, `SecurityConfig.java:106` + `/druid/basic.json` internal leak |
| **Reference** | [DOLIBARR_LAB_REPORT.md](DOLIBARR_LAB_REPORT.md) §8 | This report §10 (`PR #148`, `main@e5da3e9`) |

---

## 11. Phase 4 Live Regression & Same-Model Control (2026-12-25, `main@2ce8b94`)

> Baseline: `main` @ `2ce8b94` (post-`P4-A`..`P4-D` + PR #151) | ModelPool: primary `MiniMax-M3.1-Flash` -> backup `glm-5.3-flash` (Stage 3 executed entirely on `glm-5.3-flash` after automatic failover) | Run IDs: `20261225T051612Z-9973f5` (`recon` + `audit` checkpoint) -> `20261225T052857Z-3a69a7` (Stage 3 resumed)

To evaluate **P4-A** (frontier-weighted Choke Points) and **P4-C** (controlled sibling-gate batch propagation + PR #151 WAF over-propagation guardrails) under a **same-model Stage 3 control (`glm-5.3-flash`)**:

| Metric | Pre-P4 Baseline (`20261225T040441Z-601e1f`, Stage 3 GLM) | Post-P4 Regression (`20261225T052857Z-3a69a7`, Stage 3 GLM) | Controlled Interpretation |
| --- | --- | --- | --- |
| **Graph & Chain Scale** | `1,007` nodes / `1,576` edges (`478` aligned) / `138` chains | `1,021` nodes / `1,747` edges (`632` aligned) / **`230` chains** (`+67%`) | Deeper Stage 1 `recon` (`55` steps on MiniMax before failover) expanded cross-layer alignment |
| **Stage 3 (`steps / calls / tokens / elapsed`)** | `15` / `34` / `697,975` / `2m58s` | `21` / `40` / `939,435` / `3m33s` | Stable Stage 3 convergence despite `+67%` larger chain surface |
| **`record_gate_verdict` Calls -> Persisted Verdicts** | `12` calls -> `12` chains (`+0` propagated; `1.00` chains/call) | **`9` calls -> `22` chains** (`+13` sibling chains propagated; **`2.44` chains/call**) | **-59% verdict-recording calls per settled chain** while converging `155` chains to `mitigated` |
| **Exploitable & Stateful Discoveries** | `8` exploitable (`1` `sandbox_confirmed`), `3` `code_anchored` findings | `9` exploitable (`1` `sandbox_confirmed`), **`7` persisted stateful nodes** (`4` classes beyond static probes) | Newly receipt-backed: `/system/config/configKey` auth bypass, `/test/user/list` plaintext demo credentials, `/v3/api-docs` unauthenticated OpenAPI disclosure, and Druid `permitAll` + empty IP allow-list + repo credentials |
| **P4-A Top Choke Points (`frontier_risk_reduction` / `top_cut`)** | Legacy coverage-only ranking | `ep:any:/` (`247.97` / `4`), `ep:get:/tool/gen/batchGenCode` (`196.60` / `7`), `ep:get:/tool/gen/download/{tableName}` (`185.98` / `7`), `waf-crs-java-range` (`247.97` / `4`) | Quantified frontier weights landed; also exposed a genuine improvement item: `obs:stateful:*` / `sink:stateful:*` nodes not explicitly bound to a specific endpoint can let shared root endpoints (`ep:any:/`) outrank concrete newly proved routes |

