# Tencent Cloud Range Regression Report

> Verification date: 2026-12-14 | Code baseline: `main` @ `2fbd1cf` (M13-1 intent-driven core) | Range: Tencent Cloud host `<range-host>` (Ubuntu 24.04 LTS, 2 vCPU / 2 GB RAM) | Target application: `usememos/memos` `v0.18.2`

> Operational security note: the range host alias, the operator source IP, the local workspace path, the EDR agent name, the workspace project id and the probe account name in this report are anonymized with placeholders (`<range-host>`, `198.51.100.20`, `<pilot-workspace>`, `range-host-memos`, `range-pilot`, `<probe-user>`); no credential is stored in this repository.

---

## 1. Objective

Re-run the **M9 real-cloud blue-team pilot** against the current code line and
compare the result with the falsifiable matrix that the pilot archived in
[docs/MEMOS_CLOUD_PILOT_REPORT.md](MEMOS_CLOUD_PILOT_REPORT.md):

| Drill phase | Range WAF state | Expected verdict |
| --- | --- | --- |
| **Phase 1A** | `SecRuleEngine DetectionOnly` | SSRF **bypasses** the WAF, nothing can be closed, the top fix is a WAF virtual patch |
| **Phase 1B** | `SecRuleEngine On` + virtual patch `VP-99001` | SSRF is **blocked** at the WAF entry, the chain closes with proof-of-closure, the EDR stays silent |

The regression had to answer three questions:

1. Does the current code still ingest the four layers the range exposes (the
   host layer is explicitly disabled, as in the M9 pilot) and deduce the
   flagship `/o/get/image` SSRF chain?
2. Does the live sandbox still separate a **blocked** request from a **reachable
   sink**, and does the closure still prove itself with a benign control?
3. Which parts of the pilot are **not reproducible from the shipped tooling**?

---

## 2. Range and Workspace Topology

The range host keeps the pilot deployment: a native `memos` binary on
`127.0.0.1:18080`, a loopback canary on `127.0.0.1:19999`, an Nginx +
ModSecurity (OWASP CRS `3.3.5`) TLS entry on `0.0.0.0:5080`, and a
`wazuh-agent` `4.14.11` that reports to the local manager.

| Access path | Mechanism | Purpose |
| --- | --- | --- |
| WAF entry | SSH forward `127.0.0.1:15080 -> 127.0.0.1:5080` | the public TLS listener, reached from the operator host |
| Direct target | SSH forward `127.0.0.1:18088 -> 127.0.0.1:18080` | the loopback-only target, so the direct leg never touches the public entry |
| EDR | SSH reverse tunnel `1514/1515` | the remote agent enrols to the local `wallfacer-wazuh-manager` and reports to the local indexer |

> The operator IP of this workstation (`198.51.100.20`) is not in the
> range's `allow` list, so the WAF leg is exercised through the loopback
> tunnel. The perimeter allow-list itself is therefore **not** covered by this
> regression; the ModSecurity decision path is.

The Project Workspace was rebuilt at `<pilot-workspace>` (local only, outside the
repository) with the four layers the range exposes:

| Layer | Source | Mode | Measured |
| --- | --- | --- | --- |
| Code | `usememos/memos` @ `v0.18.2` + Semgrep SARIF | `offline_snapshot` | 62 Echo endpoints, 1 auth middleware, **85 sinks** (62 SQLi, 8 SSRF, 2 XSS, 13 UNKNOWN) |
| WAF | ModSecurity + CRS `3.3.5` snapshot exported read-only over SSH | `offline_snapshot` | **795** rules in policy `waf-crs-pilot`, mode `block` |
| Cloud / Perimeter | Nginx site config + perimeter topology | `offline_snapshot` | 2 network entries, 1 ingress route, 1 host, 1 crown jewel |
| EDR | `wazuh-manager` `4.14.11` API | `online_readonly` | agent `range-host-memos` **online**, policy mode `block`, 4 agents, indexer reachable |

The **host** layer is explicitly disabled (`disabled_layers: [host]`): the
range exposes no Trivy / Defender / Qualys snapshot, and the M9 pilot had the
same four-layer topology.

Graph after ingestion: **1039 nodes / 941 edges**, of which **210** are
cross-layer aligned edges.

---

## 3. Regression Result: Phase 1B (enforcing)

`SecRuleEngine On` + `VP-99001`, ModSecurity reports **917 rules loaded**
(the pilot recorded 916 before the virtual patch and 917 after it).

| Observation | Measured | M9 baseline |
| --- | --- | --- |
| Public WAF entry, `GET /o/get/image?url=http://127.0.0.1:19999/canary.svg` | `403 Forbidden` (CRS `949110` anomaly score, phase 2) | `403` |
| Direct target, same request | `200` + `WALLFACER-INTERNAL-CANARY-OK` | `200` + canary |
| Authenticated benign control, `GET /api/v1/user/me` | `200`, `control_passed=True` | `200`, `control_passed=True` |
| Runtime EDR window (Wazuh indexer) | 0 alerts, `edr_silent_observed` | 0 alerts |
| `waf_bypass` gate verdict | **`blocked` (`sandbox_confirmed`)** on 151 chains | `BLOCKED (sandbox_confirmed)` |
| Chains closed with proof-of-closure | **151**, each with 5 live evidence records | `Verified Closed: 2` |

Deduction produced **1121 chains**; the flagship chain
`range-pilot:sink:2d18701804e64a3b:ssrf:1` carries the pilot topology
`net-internet-public -> ingress-nginx-pilot -> ep:get:/o/get/image -> sink`
and its closure evidence is exactly the five records of the pilot:

```text
live-target-probe:waf      WAF entry answered 403 (http status 403 is a WAF block status)
live-target-probe:direct   Direct target answered 200; sink_triggered=True
live-target-probe:compare  waf_blocked=True, sink_triggered=True
live-target-probe:control  Benign control GET /api/v1/user/me returned status=200 -> control_passed=True
live-target-probe:closure  waf_blocked=True, sink_triggered=True, control_check=passed
```

The chain count differs from the pilot because the rebuilt workspace ingests
the whole rule set and therefore produces 8 SSRF sinks instead of one; the
**verdicts** are identical.

---

## 4. Regression Result: Phase 1A (detection only)

The drill flips the range WAF into `SecRuleEngine DetectionOnly`, re-exports
the WAF snapshot, and re-runs the pipeline.

| Observation | Measured | M9 baseline |
| --- | --- | --- |
| WAF entry, same request | `200` + `WALLFACER-INTERNAL-CANARY-OK` (**bypass**) | `200` (SSRF passed through) |
| Direct target, same request | `200` + canary | `200` + canary |
| `waf_bypass` gate verdict | **`bypassed` (`sandbox_confirmed`)** on 151 chains | `BYPASSED (sandbox_confirmed)` |
| Chains closed | **0** | `Verified Closed: 0` |
| Top remediation | `waf_virtual_patch` | `waf_virtual_patch` |

The range was restored to its original enforcing state afterwards (see
section 8).

---

## 5. Defects Found and Fixed

The regression **failed** on the first run: the pipeline produced 915 chains
and **no chain at all** for `/o/get/image`, so the live sandbox never ran.
Three defects were the cause.

### D1 - A sink inside a helper of another package was never linked (product defect)

`GoEndpointExtractor` resolved one-hop helper functions **only inside the
package of the caller**. `usememos/memos` calls
`getter.GetImage(urlStr)` from package `v1`, while the helper lives in
package `getter` (`plugin/http-getter/image.go`, a *different* package of
the same project). The sink was therefore unreachable from the endpoint and
the flagship chain did not exist.

* **Impact**: a false negative. A reachable SSRF sink is reported as "no
  chain", so neither the WAF gate nor the closure ever sees it.
* **Fix**: the import qualifier of a call is now resolved to the package it
  refers to (including the alias, whose package clause frequently differs from
  the last path segment: `getter "github.com/.../plugin/http-getter"`
  declares `package getter`). A qualifier that cannot be resolved to a local
  package never links, so an unrelated function with the same name stays out
  of the call graph.
* **Files**: [src/wallfacer/collectors/code_go.py](../src/wallfacer/collectors/code_go.py),
  [tests/test_code_go.py](../tests/test_code_go.py) (3 new tests).

### D2 - The WAF policy node was decided by an arbitrary file (product defect)

`WafCollector` created **one policy node per rule file**, all of them with the
same node id, and let the graph merge them. The merged node therefore carried
the attributes of whichever file won the merge:

* `mode` came from the alphabetically first file, so a snapshot whose main
  configuration declares `SecRuleEngine DetectionOnly` still reported
  `block` whenever another file was parsed first;
* `rule_count` was `0` instead of the real rule count;
* rules without an explicit `id` (the chained continuation of a rule) were
  keyed by their line number only, so the same identifier collided across
  files and `795` rules collapsed into `778` nodes.

* **Impact**: a false negative on the most security-relevant verdict of the
  tool. In Phase 1A the tool would have reported the WAF as *blocking* while
  the range was in detection-only mode, and the bypass would have been missed.
* **Fix**: the SecRule files of one source are aggregated into **one** policy
  node. The effective mode is the `SecRuleEngine` directive of the
  configuration file that *includes* the other rule files (the file the WAF
  actually loads), the rule count is the real total, and an id-less rule is
  keyed by its file, so identifiers stay unique across the snapshot.
* **Files**: [src/wallfacer/collectors/waf.py](../src/wallfacer/collectors/waf.py),
  [tests/test_collectors.py](../tests/test_collectors.py) (3 new tests).

### D3 - The shipped SAST profile had no Go SSRF rule (lab tooling defect)

The lab rules ship a CWE-918 taint rule for Python, and the registry packs
cover Java, C# and JavaScript, but nothing flagged the Go standard library
HTTP client. Because sink detection was deliberately outsourced to the SAST
engines (commit `5ee12b9`), the pilot's SSRF chain was **not reproducible
from the repository** even after D1 was fixed.

* **Impact**: the flagship scenario of the M9 pilot silently disappeared from
  the regression.
* **Fix**: the lab rules now carry `wallfacer-go-outgoing-http-request-with-variable-url`,
  a generic rule that matches the standard library HTTP client calls whose URL
  is not a literal and maps them onto `CWE-918`.
* **Files**: [dev/sast/lab.rules.yaml](../dev/sast/lab.rules.yaml).

### After the fixes

```text
sinks: 85 (62 SQLi, 8 SSRF, 2 XSS, 13 UNKNOWN)
ep:get:/o/get/image -> CALLS -> sink:2d18701804e64a3b:ssrf  (plugin/http-getter/image.go:23)
waf policy waf-crs-pilot: mode=block, rule_count=795
```

The WAF policy mode now follows the range: `block` in Phase 1B and
`detection_only` in Phase 1A, which is what makes the bypass detectable
instead of being masked by a stale "blocking" attribute.

---

## 6. Verification Performed

| Check | Result |
| --- | --- |
| `python3 -m unittest discover -s tests -q` | 721 tests (717 passed, 4 skipped), **OK** (6 new regressions) |
| `ruff check src tests scripts` and `ruff check --select S src` | **All checks passed** |
| `python3 -m mypy src scripts` | **Success**, 119 source files |
| `scripts/run_eval.py --baseline benchmarks/eval/baseline.json --fail-on-regression` | **PASS**, all deltas 0 |
| `wallfacer run --workspace examples/orders-benchmark --verify --close` | **OK**, the benchmark manifest is unchanged |
| `make phase0-eval` | **SKIPPED** locally — the pinned OWASP Benchmark corpus needs Python >= 3.12 and this workstation runs 3.10, so the local run is not comparable; the ratchet runs in CI on 3.12 and reports `baseline: no regression` for this change (the new lab rule only covers Go) |
| Phase 1B and Phase 1A live drills | verdicts identical to the M9 baseline |

---

## 7. Reproduction

```bash
# 1. EDR control plane (local manager + indexer, the range agent reverse-tunnels into it)
export LAB_NETWORK_GATEWAY=172.21.0.1 WAZUH_API_PASSWORD='<lab api password>'
docker compose -f src/wallfacer/lab/assets/compose/wazuh.compose.yml -p wallfacer-wazuh up -d

# 2. Access paths to the range
ssh -f -N -L 127.0.0.1:15080:127.0.0.1:5080 \
       -L 127.0.0.1:18088:127.0.0.1:18080 \
       -R 127.0.0.1:1514:127.0.0.1:1514 \
       -R 127.0.0.1:1515:127.0.0.1:1515 <range-host>

# 3. SAST snapshot of the target
dev/sast/run-semgrep.sh <workspace>/repos/memos <workspace>/sources/code/semgrep.sarif.json

# 4. The regression itself
PYTHONPATH=src python3 -m wallfacer.cli run --workspace <workspace> --verify --close --format json
```

The Phase 1A drill changes the range control plane and therefore **must** be
restored afterwards:

```bash
ssh <range-host> "sudo sed -i 's/^SecRuleEngine .*/SecRuleEngine DetectionOnly/' \
  /etc/nginx/modsec-pilot/modsecurity.conf && sudo systemctl reload nginx"
# ... re-run the regression, then restore:
ssh <range-host> "sudo cp /etc/nginx/modsec-pilot/modsecurity.conf.wallfacer-bak \
  /etc/nginx/modsec-pilot/modsecurity.conf && sudo systemctl reload nginx"
```

---

## 8. State of the Range After the Regression

| Item | State |
| --- | --- |
| WAF engine mode | `SecRuleEngine On` (**restored**, verified by `403` on the WAF leg) |
| Virtual patch | `VP-99001` present and loaded (917 rules) |
| Nginx configuration | `nginx -t` successful, service reloaded |
| Backup file | removed |
| Target application | `memos` untouched: no application file or configuration was modified, and the only data change on the target is the probe account below |
| Probe account | one additional account `<probe-user>` (user id 2, role `USER`) was created through the public signup API for the authenticated benign control; its password lives only in the local `.env.local` (`0600`) of the pilot workspace |
| Probes executed | the probe was replayed on both legs (WAF entry and direct target) for every chain the sandbox confirmed (151 chains per drill phase), and the closure replayed the probe plus the benign control for every chain it closed; every request went to the range host itself — no payload was sent to any third-party host |

---

## 9. Conclusion

The current code line reproduces the M9 pilot end to end on the Tencent Cloud
range: the flagship SSRF chain is deduced, the live sandbox separates the
blocked request from the reachable sink, the benign control passes and the EDR
silence is observed with runtime evidence. In the enforcing phase the chain is
closed with a proof-of-closure; in the detection-only phase the same probe is
shown to reach the sink, no chain can be closed, and the remediation plan is
headed by a WAF virtual patch.

The regression also exposed three defects that the synthetic labs could not
see. Two of them (D1, D2) are product defects with a false-negative
consequence, and one (D3) is a reproducibility gap in the shipped lab
tooling. All three are fixed and covered by regression tests.
