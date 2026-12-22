# Gogs Lab Report — a real upstream release verified without touching its code

> **Scope.** A stage regression of Cyber Wallfacer on a real product the platform
> does not own: [Gogs](https://github.com/gogs/gogs) `v0.14.4`, deployed the way
> the upstream server guide describes, guarded by a live OWASP CRS proxy and
> observed by a Wazuh agent baked into the target image.
> **Date of the measurement:** 2026-12-22. **Target:** `examples/gogs-lab`.

---

## 1. The scenario under test

The scenario is the **"no code modification"** one: the application code is never
patched, instrumented or proxied, so every conclusion of the platform has to hold
on an unmodified upstream product.

| Property | How it is realised | How it is proven |
| --- | --- | --- |
| Unmodified application | The official release archive `gogs_v0.14.4_linux_amd64.tar.gz` is extracted and executed as it was published | Archive `sha256 9ee864cb...b258d0` pinned in `target/Dockerfile` against the upstream checksum file; the running binary is hashed (`sha256 0eab3a38...901b`) by the regression harness |
| Deployment state only | `app.ini`, the SQLite database, the repositories and the server secret are deployment artefacts | The configuration is rendered from `target/app.ini.template`; the secret is generated in the container and kept in the work directory volume |
| EDR coverage of the workload | The Wazuh agent is part of the target image | The agent `wallfacer-gogs.lab.local` is registered on the lab manager and starts with the workload |
| WAF in front | The CRS proxy is the only public path into the application | The target binds `127.0.0.1:18082`; the proxy publishes `127.0.0.1:8082` |

**Boundary.** This is an isolated lab on a loopback bridge. It measures the
platform, not the product: nothing here is a statement about the security of
Gogs itself.

---

## 2. Measured result

| Metric | Value |
| --- | --- |
| SAST findings on the release source | **255** (semgrep `p/default` + `p/security-audit` + `p/golang` + the lab rules) |
| Graph after alignment | **1384** nodes / **2298** edges, 0 unaligned nodes |
| HTTP endpoints extracted | **147** endpoint nodes from **210** route records |
| Attack chains deduced | **236** (`228` `needs_sandbox_check`, `8` `mitigated`) |
| Chains carrying a source-to-sink path | **8** (`CALLS` edges: 8) |
| Chain classes | 168 `unknown`, 29 `xss`, 14 `cmd_injection`, 9 `weak_crypto`, 9 `code_exec`, 7 `sqli` |
| Baseline of the running container | **91** CVEs (4 HIGH, 82 MEDIUM, 5 LOW) |
| WAF rules read from the live proxy | **706** `WAF_RULE` nodes (OWASP CRS 4.31.0) |
| EDR layer | 5 agents, 2 policies (`block` and `detect_only`), the target agent registered |
| Live verification | `sandbox_confirmed`, WAF gate backed by runtime evidence |
| Remediation ranking | 5 layers: `cloud`, `code`, `edr`, `host`, `identity` |

The pipeline runs end to end on the unmodified product:

```
source pull → source sync → align → deduce → verify → close
```

---

## 3. The live-fire measurement

The probe `gogs-home-root-query` replays an attacker-controlled query parameter
against the landing route, once through the WAF entry and once against the direct
target:

| Channel | Response | Meaning |
| --- | --- | --- |
| WAF entry `http://127.0.0.1:8082/` | **403** | the CRS intercepted the payload (XSS rule family `941xxx`) |
| Direct target `http://127.0.0.1:18082/` | **200** | the request reached the application, which did not reflect the parameter |

The engine turns that into a gate verdict with a runtime citation:

```
gate-p3-waf  blocked
  evidence  waf-secrule          Matched candidate rules ['913100', '941010', ...] for XSS
  evidence  live-target-probe:waf  WAF entry answered 403 (http status 403 is a WAF block status);
                                    probe=gogs-home-root-query quote="HTTP 403"
```

and the chain ends as `mitigated` with `broken_stage = waf_bypass`: the
perimeter holds, and the application never reflected the payload in the first
place. The closure then ranks the remediation across `cloud`, `edr` and
`code` (bind the listener to loopback, harden the EDR policy, patch the sink).

**What this does not prove.** The measurement shows that *this payload class* is
intercepted at the perimeter. It does not show that the WAF covers the payload
shapes the application would actually be vulnerable to, and the EDR runtime
window stayed empty because no hostile workload ran against the target.

### The declarative login of the release works through the platform

The release protects its forms with a CSRF token that is handed out as a cookie
and accepted through the `X-Csrf-Token` header. The workspace declares exactly
that, and the platform's own auth provider performs the login against the live
target: it returns the session cookie plus the CSRF header, and the
authenticated landing page answers `200` with the signed-in user in it. No
credential is written into the manifest — the provider resolves
`${GOGS_ADMIN_USER}` and `${GOGS_ADMIN_PASSWORD}` from the workspace
`.env.local` at run time.

---

## 4. The platform defects this lab surfaced

The regression harness (`examples/gogs-lab/scripts/run-zero-probe-regression.sh`)
encodes every finding below as a **KNOWN marker**: a marker that disappears means
the defect was fixed.

### D1 — the route group prefix is lost, so the live probe would hit a route that does not exist

The release registers its API under `m.Group("/api/v1", ...)`. The Go extractor
models the group prefixes of Gin, Echo and Chi, but not of Macaron, so the
markdown API is extracted as `ep:post:/markdown` instead of
`ep:post:/api/v1/markdown`.

Measured on the running target:

| Request | Response |
| --- | --- |
| `POST /markdown` | **500** — `template: base/footer:15:47: executing "base/footer" at <.PageStartTime>: invalid value` (the release has no such route; the error page itself fails to render) |
| `POST /api/v1/markdown` | **200** — `<p>probe</p>` (the real route) |

**Impact.** A probe bound to the extracted endpoint is replayed against a path
the product does not serve, so the sink predicate can never match and the
verification ends in a false negative — while the real sink is never tested. The
probe contract of this lab therefore has to name the *real* route
(`/api/v1/markdown`), which then no longer matches the graph.

**Where to fix.** `src/wallfacer/collectors/code_go.py`: the group-prefix
propagation of `_extract_go_route_records` / `_collect_group_delegate_bindings`
has to learn the Macaron `m.Group("/prefix", func(){...})` shape.

### D2 — the endpoint id has no namespace, so unrelated routes collapse into one node

The endpoint id is `ep:{method}:{path}`. The release registers **210** route
records, but only **145** distinct `(method, path)` pairs exist and only **147**
endpoint nodes are created. `GET /` alone is registered **28** times, in 28
different route groups, and all of them collapse into the single node
`ep:get:/`.

**Impact.** The attack surface is under-reported, and — because the sink binding
follows the endpoint node — sinks of unrelated handlers attach to one shared
endpoint. The chain `gogs-lab:sink:ba56c361a797c980:xss:1` is such a case: its
sink is a static asset of the shipped CodeMirror plugin, and it reaches the
network entry only through the collapsed root route.

**Where to fix.** `src/wallfacer/collectors/code_go.py` (and the equivalent
extractors): the endpoint id needs the route group as a namespace.

### D3 — the Trivy baseline keeps the temporary export directory as its artifact identity

The baseline is built by exporting the running container filesystem to a
temporary directory and scanning it. The report therefore carries
`ArtifactName: /tmp/tmp.0qzvKkVpzk`, and the baseline collector derives the
workload identity from it: the graph grows a container node
`ctr:/tmp/tmp.0qzvKkVpzk` that carries all **91** CVE nodes of the Ubuntu base
image, instead of the declared workload `host-wallfacer-gogs` /
`ctr-wallfacer-gogs`.

**Impact.** The P2 baseline gate cannot be attributed to the workload it
belongs to, and the blast radius of every chain contains a container that does
not exist in the deployment.

**Where to fix.** `scripts/make-trivy-fixture.py` (the fixture must record the
scanned workload identity) and the baseline collector that reads it.

### D4 — the in-handler sign-in guards of the release are not recognised as auth middleware

Gogs protects its routes with in-handler guards (`reqSignIn`, `reqAdmin`),
not with router middleware. The extractor only recognises middleware, so the
graph holds **2** auth middleware nodes and **7** `GUARDED_BY_AUTH` edges for
a product whose handlers carry the guard on most routes.

**Impact.** `gate-p3-auth` reports *"Endpoint / lacks authentication middleware"*
for routes that do require a signed-in session, i.e. the gate over-reports
unauthenticated attack surface.

**Where to fix.** `src/wallfacer/collectors/code_go.py`: the guard-call
recognition of the Go extractor has to cover the in-handler guard idiom.

### Post-fix resolution summary (D1–D4)

All four defects above have been fixed and re-measured on the live Gogs lab
(`examples/gogs-lab/scripts/run-zero-probe-regression.sh`):

| Defect | Status | Measured after fix |
| --- | --- | --- |
| **D1** | Fixed | `ep:post:/api/v1/markdown` extracted with full `/api/v1` prefix (`ep:post:/markdown` absent); cross-package delegates (`apiv1.RegisterRoutes` vs. `lfs.RegisterRoutes`) resolved by package |
| **D2** | Fixed | All **210** Go route records produce **210** distinct endpoint nodes (**217** total endpoint nodes in graph; 0 silent overwrites) |
| **D3** | Fixed | `ArtifactName` stamped as `wallfacer-gogs-target:0.14.4` (no `ctr:/tmp/...` node); `BaselineCollector` also replaces ephemeral `/tmp/...` paths with declared workload options |
| **D4** | Fixed | `AUTH_MIDDLEWARE` nodes rose from **2** to **6** (`reqSignIn`, `reqAdmin`, `reqToken`, `reqRepoAdmin`, `reqRepoWriter`, `reqRepoOwner`) and `GUARDED_BY_AUTH` edges rose from **7** to **187** (175 Go + 12 others) |

---

## 5. What this lab does **not** prove

- **No exploitable chain was confirmed.** 255 findings on this release are
  dominated by false positives (escaped `template.HTML` usages, test fixtures,
  vendored static assets); the 8 chains that do carry a source-to-sink path are
  static-asset false positives. The platform correctly keeps them as candidates
  instead of reporting them as exploitable — but the lab therefore exercises the
  *candidate* path much more than the *confirmed* path.
- **The EDR runtime window stayed empty.** No hostile workload ran against the
  target, so no alert was produced inside the probe window and the
  `gate-p1-edr` verdict stays on the snapshot posture (`policy_mode=detect_only`
  for the agent group) rather than on runtime evidence.
- **The lab isolation flattens the risk picture.** `gate-p3-perimeter` is
  `blocked` for every chain, because the network entry is a loopback bridge.
  Every chain that reaches the perimeter therefore ends as `mitigated`, which
  hides the difference between the 228 candidate chains and a real risk.
- **Only the CRS backend was exercised.** The SafeLine backend, the L2
  `compose` tier and the KVM lab were not part of this measurement.

---

## 6. Reproduction

The whole measurement is reproduced by:

```bash
examples/gogs-lab/scripts/make-lab-secrets.sh
docker build -t wallfacer-gogs-target:0.14.4 -f examples/gogs-lab/target/Dockerfile examples/gogs-lab
examples/gogs-lab/scripts/up.sh
examples/gogs-lab/scripts/run-zero-probe-regression.sh
```

The harness prints the hard invariants (unmodified binary, five layers synced,
chains produced, live evidence present, remediation ranked) and the known defect
markers of §4. It exits non-zero on a hard failure, which is what makes it
usable as a stage gate in CI.
