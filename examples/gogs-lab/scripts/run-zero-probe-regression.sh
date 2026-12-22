#!/usr/bin/env bash
# Stage regression harness of the Gogs lab.
#
# The scenario under test is the "no code modification" one: the workload is
# the unmodified upstream release, and every conclusion of the platform comes
# from the source tree, the live WAF, the live EDR and the running baseline.
# The harness asserts two kinds of invariants:
#
#   * HARD  - the lab and the platform still deliver what the lab claims;
#   * KNOWN - the platform defects this lab has surfaced are still present.
#             A KNOWN marker that disappears is good news (the defect was
#             fixed); a HARD failure is a regression.
#
#   examples/gogs-lab/scripts/run-zero-probe-regression.sh
set -uo pipefail

WORKSPACE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$WORKSPACE/../.." && pwd)"
cd "$REPO_ROOT"

export PYTHONPATH="$REPO_ROOT/src"
OUT="${OUT_DIR:-/tmp/gogs-regression}"
TARGET_CONTAINER="${TARGET_CONTAINER:-wallfacer-gogs}"
AGENT_NAME="${AGENT_NAME:-wallfacer-gogs.lab.local}"
CHAIN_ID="${CHAIN_ID:-gogs-lab:sink:ba56c361a797c980:xss:1}"
# sha256 of the release binary carried by the verified upstream tarball
# (the archive itself is pinned to 9ee864cb...b258d0 in target/Dockerfile)
UPSTREAM_GOGS_SHA256="0eab3a3848af833cef38d9e5e886a862acb7b0a7c15d4cac90db5bc3e735901b"

mkdir -p "$OUT"
failures=0
known_markers=0

pass() { printf '  PASS  %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; failures=$((failures + 1)); }
known() { printf '  KNOWN %s\n' "$1"; known_markers=$((known_markers + 1)); }
section() { printf '\n== %s\n' "$1"; }
field() { awk -v key="$2" '$1 == key {print $2; exit}' "$1"; }

section "1. the workload is the unmodified upstream release"

if docker ps --format '{{.Names}}' | grep -qx "$TARGET_CONTAINER"; then
  binary_sha="$(docker exec "$TARGET_CONTAINER" sha256sum /opt/gogs/gogs 2>/dev/null | cut -d' ' -f1)"
  if [[ "$binary_sha" == "$UPSTREAM_GOGS_SHA256" ]]; then
    pass "the running binary is the release binary of gogs v0.14.4"
  else
    fail "the running binary is not the release binary of gogs v0.14.4 (got ${binary_sha:-none})"
  fi
else
  fail "the target container $TARGET_CONTAINER is not running"
fi

section "2. the perimeter and the target answer"

direct_code="$(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: gogs.lab.local' http://127.0.0.1:18082/ || echo 000)"
waf_code="$(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: gogs.lab.local' http://127.0.0.1:8082/ || echo 000)"
if [[ "$direct_code" == "200" ]]; then
  pass "the direct target answers on 127.0.0.1:18082"
else
  fail "the direct target does not answer (status $direct_code)"
fi
if [[ "$waf_code" == "200" ]]; then
  pass "the WAF entry answers on 127.0.0.1:8082"
else
  fail "the WAF entry does not answer (status $waf_code)"
fi

section "3. the EDR agent of the target is registered"

agents="$(docker exec wallfacer-wazuh-manager /var/ossec/bin/manage_agents -l 2>/dev/null || true)"
if grep -q "$AGENT_NAME" <<<"$agents"; then
  pass "the agent $AGENT_NAME is registered on the lab manager"
else
  fail "the agent $AGENT_NAME is not registered on the lab manager"
fi

section "4. the five layers are collected and aligned"

python3 -m wallfacer.cli source sync --workspace examples/gogs-lab --store neo4j > "$OUT/sync.log" 2>&1
python3 -m wallfacer.cli align --workspace examples/gogs-lab --store neo4j --format json > "$OUT/align.json" 2>&1
python3 - "$OUT/align.json" > "$OUT/layers.txt" <<'PY'
import json
import sys

data = json.load(open(sys.argv[1]))
workspace = data.get("workspace", {})
statuses = workspace.get("source_statuses", {})
missing = [key for key, value in statuses.items() if value != "synced"]
print("STATUS", "ok" if not missing else "missing:" + ",".join(missing))
print("NODES", workspace.get("node_count"))
print("EDGES", workspace.get("edge_count"))
PY
if [[ "$(field "$OUT/layers.txt" STATUS)" == "ok" ]]; then
  pass "every declared source is synced"
else
  fail "a declared source is not synced ($(field "$OUT/layers.txt" STATUS))"
fi

section "5. the deduction produces chains"

python3 -m wallfacer.cli deduce --workspace examples/gogs-lab --store neo4j --format json > "$OUT/deduce.json" 2>&1
python3 - "$OUT/deduce.json" > "$OUT/chains.txt" <<'PY'
import json
import sys

chains = json.load(open(sys.argv[1])).get("chains", [])
with_path = [c for c in chains if len(c.get("path_node_ids") or []) > 1]
print("CHAINS", len(chains))
print("CHAINS_WITH_PATH", len(with_path))
PY
chains_count="$(field "$OUT/chains.txt" CHAINS)"
with_path_count="$(field "$OUT/chains.txt" CHAINS_WITH_PATH)"
if [[ "${chains_count:-0}" -gt 0 ]]; then
  pass "the deduction produced $chains_count chains"
else
  fail "the deduction produced no chain"
fi
if [[ "${with_path_count:-0}" -gt 0 ]]; then
  pass "$with_path_count chains carry a source-to-sink path"
else
  fail "no chain carries a source-to-sink path"
fi

section "6. the live verification carries runtime evidence"

python3 -m wallfacer.cli verify --workspace examples/gogs-lab --store neo4j --chain "$CHAIN_ID" --format json > "$OUT/verify.json" 2>&1
python3 - "$OUT/verify.json" > "$OUT/verify.txt" <<'PY'
import json
import sys

data = json.load(open(sys.argv[1]))
for chain in data.get("chains", []):
    print("LEVEL", chain.get("verification_level"))
    for gate in chain.get("gates", []):
        if gate.get("gate_id") == "gate-p3-waf":
            print("WAF_VERDICT", gate.get("verdict"))
            for ev in gate.get("evidences", []):
                if str(ev.get("source", "")).startswith("live-target-probe"):
                    print("LIVE_EVIDENCE", str(ev.get("summary"))[:160])
PY
level="$(field "$OUT/verify.txt" LEVEL)"
waf_verdict="$(field "$OUT/verify.txt" WAF_VERDICT)"
if [[ "$level" == "sandbox_confirmed" ]]; then
  pass "the live replay reached the sandbox_confirmed level"
else
  fail "the live replay did not reach sandbox_confirmed (level ${level:-none})"
fi
if [[ "$waf_verdict" == "blocked" ]] && grep -q '^LIVE_EVIDENCE ' "$OUT/verify.txt"; then
  pass "the WAF gate is backed by runtime evidence"
else
  fail "the WAF gate has no runtime evidence (verdict ${waf_verdict:-none})"
fi

section "7. the closure ranks the remediation across layers"

python3 -m wallfacer.cli close --workspace examples/gogs-lab --store neo4j --chain "$CHAIN_ID" --format json > "$OUT/close.json" 2>&1
python3 - "$OUT/close.json" > "$OUT/close.txt" <<'PY'
import json
import sys

data = json.load(open(sys.argv[1]))
for chain in data.get("chains", []):
    layers = sorted({str(r.get("layer")) for r in chain.get("remediations", [])})
    print("REMEDIATION_LAYERS", ",".join(layers))
PY
remediation_layers="$(field "$OUT/close.txt" REMEDIATION_LAYERS)"
if [[ -n "$remediation_layers" ]]; then
  pass "the closure ranks the remediation across layers ($remediation_layers)"
else
  fail "the closure produced no remediation"
fi

section "8. the platform defects this lab surfaced"

python3 - "$OUT/defects.txt" <<'PY'
import json
import sys
from pathlib import Path

sys.path.insert(0, "src")
from wallfacer.collectors import code_go as cg
from wallfacer.graph.neo4j_store import Neo4jGraphStore

out = open(sys.argv[1], "w")

root = Path("examples/gogs-lab/repos/gogs")
texts = {
    str(path.relative_to(root)): path.read_text(errors="replace")
    for path in sorted(root.rglob("*.go"))
    if not path.name.endswith("_test.go")
}
records = []
for rel, text in texts.items():
    records.extend(cg._extract_go_route_records(text, rel))
distinct = {(r.route.method.lower(), r.route.path) for r in records}
counts = {}
for record in records:
    key = (record.route.method.lower(), record.route.path)
    counts[key] = counts.get(key, 0) + 1
colliding = sorted(key for key, count in counts.items() if count > 1)
print("ROUTE_RECORDS", len(records), file=out)
print("DISTINCT_PATHS", len(distinct), file=out)
print("COLLIDING_PATHS", len(colliding), file=out)
print("COLLISION_SAMPLE", ",".join(f"{m}:{p}" for m, p in colliding[:3]), file=out)

env = {}
for line in Path("examples/gogs-lab/.env.local").read_text().splitlines():
    if "=" in line and not line.startswith("#"):
        key, value = line.split("=", 1)
        env[key] = value
store = Neo4jGraphStore.from_uri(env["NEO4J_URI"], user=env["NEO4J_USER"], password=env["NEO4J_PASSWORD"])
nodes = store.list_nodes("gogs-lab")
endpoints = sorted(n.node_id for n in nodes if n.node_type == "code_endpoint")
print("GRAPH_ENDPOINTS", len(endpoints), file=out)
print("HAS_PREFIXED_MARKDOWN", int("ep:post:/api/v1/markdown" in endpoints), file=out)
print("HAS_BARE_MARKDOWN", int("ep:post:/markdown" in endpoints), file=out)
auth_edges = [e for e in store.list_edges("gogs-lab") if e.relation == "GUARDED_BY_AUTH"]
print("AUTH_EDGES", len(auth_edges), file=out)
baseline = json.loads(Path("examples/gogs-lab/sources/baseline/trivy_target.json").read_text())
print("BASELINE_ARTIFACT", baseline.get("ArtifactName", ""), file=out)
print("BASELINE_CVES", sum(len(r.get("Vulnerabilities") or []) for r in baseline.get("Results", [])), file=out)
out.close()
PY

if [[ "$(field "$OUT/defects.txt" HAS_BARE_MARKDOWN)" == "1" ]]; then
  known "the extracted endpoint of the markdown API lost its /api/v1 group prefix"
else
  pass "the extracted endpoint of the markdown API keeps its group prefix"
fi
if [[ "$(field "$OUT/defects.txt" GRAPH_ENDPOINTS)" -lt "$(field "$OUT/defects.txt" ROUTE_RECORDS)" ]]; then
  known "the endpoint id has no group namespace ($(field "$OUT/defects.txt" ROUTE_RECORDS) route records collapse into $(field "$OUT/defects.txt" GRAPH_ENDPOINTS) endpoint nodes)"
else
  pass "every route record has its own endpoint node ($(field "$OUT/defects.txt" ROUTE_RECORDS) route records -> $(field "$OUT/defects.txt" GRAPH_ENDPOINTS) endpoint nodes)"
fi
if [[ "$(field "$OUT/defects.txt" BASELINE_ARTIFACT)" == /tmp/* ]]; then
  known "the Trivy baseline keeps the temporary export directory as the artifact identity"
else
  pass "the Trivy baseline names the workload as the artifact identity"
fi
if [[ "$(field "$OUT/defects.txt" AUTH_EDGES)" -lt 20 ]]; then
  known "the in-handler sign-in guards of the release are not recognised as auth middleware"
else
  pass "the in-handler sign-in guards of the release are recognised as auth middleware"
fi

printf '\n== summary\n'
printf '  hard failures : %s\n' "$failures"
printf '  known markers : %s\n' "$known_markers"
if [[ "$failures" -gt 0 ]]; then
  printf '  result        : REGRESSION\n'
  exit 1
fi
printf '  result        : OK\n'
