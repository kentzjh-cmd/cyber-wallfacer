# Java Lab (a real enterprise Java application on a Tencent Cloud range node)

This workspace adds the **Java dimension** to the Wallfacer lab. The existing
labs cover a Node.js target (Juice Shop), a Python target (SearXNG) and a Go
target (the `usememos/memos` cloud pilot). This one covers **Java / Spring
Boot** with a real upstream product, on a **second Tencent Cloud range node**,
in the same topology as the "115" pilot:

| Component | Address | Notes |
| --- | --- | --- |
| WAF entry | `https://127.0.0.1:15085` | Nginx + ModSecurity (OWASP CRS 3.3.8), TLS, IP allow-listed |
| Direct target | `http://127.0.0.1:18095` | RuoYi-Vue v3.9.3 on `127.0.0.1:18080` of the range node |
| Internal canary | `http://127.0.0.1:19999` | loopback-only canary of the range node |
| EDR | `https://127.0.0.1:55000` | Wazuh manager, agent `wazuh-agent-007` (range node) |
| EDR runtime alert store | `https://127.0.0.1:9200` | Wazuh Indexer (read-only `_search`) |
| Graph | `bolt://127.0.0.1:7688` | Neo4j 5.26.2 |

The two loopback ports are **SSH forwards** to the range node
(`examples/java-lab/scripts/make-tunnel.sh`); the target itself binds
`127.0.0.1` on the node and is never publicly reachable, so the WAF entry is
the only public path into the application.

## Target

| Property | Value |
| --- | --- |
| Project | [yangzongzhuan/RuoYi-Vue](https://github.com/yangzongzhuan/RuoYi-Vue) `v3.9.3` |
| Stack | Spring Boot 4.1.2, MyBatis, springdoc, Druid console, Quartz, MySQL 8.4, Redis 8 |
| Runtime | native systemd service (`wallfacer-java-ruoyi.service`) on `127.0.0.1:18080` |
| Build | `mvn -DskipTests clean package` in `repos/ruoyi-vue` (JDK 17, Maven 3.9) |
| Login | `POST /login` returns a JWT (`{"code":200,"token":"..."}`) |

## Five-Layer Sources

| Layer | Source | Artifact |
| --- | --- | --- |
| code | `sources/code/semgrep.sarif.json` | Semgrep `p/default` + `p/java` + `p/security-audit` over the target source |
| waf | `sources/waf/crs/` | the ModSecurity configuration and the CRS rule files exported read-only from the running range node |
| host | `sources/baseline/trivy_target.json` | Trivy SCA of the target source tree (Maven dependency CVEs, `lang-pkgs / pom`) |
| cloud | `sources/cloud/perimeter.json` | the perimeter topology of the range node (public WAF entry, loopback target, crown jewels) |
| edr | `sources/edr/wazuh/wazuh-edr.json` | a read-only Wazuh manager snapshot, refreshed with `wallfacer source pull` |

## Reproduction

```bash
# 1) Secrets (plaintext only into .env.local, 0600, never committed)
#    RUOYI_DB_PASSWORD, REDIS_PASSWORD, RUOYI_ADMIN_PASSWORD, RUOYI_DRUID_*,
#    WAZUH_API_PASSWORD, WAZUH_INDEXER_*, NEO4J_*

# 2) Provision the range node (packages, target, database, cache, WAF, agent)
examples/java-lab/scripts/setup-range-node.sh

# 3) Keep the tunnels alive (WAF entry, direct target, EDR reverse channel)
examples/java-lab/scripts/make-tunnel.sh

# 4) Five-layer collection + graph sync + deduction
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace examples/java-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli align   --workspace examples/java-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli deduce  --workspace examples/java-lab --store neo4j

# 5) Live-fire verification against the range and closure
PYTHONPATH=src python3 -m wallfacer.cli verify --workspace examples/java-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli close  --workspace examples/java-lab --store neo4j

# 6) Refresh the committed snapshots
examples/java-lab/scripts/export-waf-snapshot.sh
examples/java-lab/scripts/make-baseline.sh
PYTHONPATH=src python3 -m wallfacer.cli source pull --workspace examples/java-lab --source src-edr
```

The measured result of this lab is archived in
[docs/JAVA_LAB_REPORT.md](../../docs/JAVA_LAB_REPORT.md).

## Secret Handling

- `wallfacer.yaml` only names variables: `${RUOYI_DRUID_USER}`,
  `${RUOYI_ADMIN_PASSWORD}`, ... - never a credential;
- the database and Redis passwords live in the 0600 environment file
  `/opt/wallfacer-java/ruoyi.env` on the range node and are never passed in
  argv;
- `.env.local` is git-ignored (`.gitignore` covers `.env.*`) and holds the
  plaintext values the collector and the sandbox resolve at run time;
- the Wazuh manager and indexer credentials stay in `.env.local` as well; the
  manifest only records the read-only endpoints.

## Directory

```
examples/java-lab/
├── wallfacer.yaml                     # five-layer sources / deployment binding / verification options
├── probes/java-lab.probes.json        # the live probe contract of the range
├── scripts/setup-range-node.sh        # idempotent provisioning of the range node
├── scripts/make-tunnel.sh              # SSH forward / reverse tunnels of the lab
├── scripts/export-waf-snapshot.sh      # read-only WAF snapshot export
├── scripts/make-baseline.sh            # Trivy SCA baseline of the target
├── scripts/canary.py                   # the loopback-only canary service
└── sources/{code,waf,baseline,cloud,edr}/
```
