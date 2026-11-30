# Cyber Wallfacer（面壁者）架构设计初步构想

## 1. 问题定义：为什么需要“甲方全知视角”的 Agent？

传统安全运营与自动化渗透存在两个割裂的极端：
1. **红队/黑盒视角（信息不对称）**：像无头苍蝇一样对外盲测，大量 Token 消耗在路径猜测和盲打 WAF 上，既无法感知后端代码逻辑与内网云拓扑，也容易对业务产生破坏。
2. **传统扫描器拼接（上下文割裂）**：SAST 报一堆代码缺陷、主机扫描报一堆 CVE、云安全报一堆配置风险、WAF 记一堆拦截日志——彼此不知道对方存在，导致大量误报（实际已被安全组或 WAF 阻断）和漏报（多个低危/中危跨层串联成高危击穿）。

**Cyber Wallfacer（面壁者）** 利用甲方“全局透明”的信息优势，将问题反转：
> **不再盲目寻找漏洞，而是基于统一安全图谱，从“潜在缺陷 / 核心资产”反向推导每一道防御控制（代码鉴权 $\rightarrow$ WAF 规则 $\rightarrow$ 网络安全组 $\rightarrow$ IAM 边界）是否真正有效，并在隔离沙箱中验证断点与闭环。**

---

## 2. 总体架构（5 大核心层）

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                    1. 只读全知采集层 (collectors/)                       │
│  [Code/SAST/Routes]   [Host/Container/CVE]   [Cloud/IaC/IAM]  [WAF/GW]  │
└──────────────┬──────────────────┬──────────────────┬──────────────┬─────┘
               └──────────────────┴────────┬─────────┴──────────────┘
                                           ▼
┌─────────────────────────────────────────────────────────────────────────┐
│             2. 统一安全图谱与跨层实体对齐 (graph/)                       │
│   Code Endpoint ↔ Workload/Pod ↔ Cloud Instance/LB ↔ WAF Policy ↔ IAM   │
└──────────────────────────────────┬──────────────────────────────────────┘
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│          3. 破壁人：反向攻击链推导与剪枝引擎 (deduction/)                │
│  Sink / CVE ◄── Auth Gate ◄── WAF Rule Gate ◄── Network Gate ◄── Entry  │
│                                                  └─► Blast Radius (IAM) │
└──────────────┬───────────────────────────────────────┬──────────────────┘
               │ (候选未阻断缝隙)                        │ (已确认阻断)
               ▼                                       ▼
┌─────────────────────────────────┐      ┌────────────────────────────────┐
│   4. 隔离验证沙箱 (sandbox/)     │      │     直接降噪归档（附阻断证据）    │
│  挂载同款 WAF/代码做最小 PoC 验证  │      └────────────────────────────────┘
└──────────────┬──────────────────┘
               │ (确认可穿透)
               ▼
┌─────────────────────────────────────────────────────────────────────────┐
│               5. 最小代价闭环与回归验证 (closure/)                       │
│   对比修复成本：Code Fix PR / WAF 虚拟补丁 / SG·IAM 收敛 ─► 回归验证断链  │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 3. 核心模块设计细节

### 3.1 跨层实体对齐与安全图谱 (`graph/`)
跨层攻击链分析最大的工程难点是**实体对齐（Entity Resolution）**：代码仓库里的 `/api/v1/orders`，如何准确对应到线上的某个容器、EC2/ECS、ALB 监听器以及挂在前面的 WAF 规则组？

* **对齐锚点优先级（从确定性到启发式）**：
  1. **IaC / GitOps 元数据**：Terraform State、Helm Values、K8s Ingress / Gateway API YAML。
  2. **CI/CD 构建元数据**：镜像 Digest、Git Commit SHA、部署流水线产物映射。
  3. **云标签与运行时遥测**：Cloud Tags（`service` / `env` / `repo`）、OpenTelemetry Trace 服务拓扑。
* **核心图谱模型（见 [`src/wallfacer/models.py`](../src/wallfacer/models.py)）**：
  * **节点（`SecurityNode`）**：`CODE_ENDPOINT`、`CODE_SINK`、`HOST`、`CONTAINER`、`CLOUD_RESOURCE`、`IAM_ROLE`、`WAF_POLICY`、`WAF_RULE`、`VULNERABILITY`、`CROWN_JEWEL`。
  * **边（`SecurityEdge`）**：`EXPOSES`、`CALLS`、`DEPLOYED_ON`、`PROTECTED_BY`、`ALLOWS_TRAFFIC`、`ASSUMES_ROLE`、`CAN_ACCESS`。

### 3.2 WAF 规则解析与反向推导 (`collectors/` + `deduction/` + `sandbox/`)
WAF 联动不能只看“事后拦截日志”，而要回答**“给定代码 Sink 所需的利用原语，现有 WAF 规则在上线前/当前状态下到底拦不拦得住？”**。

* **两段式混合验证（Hybrid Verification）**：
  1. **静态规则语义解析**：把 ModSecurity / Coraza `SecRule`、Nginx 规则或云 WAF JSON 策略解析为结构化约束（作用路径 Scope、匹配字段如 `ARGS`/`BODY`/`HEADERS`、解码链 `t:urlDecodeUni` 等、动作 `deny/log/pass`）。
  2. **大模型推理缩小范围 + 沙箱实测防幻觉**：LLM 根据代码 Sink 构造最小利用特征集合（例如 SQLi 的引号/注释/关键字、SSRF 的协议与内网 IP 编码变形），先做规则覆盖初筛；对疑似存在**解析器差异**（如 HTTP 参数污染、JSON Unicode 转义、分块编码）或**规则未覆盖路径**的候选链，在本地隔离的同款 WAF 沙箱（如 Coraza/ModSecurity 容器）中进行确定性发包验证。

### 3.3 反向攻击链推导与剪枝 (`deduction/`)
不同于红队从 Entry 向下穷举，Wallbreaker 从**高危节点（Code Sink / 高危 CVE / Crown Jewel）**出发反向检查控制门（`ControlGate`）：

1. **Code Gate（应用层可达性与鉴权）**：该 Sink 是否存在外部路由入口？路由前是否强制经过有效鉴权/权限校验中间件？
2. **WAF Gate（边界规则约束）**：对应域名与 Path 的 WAF 策略是否处于拦截模式（而非仅观察模式）？是否覆盖当前利用原语？
3. **Network / Cloud Gate（暴露面边界）**：ALB/Ingress/安全组/防火墙是否允许来自公网或不可信 VPC 网段的流量到达该 Workload？
4. **Identity / Blast Radius（影响半径评估）**：一旦突破上述防线，Workload 绑定的 IAM Role、K8s ServiceAccount、挂载密钥或内网数据库直连权限能触及哪些核心资产？

### 3.4 最小代价闭环 (`closure/`)
对于确认未被完整阻断的风险链，不局限于给出“修改业务代码”这一种方案，而是评估各控制点的**修复成本与生效速度**：
* **即时止血**：生成精确针对特定 Path/参数的 WAF 虚拟补丁，或收敛安全组 / IAM 最小权限的 Terraform Patch。
* **根因消除**：生成精准的代码修复建议 / Patch（基于全局上下文避免破坏业务）。
* **闭环回归（Proof of Closure）**：当任意一个控制点变更合入后，针对同一条攻击链重跑推导与沙箱验证，确认 `chain_status == BROKEN` 后自动关闭风险。

---

## 4. 演进路线图 (Roadmap)

### Phase 1 — MVP：代码 + WAF 规则反向验证闭环（最小可验证切入点）
* 实现核心图谱数据模型与本地图存储抽象。
* 接入轻量代码路由/漏洞输入（如 Semgrep SARIF + Web 路由提取）。
* 实现开源 WAF（Coraza / ModSecurity `SecRule`）静态解析器 + 本地 Docker 沙箱重放验证。
* 输出结构化攻击链报告（已阻断 vs. 可穿透 + 证据链）。

### Phase 2 — 云与主机上下文扩展
* 接入主机 CVE/端口暴露面扫描（如 Trivy / Nmap JSON）。
* 接入云配置与 IAM 关系采集（Terraform State / AWS·Aliyun·GCP Read-Only / K8s Ingress）。
* 打通跨层实体对齐引擎与 IAM 爆炸半径计算。

### Phase 3 — 自动化闭环与企业级治理
* 接入 Git PR / Terraform Patch / WAF 规则下发提案与回归验证闭环。
* Open Core 分层：核心引擎、标准连接器与图谱协议保持 Apache-2.0 开源；多租户管控台、企业级商业云 WAF 适配器及合规审计看板作为扩展能力预留空间。
