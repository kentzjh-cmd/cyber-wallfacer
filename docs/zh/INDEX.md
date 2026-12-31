# 中文文档镜像

本目录保存 **Cyber Wallfacer 文档集的中文版**，与英文文档集 **并行维护**。

**本仓库文档集以英文为主语言。** 规范版本位于仓库根目录与 [docs/](../)；
本目录是与之 **1:1 对应的中文镜像**，不是历史快照。

## 本镜像的性质

- **与英文文档 1:1 对应**：本目录的每个文件翻译其对应的英文文档，章节、表格、代码块与列表结构保持一致。
- **与英文文档同步更新**：英文文档变更时，本目录中的对应文件 **在同一 PR 内一并更新**。
- **以英文为准**：两版出现分歧时，**英文文档是权威**，中文译文才是需要修正的一方。
- **保留中文阅读路径**，并使译文可与原文逐条比对。

## 目录结构

每个镜像文件与所对应英文文档的路径保持一致（镜像会拍平 `docs/` 这一层）：

| 镜像路径 | 对应英文文档 |
| --- | --- |
| [README.md](./README.md) | [README.md](../../README.md) |
| [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) | [CODE_OF_CONDUCT.md](../../CODE_OF_CONDUCT.md) |
| [ARCHITECTURE.md](./ARCHITECTURE.md) | [ARCHITECTURE.md](../ARCHITECTURE.md) |
| [PRD.md](./PRD.md) | [PRD.md](../PRD.md) |
| [TASKS.md](./TASKS.md) | [TASKS.md](../TASKS.md) |
| [ITERATION_PLAN.md](./ITERATION_PLAN.md) | [ITERATION_PLAN.md](../ITERATION_PLAN.md) |
| [INPUT_SPEC.md](./INPUT_SPEC.md) | [INPUT_SPEC.md](../INPUT_SPEC.md) |
| [BENCHMARK.md](./BENCHMARK.md) | [BENCHMARK.md](../BENCHMARK.md) |
| [DELIVERED_MILESTONES.md](./DELIVERED_MILESTONES.md) | [DELIVERED_MILESTONES.md](../DELIVERED_MILESTONES.md) |
| [E2E_LIVE_LLM_VALIDATION.md](./E2E_LIVE_LLM_VALIDATION.md) | [E2E_LIVE_LLM_VALIDATION.md](../E2E_LIVE_LLM_VALIDATION.md) |
| [SANDBOX_PLAN.md](./SANDBOX_PLAN.md) | [SANDBOX_PLAN.md](../SANDBOX_PLAN.md) |
| [TECHDEBT.md](./TECHDEBT.md) | [TECHDEBT.md](../TECHDEBT.md) |
| [RETROSPECTIVE.md](./RETROSPECTIVE.md) | [RETROSPECTIVE.md](../RETROSPECTIVE.md) |
| [LAB_ENV_REPRODUCTION.md](./LAB_ENV_REPRODUCTION.md) | [LAB_ENV_REPRODUCTION.md](../LAB_ENV_REPRODUCTION.md) |
| [SEARXNG_LAB_REPORT.md](./SEARXNG_LAB_REPORT.md) | [SEARXNG_LAB_REPORT.md](../SEARXNG_LAB_REPORT.md) |
| [JAVA_LAB_REPORT.md](./JAVA_LAB_REPORT.md) | [JAVA_LAB_REPORT.md](../JAVA_LAB_REPORT.md) |
| [AGY_RANGE_E2E_REPORT.md](./AGY_RANGE_E2E_REPORT.md) | [AGY_RANGE_E2E_REPORT.md](../AGY_RANGE_E2E_REPORT.md) |
| [MEMOS_CLOUD_PILOT_REPORT.md](./MEMOS_CLOUD_PILOT_REPORT.md) | [MEMOS_CLOUD_PILOT_REPORT.md](../MEMOS_CLOUD_PILOT_REPORT.md) |
| [N7_LIVEFIRE_REPORT.md](./N7_LIVEFIRE_REPORT.md) | [N7_LIVEFIRE_REPORT.md](../N7_LIVEFIRE_REPORT.md) |
| [GOGS_LAB_REPORT.md](./GOGS_LAB_REPORT.md) | [GOGS_LAB_REPORT.md](../GOGS_LAB_REPORT.md) |
| [TABLETOP_SIMULATION.md](./TABLETOP_SIMULATION.md) | [TABLETOP_SIMULATION.md](../TABLETOP_SIMULATION.md) |
| [TENCENT_RANGE_REGRESSION_REPORT.md](./TENCENT_RANGE_REGRESSION_REPORT.md) | [TENCENT_RANGE_REGRESSION_REPORT.md](../TENCENT_RANGE_REGRESSION_REPORT.md) |
| [dev/README.md](./dev/README.md) | [README.md](../../dev/README.md) |
| [BLIND_LAB_REPORT.md](./BLIND_LAB_REPORT.md) | [BLIND_LAB_REPORT.md](../BLIND_LAB_REPORT.md) |
| [DOLIBARR_LAB_REPORT.md](./DOLIBARR_LAB_REPORT.md) | [DOLIBARR_LAB_REPORT.md](../DOLIBARR_LAB_REPORT.md) |
| [FRESH_LAB_AND_COMPONENT_SWAP_REPORT.md](./FRESH_LAB_AND_COMPONENT_SWAP_REPORT.md) | [FRESH_LAB_AND_COMPONENT_SWAP_REPORT.md](../FRESH_LAB_AND_COMPONENT_SWAP_REPORT.md) |
| [examples/java-lab/README.md](./examples/java-lab/README.md) | [README.md](../../examples/java-lab/README.md) |
| [examples/juice-shop-lab/README.md](./examples/juice-shop-lab/README.md) | [README.md](../../examples/juice-shop-lab/README.md) |

镜像文件内部的相对链接已改写，确保从新位置依然可以解析；
指向其他镜像文档的链接会指向 **中文对应文件**，指向代码与资源的链接则指向真实路径。

以下规范文档刻意保持英文单语（不镜像到 `docs/zh/`）：`AGENTS.md`、`CONTRIBUTING.md`、`SECURITY.md`、`CHANGELOG.md`、[skills/wallfacer/SKILL.md](../../skills/wallfacer/SKILL.md) 与 [skills/wallfacer-collect/SKILL.md](../../skills/wallfacer-collect/SKILL.md)。

## 翻译规范

- **只翻译正文。** 代码块、行内代码、文件路径、标识符、枚举值、命令行参数、环境变量名、
  数值、提交 SHA、Issue / PR 编号、CVE / CWE 编号一律保持原样。
- **结构 1:1 保留。** 标题数量与顺序、表格行列数、代码块数量、列表项数量均与原文一致。
- **实测数值逐字节保留。**
- **状态标记保持原样**（`✅ Done` / `🔜 Next` / `📋 Planned` / `❄️` 等）。

## 强制约束

语言与镜像不变式由 [tests/test_documentation_language.py](../../tests/test_documentation_language.py)
机械校验：

- 规范（英文）文档中不得残留未翻译的中文；
- 每个应当镜像的规范文档，在 `docs/zh/` 下都必须有中文对应文件，且镜像集合中不得出现没有英文来源的文件；
- 每个镜像文件都必须真正包含中文内容，防止镜像被悄然清空或被英文副本顶替；
- 文档集中的每一个相对链接（两种语言）都必须可以解析。

镜像链接的批量改写由 [scripts/mirror_links.py](../../scripts/mirror_links.py) 维护：

```bash
python3 scripts/mirror_links.py --check   # 列出需要改写的镜像
python3 scripts/mirror_links.py --apply   # 就地改写
```
