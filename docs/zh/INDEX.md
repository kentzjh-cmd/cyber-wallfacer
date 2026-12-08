# 中文文档归档（冻结快照）

本目录保存 **Cyber Wallfacer 文档集的中文原版**，作为历史快照保留。

**本仓库文档集以英文为主语言。** 规范版本、持续维护的文档位于仓库根目录与
[docs/](../)；本归档 **不是** 第二个需要同步维护的翻译目标。

## 本归档的性质

- 英文翻译完成之前中文文档的冻结快照。
- 保留中文阅读路径，并使翻译过程可与原文逐条比对。
- **不再更新。** 英文文档发生变化时，本目录中的对应文件保持原样；不要求任何 PR
  维持两者同步。

## 目录结构

每个归档文件与所对应英文文档的路径保持一致：

| 归档路径 | 对应英文文档 |
| --- | --- |
| [README.md](./README.md) | [README.md](../../README.md) |
| [ARCHITECTURE.md](./ARCHITECTURE.md) | [ARCHITECTURE.md](../ARCHITECTURE.md) |
| [PRD.md](./PRD.md) | [PRD.md](../PRD.md) |
| [TASKS.md](./TASKS.md) | [TASKS.md](../TASKS.md) |
| [ITERATION_PLAN.md](./ITERATION_PLAN.md) | [ITERATION_PLAN.md](../ITERATION_PLAN.md) |
| [INPUT_SPEC.md](./INPUT_SPEC.md) | [INPUT_SPEC.md](../INPUT_SPEC.md) |
| [SANDBOX_PLAN.md](./SANDBOX_PLAN.md) | [SANDBOX_PLAN.md](../SANDBOX_PLAN.md) |
| [RETROSPECTIVE.md](./RETROSPECTIVE.md) | [RETROSPECTIVE.md](../RETROSPECTIVE.md) |
| [LAB_ENV_REPRODUCTION.md](./LAB_ENV_REPRODUCTION.md) | [LAB_ENV_REPRODUCTION.md](../LAB_ENV_REPRODUCTION.md) |
| [SEARXNG_LAB_REPORT.md](./SEARXNG_LAB_REPORT.md) | [SEARXNG_LAB_REPORT.md](../SEARXNG_LAB_REPORT.md) |
| [TABLETOP_SIMULATION.md](./TABLETOP_SIMULATION.md) | [TABLETOP_SIMULATION.md](../TABLETOP_SIMULATION.md) |
| [dev/README.md](./dev/README.md) | [dev/README.md](../../dev/README.md) |
| [examples/juice-shop-lab/README.md](./examples/juice-shop-lab/README.md) | [examples/juice-shop-lab/README.md](../../examples/juice-shop-lab/README.md) |
| [examples/searxng-lab/README.md](./examples/searxng-lab/README.md) | [examples/searxng-lab/README.md](../../examples/searxng-lab/README.md) |

归档文件内部的相对链接已改写，确保从新位置依然可以解析。

## 强制约束

语言不变式由 [tests/test_documentation_language.py](../../tests/test_documentation_language.py)
机械校验：

- 规范文档中不得残留未翻译的中文；
- 本归档中的每个文件必须仍然包含中文内容，防止归档被悄然清空；
- 文档集中的每一个相对链接都必须可以解析。
