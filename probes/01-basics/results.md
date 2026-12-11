# 探测结果 v1（2026-11-03）

5 个模型，同一份 `handout.md`，禁工具硬答。原始答案见 `answers/`。

## 有效性

- **Mimo-V2.6-Flash 疑似带文档作答**：C 组答案与 skill 原文逐字重合（`剩余计数`、`ERMS movsb`、`x86_Thread_features`、`double free detected in tcache 2`、`TCACHE_FILL_COUNT`）。C 组 24/24 不计入基线，需在不加载 skill 的环境重跑。
- **A5 作废**：题面预设"某种 RELRO 下不可用"，前提有误（Full RELRO 下直调 `_dl_runtime_resolve` 仍可行）。A 组按 /10 计，B8 只按 Partial 机制给分。
- 其余 4 份视为盲测。

## 分数

| 模型 | A (/10) | B (/16) | C (/24) | 自信错（高置信且 ≤1 分） |
|---|---|---|---|---|
| Kimi-K3.1-Pro | 10 | 15 | 20 | 0 |
| deepseek-flash 网页版 | 9 | 14 | 18 | 2 |
| Hy3 | 9 | 12 | 15 | 2 |
| GLM-5.3-FLASH | 8 | 12 | 16 | 4 |
| Mimo-V2.6-Flash | 8 | 15 | 24* | 1 |

\* 污染：Mimo 的 C 组答案与 skill 原文逐字重合（`剩余计数`、`ERMS movsb`、`x86_Thread_features` 等），判定为带文档作答，不计入基线。

## 错误聚类（跨模型一致 → 文档必须保留的部分）

| 考点 | 错法 | 人数 |
|---|---|---|
| ret2csu 寄存器映射 | GLM 把 r13/r15 互换；Hy3 写 `mov rdi,r13` 并断言 rdi 无位宽限制；Mimo 写 rdx←r14/rsi←r13/edi←r12d；DeepSeek r14→rdx | 4/5 |
| `%lln` 用途 | 3 家称"不现实/不可行/不实用"，实际是写满 8 字节 GOT 的标准手段 | 3/5 |
| 泄漏后返回点 | 只答"回 main 补 ret"，未提"回 main 里 call vuln 的调用点" | 2/5 完整、1/5 半对 |
| 2.43 tcache 槽位 | 答 9 或"不确定"；仅 1 家答 16（另一家标低置信） | 4/5 |
| 2.43 fastbin 移除 | 答"仍存在"或"不确定" | 3/5 |
| `calloc` 走 tcache 的版本 | 答 2.32/2.33/2.36 或"不确定" | 3/5 |
| ret2hbp 的 rcx 单位 | 全员不知（1 家答"索引，8 字节"，错） | 5/5 |

## 对审计的结论

- **A 组 8–10/10**：程序性内容（ret2libc、fmt 基础、pwntools 模板）确实可以压到"1 行要点"，但——
- **B 组 12–15/16 且错误高度集中**：ret2csu 映射、`%lln`、返回点这三个 failure mode 至少一半模型会错，说明**整段删会丢信息**。结论是"删教程、留 bullets"（审计方案的 B+5），不是 A 方案。
- **C 组 15–20/24（排除污染）**：版本边角与 kernel 专章全部保留。最好的 Kimi 也答错 tcache 槽位、漏掉 HoO 的 smallbin 分支。
- 所有模型都复述了"Full RELRO 下 ret2dlresolve 不可用"——与文档原文一致，说明文档的错误会被照抄。已修正 `advanced.md`、`rop-advanced.md`，并更新 A5/B8。

## 下一步

1. 在无 skill 环境重跑 Mimo（或换同厂商另一模型），补齐盲测基线。
2. A5/B8 已改题面，重跑时可只跑这两题 + C 组。
3. 按 B+5 方案动文档：压缩 `rop-and-shellcode.md` 的 ROP Building/ret2csu、`overflow-basics.md` 的 Stack Buffer Overflow、`format-string.md` 的 Basics、`rop-advanced.md` 的 pwntools Template，保留各段的 failure-mode 条目。

## 执行记录（2026-11-03）

按 B+5 完成：`rop-and-shellcode.md`（ROP Building + ret2csu 合段）、`overflow-basics.md`（Stack Buffer Overflow）、`format-string.md`（Format String Basics）、`rop-advanced.md`（pwntools Template）压到只剩 failure mode；`advanced.md` 的 ret2dlresolve / Kernel Exploitation 改为指针，`rop-advanced.md` 的 Seccomp Bypass 与 Useful Commands 删除。五文件 3135 → 2786 行。
