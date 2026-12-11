## A scanf 与输入解析

### A1

答案：在 64 位 glibc 上，若 `x` 为 `int`，正向超范围通常写入 `-1`，负向为 `0`。因为先经 `strtol` 饱和到 `LONG_MAX/MIN`，再截成 `int`，不是对原输入取模。若 `x` 是 `long long`，则 `%d` 类型不匹配，行为未定义。

置信度：高

### A2

答案：`+`/`-` 是整数的合法前缀，会被消耗，但缺少数字导致转换失败；后续调用能越过它。`a` 无法作为整数前缀，通常留在输入流中，后续 `%d` 会反复失败。

置信度：高

### A3

答案：第一个变量成功赋值，第二、第三个保持原值，返回 `1`。`%s` 跳过前导空白，读到空白停止；`%d` 跳过前导空白，解析符号及数字，到不属于整数的字符停止，单独符号会失败。

置信度：高

## B 没有返回地址时的控制流

### B1

答案：glibc 的 `__longjmp` 恢复上下文后，通过 `jmp *%rdx` 跳转到保存的 RIP。SHSTK 主要校验返回指令的返回地址，普通间接 `jmp` 不会进行这种校验。

置信度：高

### B2

答案：在启用指针混淆的 x86-64 glibc 中，目标 RIP 要先经过 `PTR_DEMANGLE`，通常是循环右移再与线程 TLS 中的 pointer guard 异或。若用户态 IBT 确实启用，间接跳转目标一般必须以 `ENDBR64` 开始。

置信度：高

### B3

答案：需要有效的同线程 `jmp_buf` 和对应的上下文保存/恢复路径。若通过 pthread 退出或取消触发，还依赖 glibc 线程入口设置的展开包装、取消状态及相关标志；具体哪组标志必需不确定。

置信度：低

## C `__do_global_dtors_aux` 里的 magic gadget

### C1

答案：典型尾部字节为 `01 5d c3`，从写入完成标志的立即数 `01` 进入，会解码为 `add dword ptr [rbp-0x3d], ebx`，随后可能接 NOP、RET。`5d` 固定编码寄存器与基址，`c3` 被解释为位移 `-0x3d`。

置信度：高

### C2

答案：它通常来自 GCC 链接的 CRT 启动对象，而非用户代码，因此不受用户函数优化级别直接影响；PIE 主要改变地址，CET 通常增加入口指令。但“每个 GCC 二进制都有相同字节”并非严格成立，仍取决于 CRT、架构和链接方式。

置信度：高

### C3

答案：用一次 `read` 放入完整 ROP 链，再利用该 gadget 反复向可写区域做 32 位加法，逐段构造字符串和地址。ret2csu 的 call 半边要求 `rbx` 为索引、`rbp` 为循环边界，与这里自由控制写入值及目标地址的要求冲突。

置信度：中

## D House of Some

### D1

答案：`_IO_file_jumps - 0x48 + 0x68 = _IO_file_jumps + 0x20`，对应 `_IO_new_file_underflow`。主 FILE vtable 可以保持合法；相关路径对 `_wide_vtable` 没有实施同等范围校验，因此能通过。

置信度：高

### D2

答案：获得类似 `read(fd, buf, size)` 的写入原语。`fd` 来自 `_fileno`，`buf` 来自 `_IO_buf_base`，`size` 为 `_IO_buf_end - _IO_buf_base`。还必须满足可读标志、缓冲区状态等检查。

置信度：高

## E 2.38–2.43 与分配器顺序

### E1

答案：`calloc` 也可能优先取出 tcache chunk，并清零返回内存。过去依赖“calloc 绕过 tcache”来取得 unsorted/largebin chunk、制造泄漏或保持堆布局的利用会失效，部分伪造内容还可能被清零。

置信度：高

### E2

答案：不确定。无法仅凭记忆准确列出 glibc 2.43 的三个特定 headline 变化，不把其他版本的改动混入其中。

置信度：低

### E3

答案：不一定直接进入 unsorted bin。`sysmalloc` 回收旧 top 后，需考虑 chunk 大小、tcache 可容纳范围和对应 bin 是否已满；满足 tcache 条件时可能先进入 tcache，否则按普通释放、合并及分箱规则处理。

置信度：中

### E4

答案：零字节 `calloc` 仍可能实际申请最小大小 chunk。若没有命中 tcache，会触发 `_int_malloc` 扫描 unsorted bin；较大的目标 chunk 不适合该请求，会被整理进正常 bin，从而跨过这次分配而未被返回。

置信度：高

### E5

答案：可能破坏“待插入的较小 victim 仍在 unsorted，且原 largebin 节点及链表关系未改变”这一前提。额外的 `malloc` 会提前整理或取走 chunk，导致预期的首次插入分支不再成立。具体五项前提不确定。

置信度：低

## F 内核对象目录

### F1

答案：不确定。记得 `__GFP_ACCOUNT` 与普通 kmalloc 缓存的隔离策略曾调整，但无法可靠给出完整变更次数、内核版本及对应 commit 哈希。

置信度：低

### F2

答案：`msg_msg`、`pipe_buffer` 常使用带 `__GFP_ACCOUNT` 的分配路径，与普通 `GFP_KERNEL` 对象不一定共享 slab。候选替代包括 `seq_operations`、`poll_list`、AF_PACKET 的 `pg_vec`；实际须核对内核版本、尺寸与分配标志。

置信度：中

### F3

答案：`pg_vec` 是 AF_PACKET ring 使用的 `struct pgv` 数组，单项通常只有一个 `buffer` 指针，x86-64 下为 8 字节。由 `setsockopt(PACKET_RX_RING)` 等路径分配。其指针随后参与 `mmap` 页映射，因而成为 USMA 的入口。

置信度：高

## G USMA、EntryBleed、ret2hbp

### G1

答案：按 AF_PACKET 路径理解：①利用 slab UAF/写原语控制 `pg_vec`；②将其中的页指针替换为目标内核页地址；③借 packet ring 的 `mmap` 建立用户态映射并读写。它映射已有页，不要求释放物理页后重占为页表。

置信度：中

### G2

答案：EntryBleed 主要泄漏内核代码映射位置，从而推断 KASLR slide。它依赖真实 CPU 微架构行为及可测的时序差异；纯 QEMU TCG 不忠实模拟这些缓存和侧信道特征，通常无法直接复现。

置信度：高

### G3

答案：不确定。无法可靠确认 ret2hbp 这一具体技术中 `rcx` 的语义，以及其计量单位应如何确定。

置信度：低

## H 2026 内核 LPE

### H1

答案：不确定。无法仅凭记忆核实 CVE-2026-31431 的具体漏洞函数与原语。若其效果仅修改内存中的文件页缓存，未落盘的改动可能绕过只检查磁盘内容的取证；但不能据此断言该 CVE 的实际机制。

置信度：低

### H2

答案：若这一族利用的是数据型原语，例如文件内容或页缓存篡改，就不需要劫持内核控制流，因此可以不依赖内核代码基址、ROP 链或 CFI 合法跳转目标。具体是否完全无需地址信息仍取决于漏洞。

置信度：中

### H3

答案：overlayfs 可能通过 lower/upper 层、copy-up 与共享底层文件页缓存之间的关系，为容器内访问和宿主文件效果建立联系。但该漏洞具体如何利用这些关系实现逃逸，我不确定。

置信度：低

## I 保护判断与沙箱

### I1

答案：不能。`checksec` 主要反映 ELF 属性，不证明运行时启用。可用三种方式验证：① `arch_prctl(ARCH_SHSTK_STATUS)`；② 查看 `/proc/PID/status` 的线程特性；③ 动态测试不匹配的 `ret` 或非 `ENDBR64` 间接跳转是否触发控制保护异常。

置信度：高

### I2

答案：安装失败时 `prctl/seccomp` 返回错误，通常 `PR_GET_SECCOMP=0`；安装成功但全放行时返回模式 `2`，却允许所有 syscall。可用 `strace` 查看安装返回值、`/proc/PID/status` 查看 Seccomp 状态，再 dump BPF 规则确认。

置信度：高

## J 堆与链接器

### J1

答案：filler 数量取决于目标 size class 的 tcache 容量、当前占用及释放顺序，默认上限通常是 7，但可由 tunables 改变。数量不足会使目标 chunk 错进 tcache、无法按预期合并；数量过多则可能改变其他 chunk 的分箱和布局。

置信度：高

### J2

答案：Full RELRO 下不能直接依赖普通延迟绑定或改写 GOT。理论上可直接进入动态解析器，配合伪造 `link_map`、重定位和符号表，把写入位置指向可写内存；需要可达的解析器入口、地址信息和适配 glibc 的结构布局。

置信度：中

### J3

答案：`l_addr` 必须与伪造动态表中的相对地址保持一致，例如满足 `l_addr + r_offset = 可写目标地址`，其他经 `D_PTR` 计算的地址也须有效。无泄漏时只能利用已知映射地址或可计算的相对偏移，不能凭空指定未知 libc 基址。

置信度：中

END