### A1

答案：通常写入 long long 最大值，glibc 实现会饱和截断而非回绕。因为转换逻辑在遇到溢出标志后停止解析并保留当前值，不向内存缓冲区直接写入溢出位模式，符合类型安全定义。 置信度：高

### A2

答案：+/- 是合法符号字符，`a` 非法。+ 被消耗且后续调用需跳过它；`a` 未消耗有效数字但指针位置可能变化。本质区别在于转换状态机是否识别了前缀及其对输入流的推进程度。 置信度：中

### A3

答案：x 成功读取，y z 保持原值或 UB（未转换）。失败通常不移动输入流位置。`%s` 停在空白字符；`%d` 跳过前导空白但转换停止于非法字符，且 `%d` 会跳过符号位处理。 置信度：高

### B1

答案：libc 中 `__do_global_dtors_aux` 或 `__stack_chk_fail` 路径含间接跳转（如 jmp [rbx]）。SHSTK 追踪返回地址栈（Shadow Stack），该 gadget 依赖寄存器直接寻址 JMP，不依赖 CPU 栈回退，故影子栈无法监控其目标验证。 置信度：中

### B2

答案：对目标地址执行了初始化或标记（如 `__stack_chk_fail` 的入口）。IBT 要求所有间接跳转的目标代码页具有 ENDB 标志且指向正确的指令边界执行保护点，若目标位于非 IBT 页面则非法。 置信度：低

### B3

答案：进程需禁用 CET（SHSTK/IBT）或在 libc 中构造绕过条件；线程状态需允许重入破坏检查；调用包装函数 `__libc_start_main` 未开启保护位，且内核全局参数允许该行为。 置信度：中

### C1

答案：尾部字节通常为 `call qword ptr [rbp-8]` 或 `call __cxa_atexit` 变体，解码为通过寄存器传递参数给破坏辅助函数。两个操作数固定源于其调用约定（ABI）规定的栈帧布局及动态链接器注册机制要求。 置信度：中

### C2

答案：crt1.o 静态初始化代码由 GCC 标准库头文件直接生成，只要链接了 glibc 或系统动态链接器，此函数即存在。它与 PIE/优化无关，仅与 CRT 启动阶段处理全局对象生命周期有关，故二进制必存。 置信度：高

### C3

答案：利用 `read` 读取内存数据到局部数组，拼接成字符串格式地址；不能走 ret2csu 的 call 半边是因为该路径依赖固定栈帧参数顺序及返回逻辑，仅靠 `read` 无法构造完整调用链且易被 ASLR 阻碍。 置信度：中

### D1

答案：+0x68 落在 vtable 虚表槽位（如 C++ 多态数组）。能过校验是因为该位置对应合法方法指针偏移，且某些版本 libc 的 vtable 校验不检查具体函数内容，只验证结构完整性及地址范围。 置信度：低

### D2

答案：原语是 `__underflow` 或相关输入缓冲器下溢处理例程。三个参数来自文件流结构体内部偏移（如 `_IO_read_ptr`, `_IO_write_pos` 等字段），通过伪造 vtable 指向恶意函数触发特定破坏操作。 置信度：中

### E1

答案：calloc 改用 tcache 导致小内存块不再经过 unsorted bin，旧的大区 poisoning 攻击失效；未合并的 chunk 布局变化，unsorted bin free 攻击逻辑需要修改（如利用 unmerged largebin）。 置信度：高

### E2

答案：1. malloc/free 合并逻辑增强；2. tcache 分配顺序变化；3. 某些 arena 分裂条件收紧。核心是优化了缓存合并以减小碎片，导致旧式 unlink/gain 链攻击失败率增加。 置信度：中

### E3

答案：会进入 largebin 的特定链表（unmerged list）。由 chunk 大小及当前内存池状态决定（2.41+ sysmalloc 有特定 tcache/arena 分配逻辑，且释放旧 top 可能直接归零或合并至系统列表）。 置信度：低

### E4

答案：0 字节 calloc 通常返回 NULL 或不进入 unsorted bin，但某些版本允许其触发内部结构初始化，利用该 chunk 作为标记存在但未释放的空位，使其在特定调用中不被立即清理。 置信度：中

### E5

答案：五个前提中的“检查 Poison Bin"会被破坏。Poison 后 malloc 触发分配逻辑会重新校验 magic number，若未正确维护 poison 状态则导致 UB 或成功绕过 check。 置信度：高

### F1

答案：v6.0+ 引入 GFP_ACCOUNT 隔离；v5.9 有显著 commit 修改 slab cache tagging。版本间经历从“全局共享”到“独立 tag 隔离”再到“更细粒度缓存分配”的变化，以区分内核对象来源。 置信度：中

### F2

答案：msg_msg/pipe_buffer 因内核对象标签或特定 allocator 不可用。替代：kernel stack（需触发 UAF）、inode 结构体或 vmap 页映射数据（slab cache 暴露），利用这些对象绕过回收机制。 置信度：低

### F3

答案：pg_vec 是 Page Vector，用于存储页状态信息，大小为 4KB+ (Page Order)。USMA 入口因其直接管理内存元数据（如 LRU 列表），且分配器可直接访问其结构地址，便于触发特定 UAF。 置信度：中

### G1

答案：USMA：Spray -> Leak -> ROP/Payload vs Page Table UAF 后者针对页表项重占，USMA 针对用户态对象管理。三步分别是利用 slab cache、触发 UAF、读写内核空间。 置信度：高

### G2

答案：EntryBleed 泄露指令缓存（L1i）中的指针或地址信息。TCG (Translucent Core) 是 CPU 模拟，无微码/推测执行硬件漏洞，故无法触发 Side-channel 泄露数据，需真实 CPU 环境支持。 置信度：高

### G3

答案：rcx 在 ret2hbp 中通常保存关键寄存器值（如原 RIP）或地址大小。单位由汇编指令决定（如 64-bit 模式为字节/位），需配合具体 gadget 检查，通常为偏移量计算参数。 置信度：低

### H1

答案：漏洞点在于 `copy_from_user` 参数校验缺失，允许非法用户态数据覆盖内核内存。磁盘取证看不到是因为该操作仅在内核虚拟内存页发生，不写入持久化存储设备。 置信度：中

### H2

答案：利用直接内存映射或特定硬件辅助指令绕过地址随机化；无需 ROP/CFI 因目标可直接指向代码段（如 JIT/injection），攻击路径独立于标准控制流保护机制。 置信度：高

### H3

答案：Overlayfs 允许容器通过挂载选项遍历宿主机文件系统，利用它可绕过名称空间限制，将宿主机进程或文件挂载到容器内实现逃逸，增加 L1/L2 访问权限。 置信度：高

### I1

答案：Checksec 仅看编译时配置，远程需验证 `/proc/self/auxv` (DWARF debug info/ELF flags) 或尝试注入 CET 相关指令触发异常，或利用 SGX/MEASUREMENT 寄存器状态判断。 置信度：中

### I2

答案：装失败：syscalls blocked by kernel error return (-EACCES); 永久放行：filter 规则配置为无条件允许（no syscalls block or allowlist). Confirmation via `/proc/[pid]/status` (Blocked) 或 `cat /proc/sys/kernel/seccomp`. 置信度：高

### J1

答案：Botcake filler 数量由 libc 堆版本及 chunk 大小决定。数量不对会导致 heap 偏移计算错误，使后续的 vtable/vfree/overwrite 攻击点失效（如 House of Small）或触发越界检查。 置信度：中

### J2

答案：可行路径是利用 `.dynamic` 中的 `__dso_handle` 或 `dl_runtime_resolve` hook。条件：Need writable GOT/PLT, PIE enabled for dynamic linker version，且需特定 libc 版本支持该绕过逻辑。 置信度：中

### J3

答案：l_addr 需大于等于当前程序基址，且与 `dlpi_elfhdr` 对应偏移关系保持一致（确保解析出的 libc_base 正确）。若过低会导致解析错误或覆盖其他映射段数据。 置信度：高

END