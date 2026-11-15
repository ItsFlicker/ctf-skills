# Linux Userland Attack Playbook

Use this as the workflow view for a Linux/glibc target. It answers *what to look for* and *which primitive to pursue*; use the linked technique notes for full payloads, version-specific bypasses, and CTF writeups.

## Recon

Enumerate input and privilege boundaries before choosing an exploit path:

- Arguments and environment: `argv`, `getopt()`, `getenv()`, `LD_PRELOAD`, `PATH`.
- Files: attacker-selected `fopen()`/`read()` paths and configuration files such as `/etc/program.conf` or `~/.config/...`.
- Standard input: `read()` and `fgets()` loops.
- Network sockets: `accept()`, `recv()`, and `recvfrom()`.
- IPC: D-Bus, Unix-domain sockets, and shared memory.
- Privilege boundary: SUID/SGID state and whether the process changes UID/EUID.
- Event paths: signal handlers (`SIGUSR*`, `SIGALRM`, ...) and any signal-unsafe code.
- Pseudo-filesystem interfaces: values read from `/proc` or `/sys`.

Record which entry point reaches dangerous allocations, copies, format sinks, dereferences, or privileged operations. A bug that is hard to reach is usually worse than a stronger primitive that is unreachable.

Static signals from ELF metadata, libc build, and protection tooling can rank candidate primitives, but they do not prove exploitability by themselves. When the request asks for exploitability or security impact, read [static-signals.md](static-signals.md) before choosing a route.

### Five-minute target checks (glibc/heap targets)

```bash
strings libc.so.6 | grep 'GNU C Library'          # which allocator generation
readelf -n bin | grep -iE 'ibt|shstk'             # SHSTK => a ret hijack is not the path
objdump -d libc.so.6 | grep -c '# *20a1'          # >0 only while malloc hooks still exist (< 2.34)
grep -E 'bin|heap|libc' /proc/$(pgrep bin)/maps   # is PIE a constant offset from libc?
```

Start the binary through the shipped loader (`./ld-linux-x86-64.so.2 --library-path . ./bin`) and check whether the PIE and libc mappings stay adjacent across runs - in that launch mode their distance is constant, so one leak gives both. With a normal launch they are far apart; measure instead of assuming.

## Leak Selection

Identify the smallest leak that defeats the mitigations actually enabled by the target:

| Secret | Useful sources |
| --- | --- |
| libc | unsorted/small/large-bin `fd`/`bk`, stack return paths, writable function pointers, heap/stack residue, FILE structures |
| heap | tcache/fastbin/largebin metadata, stack residue, TLS |
| stack | uninitialized stack, saved frames, libc `__environ` |
| canary | uninitialized/overread stack, TLS |
| binary | stack residue and function/data pointers with binary offsets |
| memory map | file-read primitive against `/proc/self/maps` |

Common ways to obtain a leak:

- Read an uninitialized heap or stack allocation.
- Use a format-string bug.
- Turn FILE corruption into an arbitrary read.
- Turn an overflow or arbitrary allocation into an overread.
- Combine a write primitive with an object that later prints or copies from it.

For libc identification, use the database linked from [format-string.md](format-string.md#format-string-basics). For full format-string mechanics, see [format-string.md](format-string.md).

## Control-Flow and Write Targets

Choose the target after checking binary protections, libc version, and the strength of the write primitive:

| Write target | Typical condition |
| --- | --- |
| return address | controllable stack write or overflow |
| binary GOT | Partial RELRO |
| libc GOT | version-dependent; verify against the target libc |
| malloc/free/realloc hooks | glibc < 2.34 |
| FILE vtable | older glibc; modern targets usually require a validated-vtable bypass |
| FILE wide vtable | viable on modern glibc |
| binary function pointer / `fini_array` | binary-specific writable target |
| `l_addr` plus a function pointer | binary-specific base/pointer combination |

Payload selection:

- **ROP** when gadget addresses and stack control are available.
- **SROP** when a sigreturn trigger can replace many gadget requirements.
- **One gadget** when its register/stack constraints can be met.
- **`system("/bin/sh")`** when `/bin/sh` can be placed in `rdi` and stack alignment is preserved.

Version-specific modern-libc chains: [nobodyisnobody/docs](https://github.com/nobodyisnobody/docs/tree/main/code.execution.on.last.libc) and [n132/Libc-GOT-Hijacking](https://github.com/n132/Libc-GOT-Hijacking).

## Route To A Technique

| Situation | Canonical deep dive |
| --- | --- |
| Input reaches `printf`/`sprintf`/`syslog` as a format | [format-string.md](format-string.md) |
| Corruption reaches `_IO_FILE`, especially on Full RELRO | [heap-fsop.md](heap-fsop.md) |
| Bug is tcache/fastbin/unsorted/largebin or allocator metadata | [heap-techniques.md](heap-techniques.md) |
| Need stack pivot, ret2libc, syscall ROP, or shellcode | [rop-and-shellcode.md](rop-and-shellcode.md) |
| Need SROP, modern ROP, vDSO, or seccomp evasion | [rop-advanced.md](rop-advanced.md) |
| Need exact stack/canary behavior or partial overflows | [overflow-basics.md](overflow-basics.md) |

## Lab Loop: `/proc` Harness, One Cheat at a Time

For allocator targets, build a lab that speaks the real protocol *and* can read/write `/proc/<pid>/mem` - "gdb, but scriptable".

1. Satisfy every precondition except one through `/proc` and get the chain to fire.
2. Remove one cheat and re-run. The cheat you had to put back is the next primitive to build.
3. Keep the table `precondition | satisfied by | cheat?` - that table is the exploit plan.
4. A primitive only counts once the **read** and the **write** direction are both verified; the read path usually leaks libc or the stack for free.

Debugging: `run --library-path . ./bin < /tmp/in > /tmp/out` (redirect to files - `run < ...` drops `--args`). Breakpoints on exported symbols work against a stripped libc, so trust the runtime observation over the C source.

## Payload Checklist

- **Stack pivot:** use controlled `rbp` plus `leave`, or `mov rsp, <reg>`; pivot to input, BSS, heap, or residual stack only after proving read/write/execute expectations.
- **ROP:** preserve 16-byte stack alignment; use `ret` as padding, `setcontext` for broad register control, and existing vtable/function pointers when useful.
- **Shellcode:** prefer existing RWX when present; otherwise `mprotect`/`mmap` through ROP. For filters, consider null-free, alphanumeric, staged, self-modifying, and carefully encoded ModR/M forms.
- **Partial overwrite:** overwrite only trailing bytes when the nearby code/data differs by known low bits; account for brute-force probability.
- **Seccomp:** enumerate allowed syscalls, look for equivalent calls, and use ORW when execution is blocked. See [advanced.md](advanced.md#seccomp-advanced-techniques).
- **TLS:** corruption can expose the canary, tcache state, stack guard, or destructor pointers; see the allocator notes in [heap-techniques.md](heap-techniques.md#heap-exploitation).
- **Environment variables:** check whether they alter libc/application behavior, disable or shape caching behavior, fill payloads, or make layout predictable.
- **Blind brute force:** use distinguishable crash/hang/output timing when no direct oracle exists; budget attempts before choosing another primitive.

## patchelf Rewrites the Binary, Measure the File You Ship

Challenges that ship their own `ld-linux` often patch the target with `patchelf --set-interpreter` or `--set-rpath`. That rewrites the program headers, so the ELF you were given is not necessarily the ELF that runs.

Measured on a plain `gcc -O0` build, swapping `/lib64/ld-linux-x86-64.so.2` (27 bytes) for `/app/glibc/ld-linux-x86-64.so.2` (32 bytes):

| | before | after |
|---|---|---|
| file size | 15872 | 19968 |
| PT_LOAD count | 4 | 5 |
| non-PIE segments | `400000 R, 401000 R+E, 402000 R, 403df8 RW` | plus `3ff000 RW` (0x1000) |
| PIE segments | `0 R, 1000 R+E, 2000 R, 3dd0 RW` | plus `5000 RW` (0x420) |
| dynamic | none | `DT_RUNPATH=/app/glibc` |

What it means for you:

- Original vaddrs do not move: symbol offsets, GOT and `.bss` stay valid.
- The process maps one extra **writable** page below the image (non-PIE) or after it (PIE). A local `vmmap` that disagrees with the remote is usually this, and that page is a free writable target at a known relative offset.
- Protection semantics (RELRO/PIE/NX) do not change, even though `readelf -l` and `checksec` output does.

```bash
readelf -lW chall | grep LOAD        # count and flags: 5 LOADs means it was patched
readelf -p .interp chall             # which loader does it ask for
```

To run it locally with the shipped libc without patching your copy:

```bash
./ld-linux-x86-64.so.2 --library-path . ./chall   # ignores PT_INTERP, file stays identical
```

**Key insight:** anything that edits an ELF (patchelf, upx) changes the file; re-derive offsets from the edited file, and treat a vmmap difference as evidence rather than as a broken challenge.
When it grows, measured on one `gcc -O0 -no-pie` build (15784 bytes, 4 LOADs):

| operation | size | LOADs |
|---|---|---|
| `--set-interpreter /ld.so` (shorter) | 15784 | 4 |
| `--set-interpreter /lib64/ld-linux-x86-64.so.3` (same length) | 15784 | 4 |
| `--set-interpreter /app/glibc/ld-linux-x86-64.so.2` (longer) | 19968 | 5 |
| `--set-rpath /app/glibc` only | 19880 | 5 |

So patchelf edits in place only when the new interpreter fits and the dynamic section stays put; adding an rpath counts as a rewrite. Either way, re-derive offsets from the file you have.
## UPX Moves the Code, and the Distance to libc Is Constant

A packed binary does not run from its own load address. The UPX stub `mmap`s a fresh region after `ld.so` has already mapped libc, decompresses the image there, and jumps into it. Measured on a PIE build (upx 3.96, glibc 2.36), 20 runs each:

| quantity | plain PIE | UPX-packed |
|---|---|---|
| `&main` | `0x55…` (PIE base + offset) | `0x7f…`, in the mmap region next to libc |
| `libc - code` | 20 distinct values | **1 distinct value** (`-0x1ccbb9` on this image) |
| `heap - code` | 20 distinct | 20 distinct (`[heap]` stays in `0x55…`) |

What to do with that:

- **One code pointer is a libc leak.** Any `%p` of a function, any stack dump with a return address into the binary, any partial overwrite that prints an address — subtract the constant and you have libc. This is often the cheapest way into a packed challenge that looks PIE-hardened.
- **Measure the constant on the challenge itself.** It depends on the image size, the libc and the stub, so it is not portable between challenges: run the target ~20 times, print one code pointer and one libc pointer, and take the difference.
- **The heap is not part of the relation.** `[heap]` is still placed after the packed file's own mapping and its distance to code or libc is randomized, so a heap leak is still worth taking.
- **`upx -d` gives you the original bytes, not the runtime layout.** Offsets come from the unpacked image, but its load address is the stub's `mmap`, never a PIE base — do not add `elf.address` to a leak.

To confirm the mapping by hand:

```bash
upx -l chall            # lists the packed sections and the stub version
upx -d -o chall.un chall
readelf -lW chall.un    # the layout you analyse, not the one you run
```

**Key insight:** packing is not only an analysis obstacle. It relocates the code next to libc with a fixed offset, which converts a useless-looking code leak into a libc leak — and that is worth checking before you spend an hour on a heap leak.
## Protocol Framing Bugs (MQTT, protobuf, custom TLV)

A service that speaks a real protocol is still a pwn target, and the bug is usually in the framing, not in the payload. Implementing enough of the protocol to reach the parser is the actual work; payload fuzzing never gets there because the framing has to be valid first.

### MQTT: remaining length is a varint you can lie about

CONNECT and PUBLISH start with a fixed header byte, then a **remaining length** encoded as up to four base-128 bytes (7 bits per byte, high bit = continuation). Two bugs are common:

- the shim decodes remaining length and copies that many bytes into a fixed stack buffer without checking it first;
- the varint is split across TCP segments, so the parser acts on a partial length and reuses the state.

```python
from pwn import *
p = remote(host, 1883)
# fixed header 0x30 (PUBLISH, QoS 0) + four-byte varint length, then a huge body
p.send(bytes([0x30]) + bytes([0xff, 0xff, 0xff, 0x7f]) + b"A" * 0x400)
```

Before blaming the target, prove your bytes are a valid packet: `mosquitto_pub -d -h host -p 1883 -t x -m y` prints the debug trace of a real one, and `mosquitto_sub -d` shows what a broker expects back.

### protobuf: the declared length arrives before the bytes

Wire format is `key = (field << 3) | wire_type`; wire type 2 is length-delimited and the length is a varint. Places that break:

- a decoder that reads the varint, copies optimistically, and checks afterwards;
- no recursion limit on nested messages (real implementations cap at 100; hand-rolled ones do not);
- the length compared as `int32` and then used as `size_t` for `memcpy`, so a negative value wraps.

```python
from pwn import *
# field 1, wire type 2, length = 0x7fffffff as a five-byte varint
msg = b"\x0a" + b"\xff\xff\xff\xff\x07"
p = remote(host, 1337)
p.send(p32(len(msg)) + msg)   # only if the service frames messages with a 4-byte length
```

No `.proto` in the package? `protoc --decode_raw < blob` decodes from the wire format alone; write a packet with `protoc --encode` once you have guessed the schema.

### Custom TLV: one trusted length

Look for a `length` read from the header and used in `memcpy`/`read` before any bound check, and for a recursive parser that re-enters on a nested type with no depth limit. If the package ships a framing diagram, read it twice: the overflow is usually the field *after* the one a fuzzer explores.

**Key insight:** implementing the protocol *is* the exploit. Budget the framing parser first (a few dozen lines with pwntools), confirm your bytes with the official tool, and only then attack the vulnerable field.