# ctf-skills

[Agent Skills](https://agentskills.io) for solving CTF challenges — web exploitation, binary pwn, crypto, reverse engineering, forensics, OSINT, and more. Works with any tool that supports the Agent Skills spec, including [Claude Code](https://docs.anthropic.com/en/docs/claude-code).

## Installation

```bash
npx skills add ljagiello/ctf-skills
```

## Environment Setup

Two setup strategies depending on your workflow:

### Pre-install (recommended before competitions)

Use the central installer entrypoint:

```bash
bash scripts/install_ctf_tools.sh all
```

Run a narrower mode when you only want one tool group:

```bash
bash scripts/install_ctf_tools.sh python
bash scripts/install_ctf_tools.sh pat
bash scripts/install_ctf_tools.sh apt
bash scripts/install_ctf_tools.sh brew
bash scripts/install_ctf_tools.sh gems
bash scripts/install_ctf_tools.sh go
bash scripts/install_ctf_tools.sh manual
```

Preview what would be installed (skips already-present packages):

```bash
bash scripts/install_ctf_tools.sh --dry-run all
```

Verify what's already installed:

```bash
bash scripts/install_ctf_tools.sh --verify
```

Use `--force` to reinstall everything regardless of what's already present. Install logs are saved to `~/.ctf-tools/`.

The full package lists now live in [scripts/install_ctf_tools.sh](scripts/install_ctf_tools.sh).

> [!TIP]
> The `pat` mode shallow-clones [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) into `~/.ctf-tools/PayloadsAllTheThings` and links it at `ctf-web/payloads/PayloadsAllTheThings`. Bulk payloads stay out of git; technique files reference `ctf-web/pat-reference.md` with a few exemplar payloads inline.

### On-demand (during challenges)

Each skill's `SKILL.md` has a **Prerequisites** section listing only the tools needed for that category. Install as you go when the agent encounters a missing tool.

## Skills

| Skill | Files | Description |
|-------|-------|-------------|
| **ctf-ai-ml** | 3 | Model weight perturbation negation, adversarial examples (FGSM, PGD, C&W), foolbox L1BasicIterativeAttack Keras evasion, hand-rolled Keras FGSM via K.gradients, prompt injection, LLM jailbreaking, model extraction, membership inference, neural network collision, LoRA adapter exploitation, gradient descent inversion, data poisoning, backdoor detection, token smuggling, context window manipulation |
| **ctf-web** | 23 | SQLi (blind boolean/time/error generators, second-order, WAF bypasses, EXIF metadata injection, keyword fragmentation bypass, MySQL column truncation, DNS record injection, ORDER BY CASE WHERE bypass, QR code input injection, double-keyword filter bypass), Burp Intruder parity via `python-requests.md` (sync, 30-worker `ThreadPoolExecutor`, 100-concurrency `httpx` async, generator streaming feeds, `async_fuzz.py` CLI fuzzer), PayloadsAllTheThings on-demand index (`pat-reference.md`), XSS (AngularJS sandbox escapes, DOM clobbering, CSP bypasses), SSTI (Jinja2, Twig, Go template FuncMap), SSRF (DNS rebinding, cloud metadata), XXE, file upload polyglots, deserialization (Java ysoserial, Python pickle, PHP), JWT (key confusion, dynamic length RSA parameters), OAuth/OIDC, prototype pollution, session tokens from a recoverable PRNG (MT19937 / `java.util.Random` / `time()` seed) |
| **ctf-pwn** | 24 | Buffer overflow, ROP chains, ret2csu, ret2vdso, vsyscall ROP PIE bypass, bad char XOR bypass, magic gadget from `__do_global_dtors_aux` (`add dword [rbp-0x3d], ebx`) with one-read string synthesis, 5 runnable `pwntools==4.15.0` template scripts in `ctf-pwn/scripts/` with `yield` payload generators (ret2libc, SROP, shellcraft asm, format string write-size suites, seccomp ORW), heap exploitation (unlink, House of Force/Lore/Spirit/Einherjar/Orange/Botcake, House of Apple 2 + setcontext SUID variant, House of Some wide-vtable FSOP, largebin attack, allocator ordering rules, glibc 2.38-2.43 dead/alive matrix including the 2.43 fastbin removal and 16-slot tcache), ret2dlresolve (Full RELRO via a direct `_dl_runtime_resolve` call, plus the no-leak forged `link_map` path), kernel exploitation (object catalogue with `kmalloc-cg` isolation, ret2usr/kROP, modprobe_path, userfaultfd, cross-cache and PTE overlap, ret2hbp on the fixed `cpu_entry_area`, EntryBleed prefetch KASLR, USMA text mapping vs kCFI, the 2026 page-cache LPEs with offline PoCs in `ctf-pwn/pocs/`), format string, SROP with UTF-8 constraints, sandbox escape (fake/broken seccomp filters, `PR_SET_DUMPABLE` supervisors), Linux userland attack playbook + static-signals reference |
| **ctf-pwn-writeups** | 45 | 43 pwnable.tw writeups, glibc 2.23-2.29 era (fastbin dup onto `__malloc_hook`, pre-2.29 tcache double-free, House of Orange/Spirit/Lore/Force, unsorted-bin `bk` writes, early FSOP): per-challenge protections, root-cause defect, exploitation paths and remote libc offsets |
| **ctf-crypto** | 19 | RSA (small e, common modulus, Wiener, Boneh-Durfee $d<N^{0.292}$, partial-$d$ exposure, Hastad broadcast, Hastad broadcast with linear padding Coppersmith, Coppersmith structured primes, Franklin-Reiter related message attack e=3, Manger, Manger OAEP timing, Williams $p+1$ + ECM chain, LSB binary search oracle, Fermat/consecutive primes, multi-prime, restricted-digit primes, p=q bypass, cube root CRT, phi multiple factoring, weak keygen base representation, gcd(e,phi)>1 exponent reduction, CRT fault attack, homomorphic decryption oracle bypass, small prime CRT decomposition, Montgomery timing, Bleichenbacher low-exponent forgery, e=1 bypass), AES (ECB byte-at-a-time, CBC bitflip + padding oracle, GCM nonce reuse forbidden attack, ChaCha20-Poly1305 nonce reuse, key-committing partitioning oracle), ECC (small subgroup, invalid curve 5 variants, Smart $p$-adic lift, MOV pairing, twist attacks, SIDH Castryck-Decru warning, CSIDH volcano walk, ECDSA nonce reuse, Ed25519 torsion), classic DH (trivial `g`, Pohlig-Hellman, Lim-Lee confinement), Lattices/PQC (fpylll Howgrave-Graham lattice, NTRU negacyclic basis, GGH CVP embedding, Mersenne AJPS small roots, BDD predicate, ML-KEM/Kyber flattening), PRNG/stream (PCG XSH-RR, xoroshiro/xoshiro, BBS parity, Henon/Arnold chaos, Spritz/VMPC/RC4A, Trivium cube attack) |
| **ctf-reverse** | 22 | Binary analysis, custom VMs (+ VM bytecode lifting to LLVM IR), WASM, RISC-V, Rust serde, Python bytecode, Unicorn CPU emulation guide (`unicorn-emulation.md`: hooks, mixed-mode 64→32 `retf` with XMM state preservation, MMIO peripherals, Keystone trace inversion), Go (GoReSym), Android APK/DEX/JNI, anti-debug, anti-VM, control flow flattening deobfuscation, radare2 scripting with r2ghidra decompilation, ESIL single-function emulation, and batch-mode byte patching (`radare2-r2pipe.md`), r2frida live-process instrumentation, MBA simplification with msynth, MCP server integration for agent-driven RE (`tools-mcp.md`) |
| **ctf-forensics** | 14 | Disk/memory forensics (GIMP raw memory dump visual inspection, Kyoto Cabinet hash DB forensics), RAID 5 XOR recovery, APFS snapshot recovery, Windows KAPE triage, Windows/Linux forensics, steganography (Arnold's Cat Map descrambling, MJPEG extra bytes after FFD9, high-res SSTV custom FM demodulation, EXIF zlib + triangular numbers LSB, PDF xref generation number covert channel, PDF incremental-update revision recovery, malicious PDF JavaScript/OpenAction/embedded-file triage, C2PA/JUMBF + hidden APPn segments, pixel-wise ECB deduplication image recovery), network captures, tcpdump, TLS/SSL keylog decryption, RDP session decryption via PKCS12 key extraction, USB HID drawing, USB HID keyboard capture decoding (+ arrow key navigation tracking), USB MIDI Launchpad traffic reconstruction, UART decode, serial UART data decoding from WAV audio, side-channel power analysi… |
| **ctf-osint** | 4 | Social media, geolocation, Google Lens cropped region search, reflected/mirrored text reading, Street View panorama matching, What3Words micro-landmark matching, Google Plus Codes, Baidu reverse image search, Overpass Turbo spatial queries, username enumeration, username metadata mining (postal codes), Strava fitness route OSINT, Google Maps photo verification, DNS recon, archive research, Google dorking (TBS image filters), Telegram bots, FEC filings, WHOIS investigation, music-themed landmark geolocation with key encoding, Shodan SSH fingerprint deanonymization, gaming platform OSINT (WoW/Steam/Minecraft character lookup), fake service banner detection via nmap fingerprinting, git commit author email mining for credential pivot, .DS_S… |
| **ctf-malware** | 4 | Obfuscated scripts, C2 traffic, custom crypto protocols, .NET malware, PyInstaller unpacking, PE analysis, sandbox evasion, anti-analysis (VM detection, timing evasion, API hashing, process injection), dynamic analysis (strace/ltrace, network monitoring, memory extraction), YARA rules, shellcode analysis, memory forensics (Volatility malfind, process injection), Poison Ivy RAT Camellia decryption, DarkComet RAT forensics (keylogger log recovery, registry persistence), Cobalt Strike beacon analysis (Malleable C2 detection, dissect.cobaltstrike config extraction), trojanized plugin custom alphabet C2 decoding, ARP spoof + TCP RST injection to capture IRC C2 credentials |
| **ctf-misc** | 13 | Pyjails (audit-hook trampolines across 4 families, Filter'd length-limit trampolines, full NFKC compatibility decomposition, modern filter trios, func_globals module chain, restricted charset number gen, class attribute persistence, name mangling + func_code.co_consts + __doc__ attribute access, f-string config injection via stored eval), bash jails (`BASH_ENV` vectors), encodings (two-pass `try_xor` + bytes-preserving `auto_decode`, base64→xor→zlib chains, QR polyglots, Brainfuck dual-interpreter equality jails, DTMF, Gray code, RTF custom tag extraction, SMS PDU decoding, RFC4042 UTF-9, Trojan Source BiDi reordering, pixel color binary encoding, TOPKEK binary encoding, MaxiCode 2D barcode decoding, DTMF audio + multi-tap T9 phone keypad, music note interval steganography), audio steganography (`audio.md`: Morse extraction with channel auto-detection, spectrogram, SSTV), RF/SDR, DNS exploitation (+ round-robin A record enumeration), Unicode stego, floating-point tricks, game theory, commitment schemes, WASM, K8s, custom assembly sandbox escape, Lua sandbox escape (function name injection, table indexing bypass), Ruby sandbox escape via TracePoint.trace, cookie check… |
| **ctf-similar-search** | 0 | Searches for similar CTF challenge writeups via the Tavily API (search + content extraction) to find reference solutions when stuck or identifying a challenge type |
| **solve-challenge** | 0 | Orchestrator skill — analyzes challenge and delegates to category skills |
| **ctf-writeup** | 0 | Generates standardized submission-style writeups with metadata, solution steps, code, and lessons learned |

## Changes in this fork

This repository tracks [ljagiello/ctf-skills](https://github.com/ljagiello/ctf-skills) and keeps the
additions below on top of it, merging upstream regularly. Everything not listed here is upstream
content, unchanged. Install from this fork if you want the pwn additions:

```bash
npx skills add ItsFlicker/ctf-skills
```

### Structure

- **`ctf-pwn-writeups` is its own skill.** The 43 pwnable.tw writeups (glibc 2.23-2.29 era) moved out
  of `ctf-pwn/`, so a modern target no longer loads ~12k lines of hook-era exploits it cannot use.
- **The kernel material is a series rather than one file:** `kernel.md` (flow) ->
  `kernel-objects.md` (spray/leak/hijack catalogue) -> `kernel-techniques.md` (kROP, races,
  cross-cache, ret2hbp) -> `kernel-bypass.md` (KASLR/KPTI/CET/CFI) -> `kernel-usma.md` ->
  `kernel-cves.md` plus `pocs/`.
- **`glibc-versions.md`** is new: 2.38-2.43 allocator changes and a dead/alive matrix per technique.

### Techniques added

| Area | Addition |
|---|---|
| Heap | House of Some (wide-vtable bypass through a legitimate `_IO_file_jumps` slot) with SomeofHouse, House of Botcake with the 2.43 filler-count caveat, allocator ordering rules (largebin insertion preconditions, `calloc`'s smallbin fast path), House of Orange bin destination by chunk size |
| glibc | 2.41 `calloc` joins tcache, 2.43 fastbin removal + 16-slot tcache + mmap chunk accounting; hardening notes for 2.42 |
| ret2dlresolve | Full RELRO variant (call `_dl_runtime_resolve` directly once `ld.so` is leaked) and the no-leak path that forges a whole `link_map` with `l_addr = RVA(target) - RVA(known)` |
| No return address | pthread cancellation takeover through `_Unwind_ForcedUnwind`'s indirect `jmp`, and the CET shadow-stack signal-frame bypass |
| Gadgets | `add dword [rbp-0x3d], ebx` from `__do_global_dtors_aux`, verified across stock binaries; string synthesis with ret2csu when only one `read` is available |
| Kernel | USMA (map a kernel text page into userspace and patch a branch, which beats kCFI without ROP), ret2hbp on the fixed `cpu_entry_area` with the `rcx` unit caveat, EntryBleed prefetch KASLR, object catalogue with the `GFP_KERNEL_ACCOUNT` / `kmalloc-cg` history, cross-cache and PTE-overlap primitives |
| Kernel CVEs | The 2026 page-cache-write LPE family (Copy Fail, Dirty Frag, Fragnesia, PinTheft, DirtyClone, pedit COW), Januscape and the September quartet, each with offline PoC notes in `ctf-pwn/pocs/` for targets where only an AI API and the challenge platform are reachable |
| Sandbox | Fake and broken seccomp filters (install returns `EINVAL`, unreachable `RET KILL`), `PR_SET_DUMPABLE` against seccomp user-notification supervisors |
| Protection checks | `checksec`'s SHSTK/IBT is a `GNU_PROPERTY` request, not enforcement, with three ways to verify at runtime |
| Misc | scanf conversion quirks (sign skip, truncation, saturation) used to step over a canary, UPX/patchelf layout effects on the distance to libc, protocol framing bugs (MQTT, protobuf, TLV), session tokens from a recoverable PRNG |

### Style

- Technique files lead with **when to use** and the failure mode rather than with a tutorial;
  anything a model already writes unprompted was cut, and `SKILL.md` is a short index of one-line
  pointers plus a pattern-trigger table.
- Version-dependent claims read as "assume X, verify with command Y" instead of as facts, because
  glibc changed behaviour in 2.41, 2.42 and 2.43.
- Offsets and commit hashes quoted in the files were reproduced locally; where that was not
  possible the text says so.

## Probes: how the pwn additions were measured

`probes/` keeps the blind papers used to decide what this fork's pwn documentation
should contain: three generations (28 / 31 / 30 questions), 19 runs across 14 models
from different vendors, the raw answers verbatim, and the rubric each answer was scored against.

The criterion is not "does the model know X" but **"does it state X wrong with high
confidence"**. Anything a model answers correctly is documentation it does not need;
anything it fails or fabricates is the part that has to stay, and it has to be written
as a command with an expected output rather than as a statement of fact.

Each generation is `handout.md` (what the model sees) + `key.md` (rubric, not
shipped with the paper) + `results.md` (scores, error clusters, and the documentation
changes the numbers caused) + `answers/` (raw transcripts).

The papers are not skills: there is no `SKILL.md` in this directory, so
`npx skills add` does not install them.

## Usage

Skills are loaded automatically based on context. You can also invoke the orchestrator directly:

```text
/solve-challenge <challenge description or URL>
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and contribution guidelines.

## Sponsors

ctf-skills is maintained in my spare time. If it saves your team hours during a competition or a
security assessment, you can [sponsor the project on GitHub](https://github.com/sponsors/ljagiello).

- **$5/month** keeps the lights on and lists you in the thanks below.
- **$25/month** adds your name and a link below.
- **$100/month** puts your logo below.
- **$1,500/month: featured sponsor.** A dedicated section near the top of this README with your
  name, logo, a short description and a link, labelled "Sponsored". You draft the text, I approve
  it. Three-month minimum, paid in advance; month to month or quarterly after that. Bank transfer
  or GitHub Sponsors, invoice on request.

Because ctf-skills serves a security-focused audience, I review every sponsor before accepting:
expect questions about how your product handles access, credentials and data retention. API
credits or discount codes for users are welcome in addition to a sponsorship, not instead of one.

No sponsor yet. Be the first.

## License

MIT

Created by [Lukasz Jagiello](https://lukasz.jagiello.org). Write-up: [lukasz.jagiello.org/projects/ctf-skills](https://lukasz.jagiello.org/projects/ctf-skills).
