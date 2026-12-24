# <img src="docs/icon.png" width="28" height="28" alt="RebirthRoot app icon"> RebirthRoot

In-memory Android root front end built with Shizuku and optional KernelSU-compatible SU-manager handoff.
Release: **v1.2.1** (versionCode 18)

It supports two exploit methods:

- **CVE-2026-143466** — new method (default); **no boot settle or CPU-load gate**.
- **CVE-2026-143204** — old method; requires the **120 s boot-settle and CPU-load gate**.

## Interface

<table>
  <tr>
    <td align="center"><a href="docs/screenshots/home-readiness.webp"><img src="docs/screenshots/home-readiness.webp" width="230" alt="RebirthRoot Home showing Root status, exploit method and guided steps"></a><br><sub><b>Home</b> — guided steps</sub></td>
    <td align="center"><a href="docs/screenshots/exploit-success.jpg"><img src="docs/screenshots/exploit-success.jpg" width="230" alt="RebirthRoot exploit log ending in PWN_SUCCESS"></a><br><sub><b>Exploit</b> — successful run</sub></td>
    <td align="center"><a href="docs/screenshots/rooted-handoff.jpg"><img src="docs/screenshots/rooted-handoff.jpg" width="230" alt="RebirthRoot Home after root, with Root status and the Assign root to a manager step"></a><br><sub><b>Rooted</b> — handoff ready</sub></td>
  </tr>
  <tr>
    <td align="center"><a href="docs/screenshots/kernelsu-next.webp"><img src="docs/screenshots/kernelsu-next.webp" width="230" alt="KernelSU Next manager showing Working LKM mode after handoff"></a><br><sub><b>KernelSU Next</b> — manager active</sub></td>
    <td align="center"><a href="docs/screenshots/root-assigned.jpg"><img src="docs/screenshots/root-assigned.jpg" width="230" alt="RebirthRoot Home showing KernelSU Next is managing the active root session"></a><br><sub><b>Rooted</b> — manager assigned</sub></td>
    <td align="center"><a href="docs/screenshots/root-terminal.jpg"><img src="docs/screenshots/root-terminal.jpg" width="230" alt="RebirthRoot Root terminal with an inline uid-0 shell prompt"></a><br><sub><b>Root terminal</b> — inline prompt</sub></td>
  </tr>
</table>

## What's new in v1.2.1

- **Keep root alive after stopping Shizuku** — after a successful CVE-2026-143466 root, a new note after the steps offers **Move the open trigger sockets to a root-owned holder**. The button duplicates the engine's open trigger-socket file descriptors into a detached uid 0 holder. Stopping Shizuku or turning off USB debugging no longer closes the stale UAF sockets, so it no longer panics the phone. The holder lasts until reboot.
- **Verified** by killing the original engine and by turning USB debugging off (Shizuku died, ADB reconnected) without a reboot. This holder option applies to the new 143466 method only; the old method still needs a reboot to clear stale state.
- Screenshots: [Keep root alive note](docs/screenshots/keep-root-alive.png) · [Root-owned holder active](docs/screenshots/keep-root-alive-active.png).

## What's new in v1.2

- **Two exploit methods, selectable in-app** — CVE-2026-143466 (new, default) needs **no boot settle or CPU-load gate**; CVE-2026-143204 (old) requires the **120 s boot-settle + CPU-load gate**. The readiness/steps UI follows the selected method.
- **PFN-verified CVE-2026-143466 reclaim** — tracefs `mm_page_alloc` PFNs prove that a mapped parent page is owned by the UDS spray before a child is closed. No blind page sweep, and no 120 s wait.
- **Reliable early-boot 143466** — independent socket-based `memstart` calibration plus continuous oracle resprays; 10/10 clean early-boot trials reached `PWN_SUCCESS`.
- **Deterministic cred/slide leak** — forces an `rss_stat` trigger event before the trace leak, fixing quiet-post-boot failures where `kmem_cache_alloc` never became enabled.
- **Root status card at the top** — compact 22sp Rooted / Not rooted text and the Unroot & Reboot button in the same card. Device info sits below the steps under the Info heading with compact fields.
- **Guided steps flow** — Shizuku access, Run the exploit, Assign root to a manager. The 143204 readiness card appears only for that method; completed steps get a green check and the active step is highlighted.
- **Dual bundled engines and durable logging** — the selected method's asset is installed through the Shizuku service; `/data/local/tmp/rebirthroot/last_engine.log` is fsynced line by line.
- **Live root state** — the top card reports root state and offers Unroot & Reboot; rooted state goes straight to the SU-manager handoff.
- **SU-manager handoff** — KernelSU Next, KernelSU, BakaSU, ReSukiSU or another installed manager; the `libksud.so late-load` / `su_compat` flow.
- **Inline Root terminal** — bottom tab with a uid-0 prompt and quick-command strip.
- **Device info in logs** — model, Android/API, kernel, ABI, SELinux, selected method, manager and app version are prepended to the exploit log.
- **Reliability and platform** — up to 8 passes, failed-boot state persists until reboot, a leftover `pwn_stage` blocks another attempt, and minSdk is 30 (Android 11+).

## Supported devices

- Device: Nothing Phone 2 (Pong)
- Android 16 / Nothing OS 4.1, build B4.1-261014-1615
- Kernel: `5.10.252-android12-9-00029-g6315c5776365-ab15925896`
- ABI: arm64-v8a; bootloader locked; no flashing

> **Port this root method using the CVE templates:**
> - [CVE-2026-143466 Android ARM64 template](https://github.com/xplicit-dev/CVE-2026-143466-UAR-Android) — new method with zeroed kernel parameters.
> - [CVE-2026-143204 Android UAR template](https://github.com/xplicit-dev/CVE-2026-143204-UAR-Android) — old method with zeroed kernel parameters and an experimental CMF profile.

## Supported exploit methods

- **CVE-2026-143466 — new method, default, no boot settle or CPU-load gate.** IPv6_ADDRFORM TCP UAF with the safe no-Oops write. A tracefs PFN oracle verifies UDS page ownership before any child socket is closed.
- **CVE-2026-143204 — old method.** Use-After-Rebirth TCP UAF. Requires the 120 s boot-settle and CPU-load gate.

The selector sits immediately after the Root status card. The visible steps and
readiness values are populated from the selected method.

## CVE: CVE-2026-143204 (Use-After-Rebirth TCP UAF)

CVE-2026-143204 is one of the **Use-After-Rebirth (UAR)** bugs in the Linux TCP/IP stack, reported by Hyunwoo Kim (@v4bel) and published on oss-security in December 2026. UAR covers cases where a socket is reused after its role or address family changes while old state remains reachable.

For CVE-2026-143204, the `listen() + shutdown() + connect()` and `connect() + connect(AF_UNSPEC) + listen()` role transitions can leave stale request-child state. The public Ubuntu PoC exploits one consequence of this: a **use-after-free in the out-of-order queue**. Upstream commit `8cc3aef0cb19` records the socket state when it is unhashed and blocks these transitions.

RebirthRoot also supports the separate `CVE-2026-143466` (`IPV6_ADDRFORM`) method; see **Supported exploit methods** above.

- Public research and PoC: https://github.com/V4bel/UAR
- Report: https://www.openwall.com/lists/oss-security/2026/12/09/12
- CVE record: https://www.cve.org/CVERecord?id=CVE-2026-143204

### Android CVE templates

The Android exploit files are also available as standalone porting templates with **zeroed kernel parameters**:

**[xplicit-dev/CVE-2026-143204-UAR-Android](https://github.com/xplicit-dev/CVE-2026-143204-UAR-Android)**

The CVE-2026-143466 template is **ARM64-only**: **[xplicit-dev/CVE-2026-143466-UAR-Android](https://github.com/xplicit-dev/CVE-2026-143466-UAR-Android)**.

They contain the exploit chains, a single `kernel_params.h` of zeroed symbol addresses / structure offsets, porting checklists and technical notes. Use them as the starting points for another kernel build; RebirthRoot's source contains the tested values.

## Exploit summary

The chain is implemented in:

- `exploit/uar_ubuntu_race.c` — CVE-2026-143204 UAR trigger adapted from the public Ubuntu PoC; the original copyright header is retained.
- `exploit/pwn_stage.c` — Android / arm64 / Linux 5.10 port and the Stage A/B escalation chain.
- `exploit/root_payload.c` — uid-0 root shell listener installed by the final stage.
- `native/rebirth_su.c` and `SuManagerSupport.java` — optional SU-manager feature config and handoff.
- `RebirthUserService.java` and `EngineManager.java` — runs the engine through the Shizuku UserService.

1. **UAR trigger.** `exploit/pwn_stage.c` includes the race in `exploit/uar_ubuntu_race.c`. TCP socket role transitions leave a stale request child in the out-of-order queue. A dual-lane race and a classic-BPF socket filter widen the window. On the test device, `net.core.optmem_max` limits the filter to roughly 616 instructions, so the port uses that smaller filter and repeats attempts until the gate conditions (`victim_ooo=1`, `victim_rmem=0`, `victim_backlog=0`) are reached.
2. **Stage A — KASLR and credential leak.** The UAF frees an order-3 `sk_buff` page. Reclaiming it with pipe buffers leaks `anon_pipe_buf_ops` and the KASLR slide. Reclaiming the page with an `io_ring_ctx` then leaks the current process's `sq_creds` pointer at offset `0x398`. The io_uring path is used because the app sandbox blocks io_uring; the Shizuku service runs as uid 2000 with seccomp disabled.
3. **Stage B — capability and SELinux write.** A second race frees an `skbuff_fclone_cache` page. Controlled AF_UNIX messages reclaim it with fake skb, fclone, sock and proto structures. A fake rb-tree calls the CFI-valid destructors `sock_rfree` and `__sock_wfree` to subtract from `cap_effective` (yielding `0xffffffffffffff00`) and clear `selinux_state.enforcing`. The public Ubuntu final stage does not work here because SysV `msg_msg` is unavailable and the `commit_creds` destructor is blocked by CFI.
4. **Root shell.** With `CAP_SYS_PTRACE` and permissive SELinux, the engine ptrace-injects `exploit/root_payload.c` into `ueventd`. The payload listens on `127.0.0.1:14444` and provides uid 0.
5. **App handoff.** After `PWN_SUCCESS`, tapping **Assign root** runs the selected SU manager's `libksud.so late-load` for the current KMI; `native/rebirth_su.c` enables `su_compat`. The Shizuku service then verifies `/system/bin/su` and restores permissive SELinux.

The kernel source used for the offsets is the exact NothingOSS commit in the credits. A reboot clears the in-memory root and the late-loaded manager module.

## Install

1. Download `RebirthRoot.apk` from [Releases](https://github.com/xplicit-dev/RebirthRoot/releases) and install it.
2. Start Shizuku and allow access to RebirthRoot (Step 1).
3. Choose a root method directly under the Root status card (default: **CVE-2026-143466**). 143466 needs no boot wait; 143204 waits for its boot-settle and CPU-load gate to reach **Ready to exploit** (Step 2).
4. Tap **Exploit** (Step 3). If it is not ready yet, the **Exploit anyway** dialog explains the risk. A failed attempt requires a reboot.
5. In **Assign root to a manager** (Step 4), choose the SU manager and tap **Assign root**.
6. Once rooted, open **Root terminal** from the bottom tab to type commands.
7. If you use **CVE-2026-143466** and might stop Shizuku or turn off USB debugging while root is active, tap **Move the open trigger sockets to a root-owned holder** in the **Keep root alive** note after the steps. The holder keeps the stale trigger sockets open (uid 0, detached) until reboot. Without it, shutting down Shizuku can panic the phone.

Shizuku must be running. A reboot clears root. The readiness card is intentionally hidden while a root session is active. The socket holder is a lifetime fix, not a graceful unroot: reboot is still the clean way to clear the root session.

## Build

```sh
./build.sh
```

The exploit source is compiled with the Android NDK via `exploit/build.sh`. The active CVE-2026-143466 engine source is maintained in [xplicit-dev/CVE-2026-143466-UAR-Android](https://github.com/xplicit-dev/CVE-2026-143466-UAR-Android); its Pong build is bundled as `pwn_stage_143466`. `exploit/build.sh` also builds `socket_holder.c`.

## Credits

- [V4bel/UAR](https://github.com/V4bel/UAR) — Hyunwoo Kim (@v4bel), CVE-2026-143204 research and public PoC.
- [NothingOSS kernel source](https://github.com/NothingOSS/android_kernel_msm-5.10_nothing_sm8475/commit/6315c5776365b6948ed1a2531b0e268c00c16be3) — kernel/symbol reference.
- [spike0en/nothing_archive](https://github.com/spike0en/nothing_archive) — boot-image reference.
- [RikkaApps/Shizuku](https://github.com/RikkaApps/Shizuku) — runtime.
- [Baka-SU/BakaSU](https://github.com/Baka-SU/BakaSU) — SU-manager handoff.

## Disclaimer

For learning and research on devices you own. Rooting may void warranty. Use at your own risk.
