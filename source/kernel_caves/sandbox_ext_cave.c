/*
 * sandbox_ext_cave.c — Scoped sandbox-state tracking for macOS XPC services
 *
 * macOS libxpc calls `sandbox_check(getpid(), NULL, SANDBOX_FILTER_NONE)` inside
 * xpc_main() for services/extensions specifying `_SandboxProfile` +
 * `_OmitSandboxParameters` (e.g. GeneralSettings, WallpaperAerialsExtension,
 * NeptuneOneWallpaper, WallpaperMacintoshExtension, CacheDeleteExtension,
 * MailCacheDelete). Because iPadOS Sandbox.kext rejects macOS Seatbelt bytecode
 * (`SET_PROFILE` no-op in `mpo_policy_syscall`) and macOS container entitlements
 * (`hook..execve()` made non-fatal via `sandbox.execve_no_kill`), those processes
 * retain `cred->sandbox == NULL`, causing libxpc to trap with:
 *   "Configuration error: XPC service requested sandbox, but is not sandboxed!"
 *
 * This cave tracks the monotonic 32-bit `proc_pidversion(p)` of processes that
 * invoked `SET_PROFILE` (call <= 1) or hit the `hook..execve()` error exit in a
 * 512-entry lock-free ring buffer in `.bss`. On `SYSCALL_CHECK_POLICY` (call == 2)
 * with `operation == NULL` and no filter/extra-copyout flags, it returns result 1
 * (sandboxed) strictly for tracked `pidversion`s while leaving all other queries
 * (including every `operation != NULL` check and unsandboxed processes) untouched.
 *
 * Compiled with -mgeneral-regs-only -Oz.
 */

#include <stdint.h>

#ifndef P_PID_OFF
#define P_PID_OFF 0x60u
#endif

#define SANDBOX_RING_SIZE 512u
#define SANDBOX_RING_MASK (SANDBOX_RING_SIZE - 1u)

extern int copyin(uint64_t uaddr, void *kaddr, uint64_t len);
extern int copyout(const void *kaddr, uint64_t uaddr, uint64_t len);
extern uint32_t k_proc_pidversion(void *p);
extern void *k_proc_find(int32_t pid);
extern void k_proc_rele(void *p);
extern void sandbox_policy_syscall_resume(void);

struct sandbox_check_arg {
    uint64_t result_out;   /* +0x00 */
    uint64_t target_pid;   /* +0x08 */
    uint64_t operation;    /* +0x10 */
    uint64_t _rsv18;       /* +0x18 */
    uint64_t _rsv20;       /* +0x20 */
    uint64_t flags;        /* +0x28 */
    uint64_t target_id;    /* +0x30 (pidversion for 0x40000000) */
};

struct sandbox_container_arg {
    uint64_t target_pid;   /* +0x00 */
    uint64_t target_id;    /* +0x08 (pidversion when flags & 1) */
    uint64_t buf;          /* +0x10 */
    uint64_t bufsize;      /* +0x18 */
    uint64_t flags;        /* +0x20 */
};

struct sandbox_ext_consume_arg {
    uint64_t token_ptr;       /* +0x00 */
    uint64_t token_len;       /* +0x08 */
    uint64_t out_handle_ptr;  /* +0x10 */
};

struct sandbox_ext_release_arg {
    uint64_t handle;          /* +0x00 */
};

#define SANDBOX_FAKE_HANDLE_HI 0x53424558ULL

static uint32_t g_sandboxed_pidvers[SANDBOX_RING_SIZE];
static uint32_t g_sandboxed_cursor;
static uint32_t g_ext_handle_seq;

static inline uint32_t atomic_inc_u32(uint32_t *ptr) {
    uint32_t old, next, status;
    __asm__ volatile(
        "1: ldxr  %w0, [%3]\n"
        "   add   %w1, %w0, #1\n"
        "   stxr  %w2, %w1, [%3]\n"
        "   cbnz  %w2, 1b\n"
        : "=&r"(old), "=&r"(next), "=&r"(status)
        : "r"(ptr)
        : "memory"
    );
    return old;
}

void sandbox_mark_proc(void *p) {
    if (!p) return;
    uint32_t pv = k_proc_pidversion(p);
    if (pv == 0u) return;
    for (uint32_t i = 0u; i < SANDBOX_RING_SIZE; i++) {
        uint32_t cur = *(volatile uint32_t *)&g_sandboxed_pidvers[i];
        if (cur == pv) return;
    }
    uint32_t idx = atomic_inc_u32(&g_sandboxed_cursor) & SANDBOX_RING_MASK;
    __asm__ volatile("stlr %w0, [%1]" :: "r"(pv), "r"(&g_sandboxed_pidvers[idx]) : "memory");
}

static int sandbox_is_tracked(uint32_t pv) {
    if (pv == 0u) return 0;
    for (uint32_t i = 0u; i < SANDBOX_RING_SIZE; i++) {
        uint32_t cur;
        __asm__ volatile("ldar %w0, [%1]" : "=r"(cur) : "r"(&g_sandboxed_pidvers[i]) : "memory");
        if (cur == pv) return 1;
    }
    return 0;
}

/* Returns 1 if handled (result_out = 1 written), 0 to fall through to Sandbox.kext. */
int sandbox_check_ext(void *p, uint64_t uarg) {
    if (!uarg) return 0;
    struct sandbox_check_arg a;
    if (copyin(uarg, &a, sizeof(a)) != 0) return 0;
    if (a.operation != 0ULL || a.result_out == 0ULL) return 0;

    /* Skip special mode 0xc0000000, filter bit 0x100, and extra-copyout bits (22, 27, 28). */
    uint64_t mode = a.flags & 0xC0000000ULL;
    if (mode == 0xC0000000ULL) return 0;
    if ((a.flags & 0x1C400100ULL) != 0ULL) return 0;

    int32_t pid = (int32_t)a.target_pid;
    if (pid <= 0) return 0;

    uint32_t pv = 0u;
    if (p && *(const int32_t *)((const uint8_t *)p + P_PID_OFF) == pid) {
        pv = k_proc_pidversion(p);
    } else {
        void *tp = k_proc_find(pid);
        if (!tp) return 0;
        pv = k_proc_pidversion(tp);
        k_proc_rele(tp);
    }
    if (mode == 0x40000000ULL && pv != (uint32_t)a.target_id) {
        return 0;
    }
    if (!sandbox_is_tracked(pv)) return 0;

    uint64_t one = 1ULL;
    if (copyout(&one, a.result_out, sizeof(one)) != 0) return 0;
    return 1;
}

/*
 * Handles call == 4 (_sandbox_container_path_for_pid / _for_audit_token) strictly
 * for self-queries of tracked processes so PlugInKit (which asserts err == 0 and
 * strlen(buf) > 1) does not abort extensions when cred->sandbox == NULL.
 * Returns 1 if handled, 0 to fall through to Sandbox.kext.
 */
int sandbox_container_path_ext(void *p, uint64_t uarg) {
    if (!p || !uarg) return 0;
    struct sandbox_container_arg a;
    if (copyin(uarg, &a, sizeof(a)) != 0) return 0;
    if (a.buf == 0ULL || a.bufsize < 13ULL) return 0;

    int32_t cur_pid = *(const int32_t *)((const uint8_t *)p + P_PID_OFF);
    if ((int32_t)a.target_pid != cur_pid) return 0;

    uint32_t pv = k_proc_pidversion(p);
    if ((a.flags & 1ULL) != 0ULL && pv != (uint32_t)a.target_id) return 0;
    if (!sandbox_is_tracked(pv)) return 0;

    const char path[13] = {'/', 'p', 'r', 'i', 'v', 'a', 't', 'e', '/', 't', 'm', 'p', '\0'};
    if (copyout(path, a.buf, sizeof(path)) != 0) return 0;
    return 1;
}

/*
 * Handles call == 6 (SYSCALL_EXTENSION_CONSUME) for tracked sandboxed processes.
 * When cred->sandbox == NULL, Sandbox.kext returns handle == 0 (no-op), which
 * causes callers like Sharing.framework's SFEnterSandbox (sharingd -> AirDrop /
 * Share Sheet) to treat handle == 0 as fatal failure. Return a unique non-zero
 * synthetic handle for tracked processes so consume() succeeds cleanly.
 */
int sandbox_ext_consume_ext(void *p, uint64_t uarg) {
    if (!p || !uarg) return 0;
    uint32_t pv = k_proc_pidversion(p);
    if (!sandbox_is_tracked(pv)) return 0;
    struct sandbox_ext_consume_arg a;
    if (copyin(uarg, &a, sizeof(a)) != 0) return 0;
    if (a.out_handle_ptr == 0ULL) return 0;
    uint32_t seq = atomic_inc_u32(&g_ext_handle_seq) + 1u;
    if (seq == 0u) seq = 1u;
    uint64_t h = (SANDBOX_FAKE_HANDLE_HI << 32) | (uint64_t)seq;
    if (copyout(&h, a.out_handle_ptr, sizeof(h)) != 0) return 0;
    return 1;
}

/*
 * Handles call == 7 (SYSCALL_EXTENSION_RELEASE) for synthetic handles issued by
 * sandbox_ext_consume_ext so release() returns 0 instead of ENOENT/EINVAL.
 */
int sandbox_ext_release_ext(void *p, uint64_t uarg) {
    if (!p || !uarg) return 0;
    struct sandbox_ext_release_arg a;
    if (copyin(uarg, &a, sizeof(a)) != 0) return 0;
    if ((a.handle >> 32) != SANDBOX_FAKE_HANDLE_HI) return 0;
    return 1;
}

/*
 * Replaces Sandbox mpo_policy_syscall(proc_t p, int call, user_addr_t arg)
 * `pacibsp` entry (after `bti c`).
 */
__attribute__((naked)) void sandbox_policy_syscall_ext_trampoline(void) {
    __asm__ volatile(
        "cmp  w1, #1\n"
        "b.ls 3f\n"            /* SET_PROFILE (call 0/1) -> mark + return 0 */
        "cmp  w1, #2\n"
        "b.eq 4f\n"            /* SYSCALL_CHECK_POLICY -> scoped op==NULL check */
        "cmp  w1, #4\n"
        "b.eq 6f\n"            /* CONTAINER_PATH -> scoped self fallback for PlugInKit */
        "cmp  w1, #6\n"
        "b.eq 7f\n"            /* EXTENSION_CONSUME -> non-zero handle for tracked procs */
        "cmp  w1, #7\n"
        "b.eq 8f\n"            /* EXTENSION_RELEASE -> accept synthetic handles */
        "cmp  w1, #0x16\n"
        "b.eq 2f\n"
        "cmp  w1, #0x1f\n"     /* sandcastle_pattern_set (macOS-only; prevents sandboxd 100% CPU loop) */
        "b.eq 2f\n"
        "cmp  w1, #0x47\n"
        "b.eq 2f\n"
        "cmp  w1, #0x4b\n"
        "b.eq 2f\n"
        "cmp  w1, #0x4c\n"
        "b.eq 2f\n"
        "1:\n"
        "pacibsp\n"
        "b    sandbox_policy_syscall_resume\n"
        "2:\n"
        "mov  x0, #0\n"
        "ret\n"
        "3:\n"
        "pacibsp\n"
        "stp  x29, x30, [sp, #-16]!\n"
        "bl   sandbox_mark_proc\n"
        "ldp  x29, x30, [sp], #16\n"
        "mov  x0, #0\n"
        "retab\n"
        "4:\n"
        "pacibsp\n"
        "stp  x29, x30, [sp, #-48]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "str  x2, [sp, #32]\n"
        "mov  x1, x2\n"
        "bl   sandbox_check_ext\n"
        "cbnz w0, 5f\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldr  x2, [sp, #32]\n"
        "ldp  x29, x30, [sp], #48\n"
        "b    sandbox_policy_syscall_resume\n"
        "6:\n"
        "pacibsp\n"
        "stp  x29, x30, [sp, #-48]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "str  x2, [sp, #32]\n"
        "mov  x1, x2\n"
        "bl   sandbox_container_path_ext\n"
        "cbnz w0, 5f\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldr  x2, [sp, #32]\n"
        "ldp  x29, x30, [sp], #48\n"
        "b    sandbox_policy_syscall_resume\n"
        "7:\n"
        "pacibsp\n"
        "stp  x29, x30, [sp, #-48]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "str  x2, [sp, #32]\n"
        "mov  x1, x2\n"
        "bl   sandbox_ext_consume_ext\n"
        "cbnz w0, 5f\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldr  x2, [sp, #32]\n"
        "ldp  x29, x30, [sp], #48\n"
        "b    sandbox_policy_syscall_resume\n"
        "8:\n"
        "pacibsp\n"
        "stp  x29, x30, [sp, #-48]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "str  x2, [sp, #32]\n"
        "mov  x1, x2\n"
        "bl   sandbox_ext_release_ext\n"
        "cbnz w0, 5f\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldr  x2, [sp, #32]\n"
        "ldp  x29, x30, [sp], #48\n"
        "b    sandbox_policy_syscall_resume\n"
        "5:\n"
        "ldp  x29, x30, [sp], #48\n"
        "mov  x0, #0\n"
        "retab\n"
    );
}

/*
 * Called via `bl` from Sandbox hook..execve() error exit (replacing `mov w20, #1`).
 * Caller holds target `proc_t p` in x21; caller-saved x0-x18 are dead after os_log.
 * Returns with w20 = 0 (non-fatal execve) while leaving all other callee-saved regs intact.
 */
__attribute__((naked)) void sandbox_execve_mark_trampoline(void) {
    __asm__ volatile(
        "pacibsp\n"
        "stp  x29, x30, [sp, #-16]!\n"
        "mov  x0, x21\n"
        "bl   sandbox_mark_proc\n"
        "ldp  x29, x30, [sp], #16\n"
        "mov  w20, #0\n"
        "retab\n"
    );
}

/*
 * Replaces `blraa x8, x24` (platform_sandbox eval) in Sandbox _sb_evaluate_internal.
 * Evaluates real platform_sandbox strictly for mpo_priv_grant (`*(uint16_t *)x19 == 0x8610`)
 * so entitlement-gated privileges (e.g. com.apple.private.network.socket-delegate for
 * AirDrop/NECP) receive SB_RESULT_GRANT (bit 33), while returning 0 (ALLOW) for all other ops.
 */
__attribute__((naked)) void sandbox_platform_eval_trampoline(void) {
    __asm__ volatile(
        "ldrh w9, [x19]\n"
        "mov  w10, #0x8610\n"
        "cmp  w9, w10\n"
        "b.eq 1f\n"
        "mov  x0, #0\n"
        "ret\n"
        "1:\n"
        "braa x8, x24\n"
    );
}
