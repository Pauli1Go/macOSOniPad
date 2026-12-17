/*
 * Freestanding ARMv8.3-A XNU kernel cave for iPadOS 27.3 (24C65) running macOS 27.3 userland.
 *
 * Compiled with patcher/kcc.py into com.apple.kernel.__TEXT_EXEC zero padding (KASLR-safe,
 * strictly PC-relative relocations, .bss only in com.apple.kernel.__DATA).
 *
 * Implements:
 *   - Minimal BSM audit session syscalls (#350, #351, #353, #354, #357, #358, #359, #428, #429, #432)
 *   - Minimal csrctl (#483) returning SIP-disabled / unauthenticated-root config (0x87f)
 *   - S_ISUID / S_ISGID credential elevation in exec_handle_sugid (matching macOS 27.3 26C60)
 *   - APFS DT_get_fstab_entries `vol.fs_spec` override for deterministic internal dual-boot
 *   - IOKit OSMetaClassBase::metaCast alias: "IOAccelerator" -> IOAcceleratorES::gMetaClass
 *   - In-kernel System V semaphores (#254 semctl, #255 semget, #256 semop) with _sleep/wakeup
 *   - In-kernel sendfile (#337) via XNU uio_addiov + dofileread + dofilewrite (UIO_SYSSPACE)
 */

#include <stdint.h>

extern int copyin(uint64_t uaddr, void *kaddr, uint64_t len);
extern int copyout(const void *kaddr, uint64_t uaddr, uint64_t len);
extern void kauth_cred_proc_update(void *proc, uint32_t flags, void *block);
extern void exec_sugid_ret_zero(void);
extern void exec_sugid_ret_nonzero(void);
extern int apfs_dt_get_property(void *dt_node, const char *prop, void *buf, uint32_t len);
extern void apfs_fstab_ready(void);
extern void apfs_fstab_role_fallback(void);

extern char ioaccelerator_es_metaclass[];
extern void metacast_0_found(void);
extern void metacast_0_miss(void);
extern void metacast_1_found(void);
extern void metacast_1_miss(void);
extern void metacast_2_found(void);
extern void metacast_2_miss(void);
extern void metacast_3_found(void);
extern void metacast_3_miss(void);
extern void apply_instances_found(void);
extern void apply_instances_miss(void);
extern void get_metaclass_resume(void);

extern int bsd_sleep0(void *chan, int pri, const char *wmsg, uint64_t abstime, void *cont, void *mtx);
extern void bsd_wakeup(void *chan);
extern int uio_addiov(void *uio, uint64_t baseaddr, uint64_t length);
extern int dofileread(void *proc, int fd, void *uio, int flags, int64_t *retval);
extern int dofilewrite(void *proc, int fd, void *uio, int flags, int unused, int64_t *retval);
extern int k_printf(const char *fmt, ...);
extern void statfs64_resume(void);
extern void pthread_kill_resume(void);
extern void *proc_ucred(void *proc);
extern int set_security_token_task_internal(void *proc, void *cred);
extern void audit_token_asid_resume(void);
extern void mac_syscall_resume(void);
extern void *ipc_kobject_alloc_port(void *kobj, uint32_t type_and_flags, uint64_t label, uint32_t make_send);
extern void *ipc_port_make_send_any(void *port);
extern uint32_t ipc_port_copyout_send(void *port, void *space);
extern int ipc_kobject_copyin(void *space, uint32_t name, uint32_t kotype, void **port_out);
extern void ipc_port_release_send(void *port);
extern void *k_get_threadtask(void *thread);
extern void *k_get_bsdtask_info(void *task);
extern void *k_kernel_task_ptr[];
extern void *k_proc_find(int pid);
extern int k_proc_rele(void *proc);
extern int k_proc_pidversion(void *proc);
extern int ioacc_configure_power_orig(void *mgr, uint32_t mode);
extern void pspa_validate_3(void);
extern void pspa_validate_next(void);
extern void pspa_validate_err(void);
extern void pspa_apply_3(void);
extern void pspa_apply_next(void);
extern void pspa_apply_err(void);

#define EPERM  1
#define ENOENT 2
#define EINTR  4
#define EAGAIN 35
#define EEXIST 17
#define EFAULT 14
#define EINVAL 22
#define ENOSPC 28
#define ERANGE 34
#define EIDRM  90

#define PCATCH 0x100
#define PZERO  0x16

#define DEFAULT_AUID      0xffffffffu /* AU_DEFAUDITID */
#define INITIAL_ASID      100000u     /* macOS audit session IDs start at 100000 */
#define MAX_AUDIT_PROCS   128
#define MAX_ASID_SESSIONS 48
#define IKOT_AUDIT_SYNTH  0x30u       /* unused kobject slot, no NSREQUEST */

#define A_OLDGETCOND    20
#define A_GETPINFO      24
#define A_GETPINFO_ADDR 28
#define A_GETSINFO_ADDR 32
#define A_GETCOND       37
#define A_GETSFLAGS     39
#define A_SETSFLAGS     40
#define AUC_NOAUDIT     2u

struct asid_session {
    uint32_t asid;
    uint32_t auid;
    uint64_t flags;
    void    *port;
};

/* Verified against MacOSX27.2.sdk <bsm/audit.h>: sizeof == 48 */
struct auditinfo_addr_k {
    uint32_t ai_auid;     /* +0x00 */
    uint32_t ai_mask_succ;/* +0x04 */
    uint32_t ai_mask_fail;/* +0x08 */
    uint32_t at_port;     /* +0x0c */
    uint32_t at_type;     /* +0x10 (AU_IPv4 = 4) */
    uint32_t at_addr[4];  /* +0x14 */
    uint32_t ai_asid;     /* +0x24 */
    uint64_t ai_flags;    /* +0x28 */
};

/* Verified against MacOSX27.3.sdk <bsm/audit.h>: sizeof == 56 */
struct auditpinfo_addr_k {
    uint32_t ap_pid;      /* +0x00 */
    uint32_t ap_auid;     /* +0x04 */
    uint32_t ap_mask_succ;/* +0x08 */
    uint32_t ap_mask_fail;/* +0x0c */
    uint32_t at_port;     /* +0x10 */
    uint32_t at_type;     /* +0x14 (AU_IPv4 = 4) */
    uint32_t at_addr[4];  /* +0x18 */
    uint32_t ap_asid;     /* +0x28 */
    uint32_t _pad;        /* +0x2c */
    uint64_t ap_flags;    /* +0x30 */
};

/* Verified against MacOSX27.3.sdk <bsm/audit.h>: sizeof == 28 */
struct auditpinfo_k {
    uint32_t ap_pid;      /* +0x00 */
    uint32_t ap_auid;     /* +0x04 */
    uint32_t ap_mask_succ;/* +0x08 */
    uint32_t ap_mask_fail;/* +0x0c */
    uint32_t at_port;     /* +0x10 */
    uint32_t at_machine;  /* +0x14 */
    uint32_t ap_asid;     /* +0x18 */
};

struct proc_audit_slot {
    void    *proc;
    uint32_t pid;
    uint32_t asid;
};

/* Zero-initialized .bss globals in com.apple.kernel.__DATA */
static volatile uint32_t g_audit_lock;
static uint32_t g_next_asid;
static uint32_t g_audit_evict;
static uint32_t g_asid_sess_evict;
static struct proc_audit_slot g_audit_slots[MAX_AUDIT_PROCS];
static struct asid_session    g_asid_sessions[MAX_ASID_SESSIONS];

static inline uint64_t audit_lock_acquire(void) {
    uint64_t daif;
    __asm__ volatile("mrs %0, daif\n\tmsr daifset, #2" : "=r"(daif) :: "memory");
    while (__atomic_exchange_n(&g_audit_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        __asm__ volatile("yield");
    }
    return daif;
}

static inline void audit_lock_release(uint64_t daif) {
    __atomic_store_n(&g_audit_lock, 0u, __ATOMIC_RELEASE);
    __asm__ volatile("msr daif, %0" :: "r"(daif) : "memory");
}

static inline uint32_t proc_read_pid(void *p) {
    if (!p) return 0;
    return *(const uint32_t *)((const char *)p + 0x60);
}

static inline uint32_t proc_read_ppid(void *p) {
    if (!p) return 0;
    return *(const uint32_t *)((const char *)p + 0x20);
}

static inline void *proc_get_ipc_space(void *p) {
    void *space = (void *)0;
    __asm__ volatile(
        "add   x8, %1, #0x768\n"
        "ldrb  w9, [%1, #0x448]\n"
        "tst   w9, #2\n"
        "csel  x8, xzr, x8, eq\n"
        "cbz   x8, 1f\n"
        "ldr   x16, [x8, #0x310]\n"
        "cbz   x16, 1f\n"
        "add   x17, x8, #0x310\n"
        "movk  x17, #0x8280, lsl #48\n"
        "autda x16, x17\n"
        "mov   %0, x16\n"
        "1:\n"
        : "+r"(space)
        : "r"(p)
        : "x8", "x9", "x16", "x17", "cc"
    );
    return space;
}

static struct asid_session *audit_find_session_locked(uint32_t asid) {
    for (int i = 0; i < MAX_ASID_SESSIONS; i++) {
        if (g_asid_sessions[i].asid == asid && asid != 0u) {
            return &g_asid_sessions[i];
        }
    }
    return (struct asid_session *)0;
}

static struct asid_session *audit_get_or_alloc_session_locked(uint32_t asid) {
    if (!asid || asid == 0xffffffffu) asid = INITIAL_ASID;
    struct asid_session *free_s = (struct asid_session *)0;
    for (int i = 0; i < MAX_ASID_SESSIONS; i++) {
        if (g_asid_sessions[i].asid == asid) return &g_asid_sessions[i];
        if (!free_s && g_asid_sessions[i].asid == 0u) free_s = &g_asid_sessions[i];
    }
    if (!free_s) {
        /* Keep slot 0 (usually root INITIAL_ASID) pinned; evict slots 1..N-1 round-robin. */
        int idx = 1 + (int)(g_asid_sess_evict++ % (MAX_ASID_SESSIONS - 1));
        free_s = &g_asid_sessions[idx];
    }
    free_s->asid = asid;
    free_s->auid = DEFAULT_AUID;
    free_s->flags = (asid == INITIAL_ASID) ? 1ull : 0ull; /* AU_SESSION_FLAG_IS_INITIAL */
    free_s->port = (void *)0;
    return free_s;
}

static void *audit_get_or_create_port(uint32_t asid) {
    if (!asid || asid == 0xffffffffu) asid = INITIAL_ASID;
    void *port = (void *)0;
    uint64_t daif = audit_lock_acquire();
    struct asid_session *s = audit_find_session_locked(asid);
    if (s && s->port) port = s->port;
    audit_lock_release(daif);
    if (port) return port;

    /* Allocate a real kernel ipc_port_t outside the spinlock (with 1 pinned send right). */
    void *new_port = ipc_kobject_alloc_port((void *)(uintptr_t)asid, IKOT_AUDIT_SYNTH, 0, 1);
    if (!new_port) return (void *)0;

    daif = audit_lock_acquire();
    s = audit_get_or_alloc_session_locked(asid);
    if (s->port) {
        port = s->port;
    } else {
        s->port = new_port;
        port = new_port;
    }
    audit_lock_release(daif);
    return port;
}

static uint32_t audit_lookup_asid_by_port(void *port) {
    uint32_t found = 0;
    if (!port) return 0;
    uint64_t daif = audit_lock_acquire();
    for (int i = 0; i < MAX_ASID_SESSIONS; i++) {
        if (g_asid_sessions[i].port == port && g_asid_sessions[i].asid) {
            found = g_asid_sessions[i].asid;
            break;
        }
    }
    audit_lock_release(daif);
    return found;
}

static uint32_t audit_copyout_asid_port(void *p, uint32_t asid) {
    void *space = proc_get_ipc_space(p);
    if (!space) return 0;
    void *port = audit_get_or_create_port(asid);
    if (!port) return 0;
    void *send = ipc_port_make_send_any(port);
    if (!send || send == (void *)-1) return 0;
    return ipc_port_copyout_send(send, space);
}

static struct proc_audit_slot *audit_proc_get_or_alloc_locked(void *p, uint32_t pid) {
    struct proc_audit_slot *free_slot = (struct proc_audit_slot *)0;
    for (int i = 0; i < MAX_AUDIT_PROCS; i++) {
        if (g_audit_slots[i].proc == p) {
            if (g_audit_slots[i].pid != pid) {
                g_audit_slots[i].pid = pid;
                g_audit_slots[i].asid = 0;
            }
            return &g_audit_slots[i];
        }
        if (!free_slot && !g_audit_slots[i].proc) free_slot = &g_audit_slots[i];
    }
    if (!free_slot) {
        free_slot = &g_audit_slots[g_audit_evict++ % MAX_AUDIT_PROCS];
    }
    free_slot->proc = p;
    free_slot->pid = pid;
    free_slot->asid = 0;
    return free_slot;
}

static uint32_t audit_alloc_asid_locked(void) {
    if (!g_next_asid) g_next_asid = INITIAL_ASID;
    g_next_asid++;
    return g_next_asid;
}

static uint32_t audit_proc_resolve_asid_locked(void *p) {
    if (!p) return INITIAL_ASID;
    uint32_t cur_pid = proc_read_pid(p);
    for (int i = 0; i < MAX_AUDIT_PROCS; i++) {
        if (g_audit_slots[i].proc == p && g_audit_slots[i].pid == cur_pid && g_audit_slots[i].asid) {
            return g_audit_slots[i].asid;
        }
    }
    /* Inherit parent's ASID on fork/spawn if parent has a non-default session. */
    uint32_t ppid = proc_read_ppid(p);
    if (ppid > 1u) {
        for (int i = 0; i < MAX_AUDIT_PROCS; i++) {
            if (g_audit_slots[i].pid == ppid && g_audit_slots[i].asid) {
                uint32_t inherited = g_audit_slots[i].asid;
                if (inherited != INITIAL_ASID && cur_pid != 0u) {
                    struct proc_audit_slot *ns = audit_proc_get_or_alloc_locked(p, cur_pid);
                    ns->asid = inherited;
                }
                return inherited;
            }
        }
    }
    return INITIAL_ASID;
}

static void proc_get_audit(void *p, uint32_t *auid_out, uint32_t *asid_out, uint64_t *flags_out) {
    uint32_t auid = DEFAULT_AUID;
    uint32_t asid = INITIAL_ASID;
    uint64_t flags = 1ull; /* AU_SESSION_FLAG_IS_INITIAL */
    uint64_t daif = audit_lock_acquire();
    asid = audit_proc_resolve_asid_locked(p);
    struct asid_session *s = audit_find_session_locked(asid);
    if (s) {
        auid = s->auid;
        flags = s->flags;
    } else if (asid != INITIAL_ASID) {
        flags = 0ull;
    }
    audit_lock_release(daif);
    if (auid_out) *auid_out = auid;
    if (asid_out) *asid_out = asid;
    if (flags_out) *flags_out = flags;
}

/* #350 audit(void *record, int length) */
int cave_audit(void *p, void *uap, int32_t *retval) {
    (void)p; (void)uap;
    retval[0] = 0;
    return 0;
}

/* #351 auditon(int cmd, void *data, int length) */
int cave_auditon(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    uint32_t cmd   = (uint32_t)args[0];
    uint64_t u_ptr = args[1];
    uint32_t u_len = (uint32_t)args[2];

    if (cmd == A_GETSINFO_ADDR) {
        if (!u_ptr) return EFAULT;
        if (u_len < sizeof(struct auditinfo_addr_k)) return EINVAL;
        struct auditinfo_addr_k info;
        int err = copyin(u_ptr, &info, sizeof(info));
        if (err) return err;
        uint32_t req_asid = info.ai_asid;
        if (req_asid == 0xffffffffu) return EINVAL;
        uint64_t daif = audit_lock_acquire();
        if (req_asid == 0u) req_asid = audit_proc_resolve_asid_locked(p);
        struct asid_session *s = audit_find_session_locked(req_asid);
        uint32_t auid = DEFAULT_AUID;
        uint64_t flags = (req_asid == INITIAL_ASID) ? 1ull : 0ull;
        if (s) {
            auid = s->auid;
            flags = s->flags;
        }
        audit_lock_release(daif);
        info.ai_auid = auid;
        info.ai_mask_succ = 0;
        info.ai_mask_fail = 0;
        info.at_port = 0;
        info.at_type = 4; /* AU_IPv4 */
        info.at_addr[0] = 0;
        info.at_addr[1] = 0;
        info.at_addr[2] = 0;
        info.at_addr[3] = 0;
        info.ai_asid = req_asid;
        info.ai_flags = flags;
        err = copyout(&info, u_ptr, sizeof(info));
        if (err) return err;
        retval[0] = 0;
        return 0;
    }

    if (cmd == A_GETSFLAGS) {
        if (!u_ptr) return EFAULT;
        if (u_len < sizeof(uint64_t)) return EINVAL;
        uint64_t flags = 0;
        proc_get_audit(p, (uint32_t *)0, (uint32_t *)0, &flags);
        int err = copyout(&flags, u_ptr, sizeof(flags));
        if (err) return err;
        retval[0] = 0;
        return 0;
    }

    if (cmd == A_SETSFLAGS) {
        if (!u_ptr) return EFAULT;
        if (u_len < sizeof(uint64_t)) return EINVAL;
        uint64_t flags = 0;
        int err = copyin(u_ptr, &flags, sizeof(flags));
        if (err) return err;
        uint64_t daif = audit_lock_acquire();
        uint32_t asid = audit_proc_resolve_asid_locked(p);
        struct asid_session *s = audit_get_or_alloc_session_locked(asid);
        s->flags = flags;
        audit_lock_release(daif);
        retval[0] = 0;
        return 0;
    }

    if (cmd == A_GETPINFO_ADDR) {
        if (!u_ptr) return EFAULT;
        if (u_len < sizeof(struct auditpinfo_addr_k)) return EINVAL;
        struct auditpinfo_addr_k pi;
        int err = copyin(u_ptr, &pi, sizeof(pi));
        if (err) return err;
        uint32_t target_pid = pi.ap_pid;
        uint32_t asid = INITIAL_ASID;
        uint32_t auid = DEFAULT_AUID;
        uint64_t flags = 1ull;
        uint64_t daif = audit_lock_acquire();
        if (target_pid == proc_read_pid(p)) {
            asid = audit_proc_resolve_asid_locked(p);
        } else {
            for (int i = 0; i < MAX_AUDIT_PROCS; i++) {
                if (g_audit_slots[i].pid == target_pid && g_audit_slots[i].asid) {
                    asid = g_audit_slots[i].asid;
                    break;
                }
            }
        }
        struct asid_session *s = audit_find_session_locked(asid);
        if (s) {
            auid = s->auid;
            flags = s->flags;
        } else if (asid != INITIAL_ASID) {
            flags = 0ull;
        }
        audit_lock_release(daif);
        pi.ap_auid = auid;
        pi.ap_mask_succ = 0;
        pi.ap_mask_fail = 0;
        pi.at_port = 0;
        pi.at_type = 4;
        pi.at_addr[0] = 0;
        pi.at_addr[1] = 0;
        pi.at_addr[2] = 0;
        pi.at_addr[3] = 0;
        pi.ap_asid = asid;
        pi._pad = 0;
        pi.ap_flags = flags;
        err = copyout(&pi, u_ptr, sizeof(pi));
        if (err) return err;
        retval[0] = 0;
        return 0;
    }

    if (cmd == A_GETPINFO) {
        if (!u_ptr) return EFAULT;
        if (u_len < sizeof(struct auditpinfo_k)) return EINVAL;
        struct auditpinfo_k pi;
        int err = copyin(u_ptr, &pi, sizeof(pi));
        if (err) return err;
        uint32_t target_pid = pi.ap_pid;
        uint32_t asid = INITIAL_ASID;
        uint32_t auid = DEFAULT_AUID;
        uint64_t daif = audit_lock_acquire();
        if (target_pid == proc_read_pid(p)) {
            asid = audit_proc_resolve_asid_locked(p);
        } else {
            for (int i = 0; i < MAX_AUDIT_PROCS; i++) {
                if (g_audit_slots[i].pid == target_pid && g_audit_slots[i].asid) {
                    asid = g_audit_slots[i].asid;
                    break;
                }
            }
        }
        struct asid_session *s = audit_find_session_locked(asid);
        if (s) auid = s->auid;
        audit_lock_release(daif);
        pi.ap_auid = auid;
        pi.ap_mask_succ = 0;
        pi.ap_mask_fail = 0;
        pi.at_port = 0;
        pi.at_machine = 0;
        pi.ap_asid = asid;
        err = copyout(&pi, u_ptr, sizeof(pi));
        if (err) return err;
        retval[0] = 0;
        return 0;
    }

    if (cmd == A_GETCOND || cmd == A_OLDGETCOND) {
        if (u_ptr && u_len >= sizeof(uint32_t)) {
            uint32_t cond = AUC_NOAUDIT;
            int err = copyout(&cond, u_ptr, sizeof(cond));
            if (err) return err;
        }
        retval[0] = 0;
        return 0;
    }

    retval[0] = 0;
    return 0;
}

/* #353 getauid(au_id_t *auid) */
int cave_getauid(void *p, void *uap, int32_t *retval) {
    uint64_t u_ptr = *(const uint64_t *)uap;
    uint32_t auid = DEFAULT_AUID;
    proc_get_audit(p, &auid, (uint32_t *)0, (uint64_t *)0);
    if (!u_ptr) return EFAULT;
    int err = copyout(&auid, u_ptr, sizeof(auid));
    if (err) return err;
    retval[0] = 0;
    return 0;
}

/* #354 setauid(au_id_t *auid) */
int cave_setauid(void *p, void *uap, int32_t *retval) {
    uint64_t u_ptr = *(const uint64_t *)uap;
    uint32_t auid = 0;
    if (!u_ptr) return EFAULT;
    int err = copyin(u_ptr, &auid, sizeof(auid));
    if (err) return err;
    uint64_t daif = audit_lock_acquire();
    uint32_t asid = audit_proc_resolve_asid_locked(p);
    struct asid_session *s = audit_get_or_alloc_session_locked(asid);
    s->auid = auid;
    audit_lock_release(daif);
    retval[0] = 0;
    return 0;
}

/* #357 getaudit_addr(struct auditinfo_addr *auditinfo_addr, u_int length) */
int cave_getaudit_addr(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    uint64_t u_ptr = args[0];
    uint32_t u_len = (uint32_t)args[1];
    if (!u_ptr) return EFAULT;
    if (u_len < sizeof(struct auditinfo_addr_k)) return EINVAL;

    uint32_t auid = DEFAULT_AUID, asid = INITIAL_ASID;
    uint64_t flags = 0;
    proc_get_audit(p, &auid, &asid, &flags);

    struct auditinfo_addr_k info;
    info.ai_auid = auid;
    info.ai_mask_succ = 0;
    info.ai_mask_fail = 0;
    info.at_port = 0;
    info.at_type = 4; /* AU_IPv4 */
    info.at_addr[0] = 0;
    info.at_addr[1] = 0;
    info.at_addr[2] = 0;
    info.at_addr[3] = 0;
    info.ai_asid = asid;
    info.ai_flags = flags;

    int err = copyout(&info, u_ptr, sizeof(info));
    if (err) return err;
    retval[0] = 0;
    return 0;
}

/* #358 setaudit_addr(struct auditinfo_addr *auditinfo_addr, u_int length) */
int cave_setaudit_addr(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    uint64_t u_ptr = args[0];
    uint32_t u_len = (uint32_t)args[1];
    if (!u_ptr) return EFAULT;
    if (u_len < sizeof(struct auditinfo_addr_k)) return EINVAL;

    struct auditinfo_addr_k info;
    int err = copyin(u_ptr, &info, sizeof(info));
    if (err) return err;
    uint32_t cur_pid = proc_read_pid(p);
    uint64_t daif = audit_lock_acquire();
    uint32_t assigned_asid = info.ai_asid;
    if (assigned_asid == 0xffffffffu || assigned_asid == 0u) {
        /* AU_ASSIGN_ASID (-1) or 0 MUST allocate a fresh unique session ID and
         * write it back to userspace so launchd & SessionCreate record the real ASID! */
        assigned_asid = audit_alloc_asid_locked();
        info.ai_asid = assigned_asid;
    }
    struct asid_session *sess = audit_get_or_alloc_session_locked(assigned_asid);
    sess->auid = info.ai_auid;
    sess->flags = info.ai_flags;
    struct proc_audit_slot *ps = audit_proc_get_or_alloc_locked(p, cur_pid);
    ps->asid = assigned_asid;
    audit_lock_release(daif);

    /* Copy back updated auditinfo_addr_t (critical for AU_ASSIGN_ASID callers like launchd!) */
    err = copyout(&info, u_ptr, sizeof(info));
    if (err) return err;

    void *cred = proc_ucred(p);
    if (cred) set_security_token_task_internal(p, cred);
    retval[0] = 0;
    return 0;
}

/* #359 auditctl(char *path) */
int cave_auditctl(void *p, void *uap, int32_t *retval) {
    (void)p; (void)uap;
    retval[0] = 0;
    return 0;
}

/* #428 audit_session_self(void) -> returns a real Mach send right for caller's ASID */
int cave_audit_session_self(void *p, void *uap, int32_t *retval) {
    (void)uap;
    uint32_t asid = INITIAL_ASID;
    proc_get_audit(p, (uint32_t *)0, &asid, (uint64_t *)0);
    uint32_t name = audit_copyout_asid_port(p, asid);
    retval[0] = (int32_t)name;
    return 0;
}

/* #429 audit_session_join(mach_port_name_t port) -> joins real session port & returns ASID */
int cave_audit_session_join(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    uint32_t portname = (uint32_t)args[0];
    uint32_t target_asid = 0;

    void *space = proc_get_ipc_space(p);
    if (space && portname && portname != 0xffffffffu) {
        void *kport = (void *)0;
        if (ipc_kobject_copyin(space, portname, 0xffu, &kport) == 0 && kport && kport != (void *)-1) {
            target_asid = audit_lookup_asid_by_port(kport);
            ipc_port_release_send(kport);
        }
    }
    if (!target_asid && portname >= INITIAL_ASID && portname < INITIAL_ASID + 0x100000u) {
        target_asid = portname;
    }

    uint32_t cur_pid = proc_read_pid(p);
    uint32_t asid = INITIAL_ASID;
    uint64_t daif = audit_lock_acquire();
    struct proc_audit_slot *ps = audit_proc_get_or_alloc_locked(p, cur_pid);
    if (target_asid) {
        ps->asid = target_asid;
    } else if (!ps->asid) {
        ps->asid = INITIAL_ASID;
    }
    asid = ps->asid;
    audit_lock_release(daif);
    void *cred = proc_ucred(p);
    if (cred) set_security_token_task_internal(p, cred);
    retval[0] = (int32_t)asid;
    return 0;
}

void cave_pspa_apply_au_session(void *child_task, void *kport) {
    uint32_t target_asid = 0;
    if (kport && kport != (void *)-1) {
        target_asid = audit_lookup_asid_by_port(kport);
        ipc_port_release_send(kport);
    }
    if (target_asid && child_task) {
        /* Record child_proc's target ASID only; do NOT call set_security_token_task_internal
         * mid-exec (posix_spawn commits tokens safely afterward via audit_token_asid_trampoline). */
        char *child_proc = (char *)child_task - 0x768;
        if ((*(const uint8_t *)(child_proc + 0x448)) & 2u) {
            uint32_t cpid = proc_read_pid(child_proc);
            uint64_t daif = audit_lock_acquire();
            struct proc_audit_slot *ps = audit_proc_get_or_alloc_locked(child_proc, cpid);
            ps->asid = target_asid;
            audit_lock_release(daif);
        }
    }
}

__attribute__((naked)) void pspa_validate_2_trampoline(void) {
    __asm__ volatile(
        "cmp  w12, #3\n"
        "b.ne 1f\n"
        "b    pspa_validate_3\n"
        "1:\n"
        "cmp  w12, #2\n"
        "b.ne 2f\n"
        "b    pspa_validate_next\n"
        "2:\n"
        "b    pspa_validate_err\n"
    );
}

__attribute__((naked)) void pspa_apply_2_trampoline(void) {
    __asm__ volatile(
        "cmp  w8, #3\n"
        "b.ne 1f\n"
        "b    pspa_apply_3\n"
        "1:\n"
        "cmp  w8, #2\n"
        "b.eq 2f\n"
        "b    pspa_apply_err\n"
        "2:\n"
        "ldr  x1, [sp, #8]\n"
        "mov  x0, x20\n"
        "stp  x29, x30, [sp, #-16]!\n"
        "bl   cave_pspa_apply_au_session\n"
        "ldp  x29, x30, [sp], #16\n"
        "b    pspa_apply_next\n"
    );
}

uint32_t proc_get_asid_for_token(void *p) {
    uint32_t asid = INITIAL_ASID;
    proc_get_audit(p, (uint32_t *)0, &asid, (uint64_t *)0);
    return asid;
}

/*
 * Hook set_security_token_task_internal at `ldr w8, [sp, #4]; stp w8, w21, [sp, #0x28]`
 * so task->audit_token.val[6] (used by Mach IPC trailers & launchservicesd!) always
 * matches getaudit_addr().ai_asid (100000 default or per-proc assigned ASID).
 * Preserves x0, x1, x2, x3, x9-x15, x30 across C helper call.
 */
__attribute__((naked)) void audit_token_asid_trampoline(void) {
    __asm__ volatile(
        "ldr  w8, [sp, #4]\n"
        "cbnz w8, 1f\n"
        "stp  x0, x1, [sp, #-0x30]!\n"
        "stp  x2, x3, [sp, #0x10]\n"
        "stp  x29, x30, [sp, #0x20]\n"
        "mov  x0, x19\n"
        "bl   proc_get_asid_for_token\n"
        "mov  w8, w0\n"
        "ldp  x29, x30, [sp, #0x20]\n"
        "ldp  x2, x3, [sp, #0x10]\n"
        "ldp  x0, x1, [sp], #0x30\n"
        "1:\n"
        "b    audit_token_asid_resume\n"
    );
}

/* #432 audit_session_port(au_asid_t asid, mach_port_name_t *portnamep)
 * Copies out a real Mach send right for `asid` into the caller's IPC space so
 * authd, loginwindow, SecurityAgent, and LaunchServices can pass session ports over XPC.
 */
int cave_audit_session_port(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    uint32_t req_asid = (uint32_t)args[0];
    uint64_t u_portnamep = args[1];
    if (!u_portnamep) return EFAULT;
    if (req_asid == 0u || req_asid == 0xffffffffu) {
        proc_get_audit(p, (uint32_t *)0, &req_asid, (uint64_t *)0);
    }
    uint32_t name = audit_copyout_asid_port(p, req_asid);
    if (!name || name == 0xffffffffu) return 3; /* ESRCH */
    int err = copyout(&name, u_portnamep, sizeof(name));
    if (err) return err;
    retval[0] = 0;
    return 0;
}

/*
 * #483 csrctl(uint32_t op, void *useraddr, size_t usersize)
 *   op 0: CSR_SYSCALL_CHECK              -> return 0 (allowed)
 *   op 1: CSR_SYSCALL_GET_ACTIVE_CONFIG  -> copyout 0x87f
 *   op 2: CSR_SYSCALL_CHECK_POLICY       -> return 0 (allowed)
 */
int cave_csrctl(void *p, void *uap, int32_t *retval) {
    (void)p;
    const uint64_t *args = (const uint64_t *)uap;
    uint32_t op = (uint32_t)args[0];
    uint64_t u_ptr = args[1];
    uint64_t u_sz  = args[2];

    if (op == 1) {
        if (!u_ptr || u_sz < 4) return EINVAL;
        /* Include CSR_ALLOW_APPLE_INTERNAL (0x10) so `log config --mode private_data:on` works. */
        uint32_t cfg = 0x00000fffu;
        int err = copyout(&cfg, u_ptr, sizeof(cfg));
        if (err) return err;
    }
    retval[0] = 0;
    return 0;
}

/* ============================================================================
 * S_ISUID / S_ISGID credential elevation for exec_handle_sugid
 *
 * Mirrors macOS 27.3 (26C60) exec_handle_sugid callbacks byte-for-byte.
 * iPadOS 27.3 compiles out CONFIG_SETUID so sudo/su/login/passwd never elevate.
 * ============================================================================ */

#define KAUTH_UID_NONE 0xffffff9bu /* (uid_t)-101 */

struct cred_update_block {
    uint64_t isa;
    uint64_t flags;
    void *invoke;
    uint64_t desc;
    void *imgp;
};

static int sugid_setuid_cb(struct cred_update_block *blk, void *old_cred, void *new_cred) {
    (void)old_cred;
    char *vattr = *(char **)((char *)blk->imgp + 0x30);
    uint32_t uid = *(uint32_t *)(vattr + 0x44);
    int changed = 0;
    if (uid != KAUTH_UID_NONE) {
        uint32_t *cr_uid = (uint32_t *)((char *)new_cred + 0x18);
        uint32_t *cr_svuid = (uint32_t *)((char *)new_cred + 0x20);
        if (*cr_uid != uid) {
            *cr_uid = uid;
            changed = 1;
        }
        if (*cr_svuid != uid) {
            *cr_svuid = uid;
            changed = 1;
        }
    }
    uint32_t *cr_gmuid = (uint32_t *)((char *)new_cred + 0x70);
    uint32_t *cr_flags = (uint32_t *)((char *)new_cred + 0x74);
    if (*cr_gmuid != KAUTH_UID_NONE) {
        *cr_gmuid = KAUTH_UID_NONE;
        *cr_flags |= 1u; /* CRF_NOMEMBERD */
        changed = 1;
    }
    return changed;
}

static int sugid_setgid_cb(struct cred_update_block *blk, void *old_cred, void *new_cred) {
    (void)old_cred;
    char *vattr = *(char **)((char *)blk->imgp + 0x30);
    uint32_t gid = *(uint32_t *)(vattr + 0x48);
    if (gid == KAUTH_UID_NONE) return 0;

    int changed = 0;
    uint32_t *groups = (uint32_t *)((char *)new_cred + 0x28);
    uint32_t cur = groups[0];
    if (cur != gid) {
        uint16_t ngroups = *(uint16_t *)((char *)new_cred + 0x24);
        int found = 0;
        for (uint16_t i = 1; i < ngroups; i++) {
            if (groups[i] == gid) {
                groups[i] = cur;
                groups[0] = gid;
                found = 1;
                break;
            }
        }
        if (!found) {
            groups[0] = gid;
            *(uint32_t *)((char *)new_cred + 0x70) = KAUTH_UID_NONE;
            *(uint32_t *)((char *)new_cred + 0x74) |= 1u;
        }
        changed = 1;
    }
    uint32_t *cr_svgid = (uint32_t *)((char *)new_cred + 0x6c);
    if (*cr_svgid != gid) {
        *cr_svgid = gid;
        changed = 1;
    }
    return changed;
}

static inline void *sign_ia_addr(void *fn, void *slot_addr) {
    void *signed_fn = fn;
    __asm__ volatile("pacia %0, %1" : "+r"(signed_fn) : "r"(slot_addr));
    return signed_fn;
}

void exec_apply_sugid(void *proc, void *imgp) {
    char *vattr = *(char **)((char *)imgp + 0x30);
    if (!vattr) return;
    uint16_t mode = *(uint16_t *)(vattr + 0x4c);
    if (mode & 0x0800u) { /* S_ISUID */
        struct cred_update_block blk;
        blk.isa = 0;
        blk.flags = 0x40000000ULL;
        blk.invoke = sign_ia_addr((void *)&sugid_setuid_cb, &blk.invoke);
        blk.desc = 0;
        blk.imgp = imgp;
        kauth_cred_proc_update(proc, 0, &blk);
    }
    if (mode & 0x0400u) { /* S_ISGID */
        struct cred_update_block blk;
        blk.isa = 0;
        blk.flags = 0x40000000ULL;
        blk.invoke = sign_ia_addr((void *)&sugid_setgid_cb, &blk.invoke);
        blk.desc = 0;
        blk.imgp = imgp;
        kauth_cred_proc_update(proc, 0, &blk);
    }
}

/*
 * Entered by B from exec_handle_sugid at the displaced `cbz w0, ret_zero`:
 *   w0  = mac_label_changed
 *   x19 = proc
 *   x20 = imgp
 */
__attribute__((naked)) void exec_apply_sugid_trampoline(void) {
    __asm__ volatile(
        "str  x0, [sp, #-16]!\n"
        "mov  x0, x19\n"
        "mov  x1, x20\n"
        "bl   exec_apply_sugid\n"
        "ldr  x0, [sp], #16\n"
        "cbnz w0, 1f\n"
        "b    exec_sugid_ret_zero\n"
        "1:\n"
        "b    exec_sugid_ret_nonzero\n"
    );
}

/* ============================================================================
 * APFS DT_get_fstab_entries `vol.fs_spec` override
 *
 * Entered by B from DT_get_fstab_entries at displaced `mov x27, #0`:
 *   x27       = DT fstab child entry
 *   x28       = struct fstab_entry * (fs_spec[0x20] at +0, fs_role at +0xe8)
 *   [sp+#0x56]= u16 vol.fs_role just read
 *
 * If DT entry has `vol.fs_spec`, copy it directly into [x28], record fs_role,
 * zero x27 (preventing OSObject release), and jump to apfs_fstab_ready.
 * Otherwise fall back transparently to normal vol.fs_role lookup.
 * ============================================================================ */
__attribute__((used)) static const char k_vol_fs_spec[] = "vol.fs_spec";

__attribute__((naked)) void apfs_fstab_fs_spec_trampoline(void) {
    __asm__ volatile(
        "mov  x0, x27\n"
        "adrp x1, k_vol_fs_spec\n"
        "add  x1, x1, :lo12:k_vol_fs_spec\n"
        "mov  x2, x28\n"
        "mov  w3, #0x20\n"
        "bl   apfs_dt_get_property\n"
        "cbnz w0, 1f\n"
        "ldrh w25, [sp, #0x56]\n"
        "str  w25, [x28, #0xe8]\n"
        "mov  x27, #0\n"
        "b    apfs_fstab_ready\n"
        "1:\n"
        "mov  x27, #0\n"
        "b    apfs_fstab_role_fallback\n"
    );
}

/* ============================================================================
 * IOKit OSMetaClassBase::metaCast alias ("IOAccelerator" -> IOAcceleratorES)
 *
 * Hooked at the displaced `cbz x22, miss` after sAllClassesDict lookup & unlock:
 *   x22 = found OSMetaClass* (NULL on miss)
 *   x19 = OSSymbol* requested class name
 *
 * Calls OSSymbol::getCStringNoCopy() via its PAC-authenticated vtable slot (+0xa8,
 * discriminator 0x2987) and returns &IOAcceleratorES::gMetaClass when equal to
 * "IOAccelerator". Zero overhead on the fast (x22 != NULL) path.
 * ============================================================================ */

static const char *ossymbol_cstr(void *sym) {
    if (!sym) return (const char *)0;
    const char *res;
    __asm__ volatile(
        "ldr   x16, [%1]\n"
        "mov   x17, %1\n"
        "movk  x17, #0xcda1, lsl #48\n"
        "autda x16, x17\n"
        "ldr   x8, [x16, #0xa8]!\n"
        "mov   x0, %1\n"
        "movk  x16, #0x2987, lsl #48\n"
        "blraa x8, x16\n"
        "mov   %0, x0\n"
        : "=r"(res)
        : "r"(sym)
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
          "x16", "x17", "x30", "memory"
    );
    return res;
}

static int k_streq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (*a != *b) return 0;
        a++; b++;
    }
    return *a == *b;
}

static const char k_ioaccel[] = "IOAccelerator";

void *iokit_metacast_alias_lookup(void *sym) {
    if (!sym) return (void *)0;
    const char *s = ossymbol_cstr(sym);
    if (k_streq(s, k_ioaccel)) {
        return (void *)ioaccelerator_es_metaclass;
    }
    return (void *)0;
}

#define DEFINE_METACAST_TRAMP(N) \
__attribute__((naked)) void metacast_##N##_trampoline(void) { \
    __asm__ volatile( \
        "cbz  x22, 1f\n" \
        "b    metacast_" #N "_found\n" \
        "1:\n" \
        "mov  x0, x19\n" \
        "bl   iokit_metacast_alias_lookup\n" \
        "mov  x22, x0\n" \
        "cbz  x22, 2f\n" \
        "b    metacast_" #N "_found\n" \
        "2:\n" \
        "b    metacast_" #N "_miss\n" \
    ); \
}

DEFINE_METACAST_TRAMP(0)
DEFINE_METACAST_TRAMP(1)
DEFINE_METACAST_TRAMP(2)
DEFINE_METACAST_TRAMP(3)

/*
 * Hook OSMetaClass::applyToInstancesOfClassName(const OSSymbol *sym, ...)
 * right after sAllClassesDict->getObject(x22). IOService::getMatchingServices
 * calls this for IOServiceMatching("IOAccelerator") (used by Metal.framework).
 */
__attribute__((naked)) void apply_instances_alias_trampoline(void) {
    __asm__ volatile(
        "cbz  x0, 1f\n"
        "b    apply_instances_found\n"
        "1:\n"
        "mov  x0, x22\n"
        "bl   iokit_metacast_alias_lookup\n"
        "cbz  x0, 2f\n"
        "b    apply_instances_found\n"
        "2:\n"
        "b    apply_instances_miss\n"
    );
}

/*
 * Hook OSMetaClass::getMetaClassWithName(const OSSymbol *sym) right after
 * sAllClassesDict->getObject(x20), restoring the overwritten `ldr x8, [x21, #0xbd0]`.
 */
__attribute__((naked)) void get_metaclass_alias_trampoline(void) {
    __asm__ volatile(
        "cbnz x0, 1f\n"
        "mov  x0, x20\n"
        "bl   iokit_metacast_alias_lookup\n"
        "1:\n"
        "ldr  x8, [x21, #0xbd0]\n"
        "b    get_metaclass_resume\n"
    );
}

/* ============================================================================
 * In-kernel System V Semaphores (#254 semctl, #255 semget, #256 semop)
 *
 * Works across all processes including App Sandbox & Hardened Runtime without
 * touching /tmp or DYLD_INSERT_LIBRARIES. Uses atomic spinlock for state table
 * and XNU bsd_sleep0/bsd_wakeup for blocking semop() waits.
 * ============================================================================ */

#define SYSV_MAX_SETS  16
#define SYSV_MAX_NSEMS 16
#define SYSV_ID_BASE   0x00010000

#define IPC_PRIVATE 0
#define IPC_CREAT   001000
#define IPC_EXCL    002000
#define IPC_NOWAIT  004000
#define IPC_RMID    0
#define IPC_SET     1
#define IPC_STAT    2

#define GETNCNT 3
#define GETPID  4
#define GETVAL  5
#define GETALL  6
#define GETZCNT 7
#define SETVAL  8
#define SETALL  9

struct sembuf_k {
    uint16_t sem_num;
    int16_t  sem_op;
    int16_t  sem_flg;
};

struct ipc_perm_k {
    uint32_t uid;
    uint32_t gid;
    uint32_t cuid;
    uint32_t cgid;
    uint16_t mode;
    uint16_t _seq;
    int32_t  _key;
};

struct semid_ds_k {
    struct ipc_perm_k sem_perm;
    int32_t  sem_base;
    uint16_t sem_nsems;
    uint16_t _pad0;
    int64_t  sem_otime;
    int32_t  sem_pad1;
    int32_t  _pad1b;
    int64_t  sem_ctime;
    int32_t  sem_pad2;
    int32_t  sem_pad3[4];
};

struct sysv_sem_set {
    uint8_t  used;
    uint8_t  nsems;
    uint16_t mode;
    int32_t  key;
    int32_t  semid;
    uint32_t gen;
    int32_t  vals[SYSV_MAX_NSEMS];
    int32_t  last_pid[SYSV_MAX_NSEMS];
    uint16_t ncnt[SYSV_MAX_NSEMS];
    uint16_t zcnt[SYSV_MAX_NSEMS];
};

static volatile uint32_t g_sem_lock;
static uint32_t g_sem_next_seq;
static struct sysv_sem_set g_sem_sets[SYSV_MAX_SETS];
static const char k_sem_wmsg[] = "sysvsem";

static inline void sem_lock(void) {
    while (__atomic_exchange_n(&g_sem_lock, 1u, __ATOMIC_ACQUIRE) != 0) {
        __asm__ volatile("yield");
    }
}

static inline void sem_unlock(void) {
    __atomic_store_n(&g_sem_lock, 0u, __ATOMIC_RELEASE);
}

static struct sysv_sem_set *sem_find_by_id(int32_t semid) {
    for (int i = 0; i < SYSV_MAX_SETS; i++) {
        if (g_sem_sets[i].used && g_sem_sets[i].semid == semid) {
            return &g_sem_sets[i];
        }
    }
    return (struct sysv_sem_set *)0;
}

static int32_t proc_pid_of(void *p) {
    if (!p) return 0;
    return *(const int32_t *)((const char *)p + 0x60);
}

/* #255 semget(key_t key, int nsems, int semflg) */
int cave_semget(void *p, void *uap, int32_t *retval) {
    (void)p;
    const uint64_t *args = (const uint64_t *)uap;
    int32_t key = (int32_t)args[0];
    int32_t nsems = (int32_t)args[1];
    int32_t semflg = (int32_t)args[2];

    if (nsems < 0 || nsems > SYSV_MAX_NSEMS) return EINVAL;

    sem_lock();
    if (key != IPC_PRIVATE) {
        for (int i = 0; i < SYSV_MAX_SETS; i++) {
            if (g_sem_sets[i].used && g_sem_sets[i].key == key) {
                if ((semflg & (IPC_CREAT | IPC_EXCL)) == (IPC_CREAT | IPC_EXCL)) {
                    sem_unlock();
                    return EEXIST;
                }
                if (nsems > 0 && nsems > g_sem_sets[i].nsems) {
                    sem_unlock();
                    return EINVAL;
                }
                retval[0] = g_sem_sets[i].semid;
                sem_unlock();
                return 0;
            }
        }
        if (!(semflg & IPC_CREAT)) {
            sem_unlock();
            return ENOENT;
        }
    }
    if (nsems <= 0) {
        sem_unlock();
        return EINVAL;
    }

    int slot = -1;
    for (int i = 0; i < SYSV_MAX_SETS; i++) {
        if (!g_sem_sets[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        sem_unlock();
        return ENOSPC;
    }

    struct sysv_sem_set *s = &g_sem_sets[slot];
    g_sem_next_seq++;
    s->used = 1;
    s->nsems = (uint8_t)nsems;
    s->mode = (uint16_t)(semflg & 0777);
    s->key = key;
    s->gen = g_sem_next_seq;
    s->semid = SYSV_ID_BASE + ((int32_t)(g_sem_next_seq & 0x7fff) << 8) + slot;
    for (int j = 0; j < SYSV_MAX_NSEMS; j++) {
        s->vals[j] = 0;
        s->last_pid[j] = 0;
        s->ncnt[j] = 0;
        s->zcnt[j] = 0;
    }
    retval[0] = s->semid;
    sem_unlock();
    return 0;
}

/* #254 semctl(int semid, int semnum, int cmd, union semun arg) */
int cave_semctl(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    int32_t semid = (int32_t)args[0];
    int32_t semnum = (int32_t)args[1];
    int32_t cmd = (int32_t)args[2];
    uint64_t arg = args[3];
    int32_t pid = proc_pid_of(p);

    sem_lock();
    struct sysv_sem_set *s = sem_find_by_id(semid);
    if (!s) {
        sem_unlock();
        return EINVAL;
    }

    switch (cmd) {
    case IPC_RMID:
        s->used = 0;
        s->gen++;
        sem_unlock();
        bsd_wakeup((void *)s);
        retval[0] = 0;
        return 0;

    case GETVAL:
        if (semnum < 0 || semnum >= s->nsems) { sem_unlock(); return EINVAL; }
        retval[0] = s->vals[semnum];
        sem_unlock();
        return 0;

    case SETVAL: {
        if (semnum < 0 || semnum >= s->nsems) { sem_unlock(); return EINVAL; }
        int32_t val = (int32_t)arg;
        if (val < 0 || val > 32767) { sem_unlock(); return ERANGE; }
        s->vals[semnum] = val;
        s->last_pid[semnum] = pid;
        sem_unlock();
        bsd_wakeup((void *)s);
        retval[0] = 0;
        return 0;
    }

    case GETPID:
        if (semnum < 0 || semnum >= s->nsems) { sem_unlock(); return EINVAL; }
        retval[0] = s->last_pid[semnum];
        sem_unlock();
        return 0;

    case GETNCNT:
        if (semnum < 0 || semnum >= s->nsems) { sem_unlock(); return EINVAL; }
        retval[0] = (int32_t)s->ncnt[semnum];
        sem_unlock();
        return 0;

    case GETZCNT:
        if (semnum < 0 || semnum >= s->nsems) { sem_unlock(); return EINVAL; }
        retval[0] = (int32_t)s->zcnt[semnum];
        sem_unlock();
        return 0;

    case GETALL: {
        uint16_t tmp[SYSV_MAX_NSEMS];
        int n = s->nsems;
        for (int i = 0; i < n; i++) tmp[i] = (uint16_t)s->vals[i];
        sem_unlock();
        if (!arg) return EFAULT;
        int err = copyout(tmp, arg, (uint64_t)n * sizeof(uint16_t));
        if (err) return err;
        retval[0] = 0;
        return 0;
    }

    case SETALL: {
        int n = s->nsems;
        sem_unlock();
        if (!arg) return EFAULT;
        uint16_t tmp[SYSV_MAX_NSEMS];
        int err = copyin(arg, tmp, (uint64_t)n * sizeof(uint16_t));
        if (err) return err;
        sem_lock();
        s = sem_find_by_id(semid);
        if (!s) { sem_unlock(); return EIDRM; }
        for (int i = 0; i < s->nsems; i++) {
            if (tmp[i] > 32767) { sem_unlock(); return ERANGE; }
            s->vals[i] = tmp[i];
            s->last_pid[i] = pid;
        }
        sem_unlock();
        bsd_wakeup((void *)s);
        retval[0] = 0;
        return 0;
    }

    case IPC_STAT: {
        struct semid_ds_k ds;
        uint8_t *bp = (uint8_t *)&ds;
        for (uint64_t i = 0; i < sizeof(ds); i++) bp[i] = 0;
        ds.sem_perm.mode = s->mode;
        ds.sem_perm._key = s->key;
        ds.sem_nsems = s->nsems;
        sem_unlock();
        if (!arg) return EFAULT;
        int err = copyout(&ds, arg, sizeof(ds));
        if (err) return err;
        retval[0] = 0;
        return 0;
    }

    case IPC_SET: {
        sem_unlock();
        if (!arg) return EFAULT;
        struct semid_ds_k ds;
        int err = copyin(arg, &ds, sizeof(ds));
        if (err) return err;
        sem_lock();
        s = sem_find_by_id(semid);
        if (!s) { sem_unlock(); return EIDRM; }
        s->mode = ds.sem_perm.mode & 0777;
        sem_unlock();
        retval[0] = 0;
        return 0;
    }

    default:
        sem_unlock();
        return EINVAL;
    }
}

/* #256 semop(int semid, struct sembuf *sops, size_t nsops) */
int cave_semop(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    int32_t semid = (int32_t)args[0];
    uint64_t u_sops = args[1];
    uint64_t nsops = args[2];
    int32_t pid = proc_pid_of(p);

    if (nsops == 0) { retval[0] = 0; return 0; }
    if (nsops > SYSV_MAX_NSEMS) return EINVAL;
    if (!u_sops) return EFAULT;

    struct sembuf_k ops[SYSV_MAX_NSEMS];
    int err = copyin(u_sops, ops, nsops * sizeof(struct sembuf_k));
    if (err) return err;

    for (;;) {
        sem_lock();
        struct sysv_sem_set *s = sem_find_by_id(semid);
        if (!s) {
            sem_unlock();
            return EIDRM;
        }

        int block_idx = -1;
        int block_zero = 0;
        for (uint64_t i = 0; i < nsops; i++) {
            uint16_t num = ops[i].sem_num;
            if (num >= s->nsems) {
                sem_unlock();
                return EINVAL;
            }
            int32_t cur = s->vals[num];
            int16_t op = ops[i].sem_op;
            if (op < 0) {
                if (cur < -op) {
                    if (ops[i].sem_flg & IPC_NOWAIT) {
                        sem_unlock();
                        return EAGAIN;
                    }
                    block_idx = (int)num;
                    block_zero = 0;
                    break;
                }
            } else if (op == 0) {
                if (cur != 0) {
                    if (ops[i].sem_flg & IPC_NOWAIT) {
                        sem_unlock();
                        return EAGAIN;
                    }
                    block_idx = (int)num;
                    block_zero = 1;
                    break;
                }
            } else {
                if (cur + op > 32767) {
                    sem_unlock();
                    return ERANGE;
                }
            }
        }

        if (block_idx < 0) {
            /* All operations can proceed atomically */
            int changed = 0;
            for (uint64_t i = 0; i < nsops; i++) {
                uint16_t num = ops[i].sem_num;
                if (ops[i].sem_op != 0) {
                    s->vals[num] += ops[i].sem_op;
                    s->last_pid[num] = pid;
                    changed = 1;
                }
            }
            sem_unlock();
            if (changed) bsd_wakeup((void *)s);
            retval[0] = 0;
            return 0;
        }

        if (block_zero) s->zcnt[block_idx]++;
        else s->ncnt[block_idx]++;
        void *chan = (void *)s;
        sem_unlock();

        int serr = bsd_sleep0(chan, PCATCH | PZERO, k_sem_wmsg, 0, (void *)0, (void *)0);

        sem_lock();
        if (s->used && s->semid == semid) {
            if (block_zero && s->zcnt[block_idx] > 0) s->zcnt[block_idx]--;
            if (!block_zero && s->ncnt[block_idx] > 0) s->ncnt[block_idx]--;
        }
        sem_unlock();

        if (serr) return EINTR;
    }
}

/* ============================================================================
 * In-kernel sendfile (#337) via XNU uio_addiov + dofileread + dofilewrite
 *
 * Signature: int sendfile(int fd, int s, off_t offset, off_t *len,
 *                         struct sf_hdtr *hdtr, int flags)
 * Uses UIO_SYSSPACE (2) with a 2 KiB kernel stack bounce buffer so it works
 * transparently for every binary without userspace interposition.
 * ============================================================================ */

struct sf_hdtr_k {
    uint64_t headers;
    int32_t  hdr_cnt;
    int32_t  _pad0;
    uint64_t trailers;
    int32_t  trl_cnt;
    int32_t  _pad1;
};

struct user_iovec_k {
    uint64_t iov_base;
    uint64_t iov_len;
};

static inline void *sign_da_disc(void *ptr, uint64_t addr, uint16_t disc) {
    uint64_t ctx = (addr & 0x0000ffffffffffffULL) | ((uint64_t)disc << 48);
    void *res = ptr;
    __asm__ volatile("pacda %0, %1" : "+r"(res) : "r"(ctx));
    return res;
}

static void init_stack_uio(uint8_t uio[0x48], int64_t offset, int segflg, int rw) {
    for (int i = 0; i < 0x48; i++) uio[i] = 0;
    void *iovp = (void *)(uio + 0x38);
    *(void **)(uio + 0x00) = sign_da_disc(iovp, (uint64_t)(uio + 0x00), 0xb20du);
    *(void **)(uio + 0x08) = sign_da_disc(iovp, (uint64_t)(uio + 0x08), 0x4c74u);
    *(uint32_t *)(uio + 0x10) = 1; /* uio_iovcnt */
    *(int64_t  *)(uio + 0x18) = offset;
    *(uint32_t *)(uio + 0x20) = (uint32_t)segflg; /* 2=UIO_SYSSPACE, 8=UIO_USERSPACE64 */
    *(uint32_t *)(uio + 0x24) = (uint32_t)rw;     /* 0=UIO_READ, 1=UIO_WRITE */
    *(uint32_t *)(uio + 0x30) = 1; /* uio_max_iovs */
}

static int send_user_iovecs(void *p, int sock, uint64_t u_iovs, int cnt, int64_t *sent_total) {
    if (!u_iovs || cnt <= 0) return 0;
    if (cnt > 64) return EINVAL;
    for (int i = 0; i < cnt; i++) {
        struct user_iovec_k iov;
        int err = copyin(u_iovs + (uint64_t)i * sizeof(iov), &iov, sizeof(iov));
        if (err) return err;
        uint64_t off = 0;
        while (off < iov.iov_len) {
            uint8_t uio[0x48];
            init_stack_uio(uio, -1, 8 /* UIO_USERSPACE64 */, 1 /* UIO_WRITE */);
            if (uio_addiov(uio, iov.iov_base + off, iov.iov_len - off) != 0) return EINVAL;
            int64_t wrote = 0;
            err = dofilewrite(p, sock, uio, 0, 0, &wrote);
            if (err) return err;
            if (wrote <= 0) return EAGAIN;
            off += (uint64_t)wrote;
            *sent_total += wrote;
        }
    }
    return 0;
}

/* #337 sendfile(int fd, int s, off_t offset, off_t *len, struct sf_hdtr *hdtr, int flags) */
int cave_sendfile(void *p, void *uap, int32_t *retval) {
    const uint64_t *args = (const uint64_t *)uap;
    int fd = (int)(int64_t)args[0];
    int sock = (int)(int64_t)args[1];
    int64_t cur_off = (int64_t)args[2];
    uint64_t u_lenp = args[3];
    uint64_t u_hdtr = args[4];

    if (cur_off < 0 || !u_lenp) return EINVAL;

    int64_t req_len = 0;
    int err = copyin(u_lenp, &req_len, sizeof(req_len));
    if (err) return err;

    struct sf_hdtr_k hdtr;
    int has_hdtr = 0;
    if (u_hdtr) {
        err = copyin(u_hdtr, &hdtr, sizeof(hdtr));
        if (err) return err;
        has_hdtr = 1;
    }

    int64_t sent_total = 0;
    if (has_hdtr && hdtr.headers && hdtr.hdr_cnt > 0) {
        err = send_user_iovecs(p, sock, hdtr.headers, hdtr.hdr_cnt, &sent_total);
        if (err) goto out;
    }

    int64_t want = (req_len > 0) ? req_len : 0x7fffffffffffffffLL;
    uint8_t kbuf[2048];
    while (sent_total < want) {
        uint64_t chunk = sizeof(kbuf);
        if ((int64_t)chunk > (want - sent_total)) {
            chunk = (uint64_t)(want - sent_total);
        }
        uint8_t ruio[0x48];
        init_stack_uio(ruio, cur_off, 2 /* UIO_SYSSPACE */, 0 /* UIO_READ */);
        if (uio_addiov(ruio, (uint64_t)(uintptr_t)kbuf, chunk) != 0) { err = EINVAL; goto out; }
        int64_t nread = 0;
        err = dofileread(p, fd, ruio, 1 /* FOF_OFFSET */, &nread);
        if (err) goto out;
        if (nread <= 0) break;

        int64_t off_w = 0;
        while (off_w < nread) {
            uint8_t wuio[0x48];
            init_stack_uio(wuio, -1, 2 /* UIO_SYSSPACE */, 1 /* UIO_WRITE */);
            if (uio_addiov(wuio, (uint64_t)(uintptr_t)(kbuf + off_w), (uint64_t)(nread - off_w)) != 0) {
                err = EINVAL; goto out;
            }
            int64_t nw = 0;
            err = dofilewrite(p, sock, wuio, 0, 0, &nw);
            if (err) goto out;
            if (nw <= 0) { err = EAGAIN; goto out; }
            off_w += nw;
            sent_total += nw;
        }
        cur_off += nread;
    }

    if (has_hdtr && hdtr.trailers && hdtr.trl_cnt > 0) {
        err = send_user_iovecs(p, sock, hdtr.trailers, hdtr.trl_cnt, &sent_total);
        if (err) goto out;
    }

out:
    (void)copyout(&sent_total, u_lenp, sizeof(sent_total));
    retval[0] = 0;
    return err;
}

/* ============================================================================
 * Sandbox mpo_policy_syscall(proc_t p, int call, user_addr_t arg) trampoline
 *
 * iPadOS Sandbox.kext omits SYSCALL_SET_PROFILE (call == 0, compiled macOS .sb
 * bytecode -> ENOTSUP), only ships iOS builtin profiles (call == 1), and lacks
 * macOS builtin profiles like com.apple.opendirectoryd in call == 0x16 (22,
 * check builtin profile). Returning 0 for call <= 1 and call == 0x16 lets every
 * macOS sandbox_init() / sandbox_apply() succeed cleanly in 1us without hitting
 * missing macOS .sb files. Forward all other calls unchanged.
 * ============================================================================ */
__attribute__((naked)) void sandbox_policy_syscall_trampoline(void) {
    __asm__ volatile(
        "cmp  w1, #1\n"
        "b.ls 2f\n"
        "cmp  w1, #0x16\n"
        "b.eq 2f\n"
        "cmp  w1, #0x47\n" /* sandbox_register_app_container_*exception */
        "b.eq 2f\n"
        "cmp  w1, #0x4b\n" /* sandbox_register_app_container */
        "b.eq 2f\n"
        "cmp  w1, #0x4c\n" /* sandbox_unregister_app_container */
        "b.ne 1f\n"
        "2:\n"
        "mov  x0, #0\n"
        "ret\n"
        "1:\n"
        "pacibsp\n"
        "b    sandbox_policy_syscall_resume\n"
    );
}

/* ============================================================================
 * Single-volume CarbonCore PreWarmVolumeCache compatibility for statfs64 (#345)
 *
 * CarbonCore's ___FSNodeStorageGetAndLockCurrentUniverse_block_invoke pre-warms
 * FileIDTree by calling statfs("/") followed by statfs("/System/Volumes/Preboot/").
 * On a single-volume macOS rootfs (/dev/disk1s8), both paths resolve to the
 * same APFS device ID, causing CarbonCore's _FSNode_VolumeMounted to abort with:
 *   "FileIDTree: volume for device id 0x%x already exists."
 * Returning ENOENT for the exact literal path "/System/Volumes/Preboot/" causes
 * CarbonCore to skip the duplicate mount registration while leaving all normal
 * paths under /System/Volumes/Preboot/Cryptexes/... untouched.
 * ============================================================================ */
static const char k_preboot_slash[] = "/System/Volumes/Preboot/";

int statfs64_is_preboot_slash(const void *uap) {
    uint64_t upath = *(const uint64_t *)uap;
    if (!upath) return 0;
    char buf[26];
    if (copyin(upath, buf, 25) != 0) return 0;
    for (int i = 0; i < 25; i++) {
        if (buf[i] != k_preboot_slash[i]) return 0;
    }
    return 1;
}

__attribute__((naked)) void statfs64_preboot_trampoline(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-48]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "str  x2, [sp, #32]\n"
        "mov  x0, x1\n"
        "bl   statfs64_is_preboot_slash\n"
        "cbnz w0, 1f\n"
        "ldr  x2, [sp, #32]\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldp  x29, x30, [sp], #48\n"
        "pacibsp\n"
        "b    statfs64_resume\n"
        "1:\n"
        "ldp  x29, x30, [sp], #48\n"
        "mov  w0, #2\n" /* ENOENT */
        "ret\n"
    );
}

/* ============================================================================
 * Early-boot SIGABRT user-space backtrace mirror on pthread_kill (#328)
 * ============================================================================ */
static const char k_fmt_pkill[]     = "[early-pkill pid=%d] sig=%d pc=0x%llx\n";
static const char k_fmt_uframe[]    = "[early-bt pid=%d] #%d lr=0x%llx\n";

/* Darwin arm64 variadic ABI passes all `...` args on the stack (not x1..x7),
 * whereas kcc.py compiles freestanding C with ELF AAPCS64. Put varargs at [sp]. */
static void darwin_printf3(const char *fmt, uint64_t a0, uint64_t a1, uint64_t a2) {
    __asm__ volatile(
        "sub  sp, sp, #32\n"
        "stp  %1, %2, [sp]\n"
        "str  %3, [sp, #16]\n"
        "mov  x0, %0\n"
        "bl   k_printf\n"
        "add  sp, sp, #32\n"
        :
        : "r"(fmt), "r"(a0), "r"(a1), "r"(a2)
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
          "x16", "x17", "x30", "memory"
    );
}

static void *current_thread_upcb(void) {
    void *upcb;
    __asm__ volatile(
        "mrs  x8, tpidr_el1\n"
        "add  x9, x8, #0x110\n"
        "ldr  %0, [x9]\n"
        "movk x9, #0x1e91, lsl #48\n"
        "autda %0, x9\n"
        : "=r"(upcb)
        :
        : "x8", "x9"
    );
    return upcb;
}

void diag_log_pthread_kill(void *p, const void *uap) {
    int32_t pid = proc_pid_of(p);
    if (pid < 2 || pid > 120) return;
    const uint64_t *args = (const uint64_t *)uap;
    int sig = (int)(int64_t)args[1];
    if (sig != 6) return;
    char *upcb = (char *)current_thread_upcb();
    uint64_t pc = upcb ? *(const uint64_t *)(upcb + 0x108) : 0;
    uint64_t lr = upcb ? *(const uint64_t *)(upcb + 0xf8) : 0;
    uint64_t fp = upcb ? *(const uint64_t *)(upcb + 0xf0) : 0;
    darwin_printf3(k_fmt_pkill, (uint64_t)(uint32_t)pid, (uint64_t)(uint32_t)sig, pc);
    darwin_printf3(k_fmt_uframe, (uint64_t)(uint32_t)pid, 0, lr & 0x0000007fffffffffULL);
    for (int i = 1; i <= 12 && fp && (fp & 7) == 0; i++) {
        uint64_t frame[2] = {0, 0};
        if (copyin(fp, frame, sizeof(frame)) != 0) break;
        darwin_printf3(k_fmt_uframe, (uint64_t)(uint32_t)pid, (uint64_t)i, frame[1] & 0x0000007fffffffffULL);
        if (frame[0] <= fp) break;
        fp = frame[0];
    }
}

__attribute__((naked)) void pthread_kill_diag_trampoline(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-48]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "str  x2, [sp, #32]\n"
        "bl   diag_log_pthread_kill\n"
        "ldr  x2, [sp, #32]\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldp  x29, x30, [sp], #48\n"
        "pacibsp\n"
        "b    pthread_kill_resume\n"
    );
}

/* ============================================================================
 * EL0 ARMv8.4 / ARMv8.5 / ARMv8.6 Instruction Emulator + Exception Logger
 *
 * macOS 27.3 (26C62) targets Apple Silicon M1+ (ARMv8.5-A) and emits ungated
 * FEAT_DIT (`mrs/msr dit`) and FEAT_SB (`sb`) inside libsystem_platform
 * `_timingsafe_enable_if_supported`, plus occasional FEAT_ECV (`cntvctss_el0`),
 * FEAT_FlagM/2, and FEAT_LRCPC2 (`ldapur*`/`stlur*`) instructions across
 * userland. A12Z (Vortex/Tempest) is ARMv8.3-A, so those trap to EL1 with
 * ESR_EC=0x00 (UNCATEGORIZED) or ESR_EC=0x18 (MSR_TRAP) and kill daemons like
 * logd with SIGILL.
 *
 * Emulate those instructions cleanly on arm_saved_state64_t (`state->ss_64`),
 * advance pc by 4, and return directly to EL0. For any unemulated EL0 SIGILL
 * or early-boot SIGTRAP, print a rate-limited one-line diagnostic to UART so
 * faulting PCs are visible immediately.
 * ============================================================================ */
static const char k_fmt_sigill[]  = "[user-sigill] ec=0x%x pc=0x%llx lr=0x%llx insn=0x%08x\n";
static const char k_fmt_sigtrap[] = "[user-sigtrap] esr=0x%x pc=0x%llx lr=0x%llx\n";
static uint32_t g_sigill_log_cnt;
static uint32_t g_sigtrap_log_cnt;

static void darwin_printf4(const char *fmt, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    __asm__ volatile(
        "sub  sp, sp, #32\n"
        "stp  %1, %2, [sp]\n"
        "stp  %3, %4, [sp, #16]\n"
        "mov  x0, %0\n"
        "bl   k_printf\n"
        "add  sp, sp, #32\n"
        :
        : "r"(fmt), "r"(a0), "r"(a1), "r"(a2), "r"(a3)
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
          "x16", "x17", "x30", "memory"
    );
}

static inline uint64_t ss64_get_x(const char *st, uint32_t r, int is_sp) {
    if (r < 31) return *(const uint64_t *)(st + 0x08u + (uint64_t)r * 8u);
    return is_sp ? *(const uint64_t *)(st + 0x100u) : 0ULL;
}

static inline void ss64_set_x(char *st, uint32_t r, uint64_t val) {
    if (r < 31) *(uint64_t *)(st + 0x08u + (uint64_t)r * 8u) = val;
}

union neon_q {
    uint8_t  b[16];
    uint32_t u32[4];
    uint64_t u64[2];
};

static inline void ns64_read_q(const char *st, uint32_t reg, union neon_q *dst) {
    /* XNU fleh_synchronous saves EL0 q0..q31 at arm_context_t + 0x140 and
     * exception_return restores them from the same slot on eret. */
    const volatile uint64_t *src = (const volatile uint64_t *)(st + 0x140u + (uint64_t)(reg & 31u) * 16u);
    dst->u64[0] = src[0];
    dst->u64[1] = src[1];
}

static inline void ns64_write_q(char *st, uint32_t reg, const union neon_q *src) {
    volatile uint64_t *dst = (volatile uint64_t *)(st + 0x140u + (uint64_t)(reg & 31u) * 16u);
    dst[0] = src->u64[0];
    dst[1] = src->u64[1];
}

extern void ml_sign_thread_state(void *st, uint64_t pc, uint64_t cpsr,
                                 uint64_t lr, uint64_t x16, uint64_t x17);

static inline void ss64_finish_emulate(char *st, uint64_t new_pc) {
    *(uint64_t *)(st + 0x108u) = new_pc;
    uint32_t cpsr = *(const uint32_t *)(st + 0x110u);
    uint64_t lr   = *(const uint64_t *)(st + 0xF8u);
    uint64_t x16  = *(const uint64_t *)(st + 0x88u);
    uint64_t x17  = *(const uint64_t *)(st + 0x90u);
    ml_sign_thread_state(st, new_pc, (uint64_t)cpsr, lr, x16, x17);
}

int emulate_armv84_el0(void *state_ptr, uint32_t ec) {
    char *st = (char *)state_ptr;
    uint32_t flavor = *(const uint32_t *)st;
    if (flavor != 0x15u) return 0; /* ARM_SAVED_STATE64 only */
    uint32_t cpsr = *(const uint32_t *)(st + 0x110u);
    if ((cpsr & 0x0Cu) != 0u) return 0; /* EL0 userland only */

    uint64_t pc = *(const uint64_t *)(st + 0x108u);
    uint32_t w = 0;
    if (copyin(pc, &w, 4) != 0) return 0;

    /* 1. FEAT_DIT: mrs Xt, dit / msr dit, Xt / msr dit, #imm */
    if ((w & 0xFFFFFFE0u) == 0xD53B42A0u) {
        ss64_set_x(st, w & 31u, 0ULL);
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }
    if ((w & 0xFFFFFFE0u) == 0xD51B42A0u || (w & 0xFFFFF0FFu) == 0xD503405Fu) {
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }

    /* 2. FEAT_SB: sb (0xD50330FF) */
    if (w == 0xD50330FFu) {
        __asm__ volatile("dsb sy\nisb\n" ::: "memory");
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }

    /* 3. FEAT_ECV: mrs Xt, cntvctss_el0 / cntpctss_el0 */
    if ((w & 0xFFFFFFE0u) == 0xD53BE0C0u || (w & 0xFFFFFFE0u) == 0xD53BE0A0u) {
        uint64_t cnt = 0;
        __asm__ volatile("isb\nmrs %0, cntvct_el0\n" : "=r"(cnt));
        ss64_set_x(st, w & 31u, cnt);
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }

    /* 4. FEAT_FlagM / FEAT_FlagM2: cfinv, axflag, xaflag, rmif, setf8, setf16 */
    if (w == 0xD500401Fu) { /* CFINV */
        *(uint32_t *)(st + 0x110u) = cpsr ^ (1u << 29);
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }
    if (w == 0xD500405Fu) { /* AXFLAG */
        uint32_t z = (cpsr >> 30) & 1u;
        uint32_t c = (cpsr >> 29) & 1u;
        uint32_t v = (cpsr >> 28) & 1u;
        uint32_t nz = z | v;
        uint32_t nc = c & (v ^ 1u);
        cpsr = (cpsr & 0x0FFFFFFFu) | (nz << 30) | (nc << 29);
        *(uint32_t *)(st + 0x110u) = cpsr;
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }
    if (w == 0xD500403Fu) { /* XAFLAG */
        uint32_t z = (cpsr >> 30) & 1u;
        uint32_t c = (cpsr >> 29) & 1u;
        uint32_t nn = (c ^ 1u) & (z ^ 1u);
        uint32_t nz = z & c;
        uint32_t nc = c | z;
        uint32_t nv = (c ^ 1u) & z;
        cpsr = (cpsr & 0x0FFFFFFFu) | (nn << 31) | (nz << 30) | (nc << 29) | (nv << 28);
        *(uint32_t *)(st + 0x110u) = cpsr;
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }
    if ((w & 0xFFE07C10u) == 0xBA000400u) { /* RMIF Xn, #imm6, #mask4 */
        uint32_t rn = (w >> 5) & 31u;
        uint32_t shift = (w >> 15) & 63u;
        uint32_t mask = w & 15u;
        uint64_t val = ss64_get_x(st, rn, 0);
        uint32_t rot = (uint32_t)((shift == 0) ? val : ((val >> shift) | (val << (64u - shift))));
        uint32_t nzcv = (cpsr >> 28) & 15u;
        nzcv = (nzcv & ~mask) | (rot & mask);
        *(uint32_t *)(st + 0x110u) = (cpsr & 0x0FFFFFFFu) | (nzcv << 28);
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }
    if ((w & 0xFFFFBC1Fu) == 0x3A00080Du) { /* SETF8 / SETF16 Wn */
        uint32_t rn = (w >> 5) & 31u;
        int is16 = (int)((w >> 14) & 1u);
        uint32_t v = (uint32_t)ss64_get_x(st, rn, 0);
        uint32_t bits = is16 ? 16u : 8u;
        uint32_t lo = v & ((1u << bits) - 1u);
        uint32_t nn = (lo >> (bits - 1u)) & 1u;
        uint32_t nz = (lo == 0u) ? 1u : 0u;
        uint32_t nv = (((v >> bits) ^ nn) & 1u);
        cpsr = (cpsr & 0x2FFFFFFFu) | (nn << 31) | (nz << 30) | (nv << 28);
        *(uint32_t *)(st + 0x110u) = cpsr;
        ss64_finish_emulate(st, pc + 4u);
        return 1;
    }

    /* 5. FEAT_LRCPC2: STLUR* / LDAPUR* (size 0..3, opc 0..3 != invalid) */
    if ((w & 0x3F200C00u) == 0x19000000u) {
        uint32_t size = (w >> 30) & 3u;
        uint32_t opc = (w >> 22) & 3u;
        if (!(size == 3u && opc >= 2u) && !(size == 2u && opc == 3u)) {
            int64_t imm9 = (int64_t)((w >> 12) & 0x1FFu);
            if (imm9 & 0x100) imm9 -= 0x200;
            uint32_t rn = (w >> 5) & 31u;
            uint32_t rt = w & 31u;
            uint64_t addr = ss64_get_x(st, rn, 1) + (uint64_t)imm9;
            uint64_t nbytes = 1ULL << size;
            if (opc == 0u) {
                /* STLUR{B,H, , } */
                uint64_t v = ss64_get_x(st, rt, 0);
                __asm__ volatile("dmb ish\n" ::: "memory");
                if (copyout(&v, addr, nbytes) != 0) return 0;
            } else {
                /* LDAPUR{B,H, , ,SB,SH,SW} */
                uint64_t v = 0;
                if (copyin(addr, &v, nbytes) != 0) return 0;
                __asm__ volatile("dmb ish\n" ::: "memory");
                if (opc == 2u) {
                    /* sign-extend to 64-bit */
                    uint32_t sh = 64u - (uint32_t)(nbytes * 8u);
                    v = (uint64_t)((int64_t)(v << sh) >> sh);
                } else if (opc == 3u) {
                    /* sign-extend to 32-bit (zero-extended into Xreg) */
                    uint32_t sh = 32u - (uint32_t)(nbytes * 8u);
                    v = (uint64_t)(uint32_t)((int32_t)((uint32_t)v << sh) >> sh);
                }
                ss64_set_x(st, rt, v);
            }
            ss64_finish_emulate(st, pc + 4u);
            return 1;
        }
    }

    /* 6. FEAT_DotProd: UDOT / SDOT (vector & by-element, 2S & 4S) */
    {
        int is_vec = ((w & 0x9FE0FC00u) == 0x0E809400u);
        int is_elm = ((w & 0x9FC0F400u) == 0x0F80E000u);
        if (is_vec || is_elm) {
            uint32_t q  = (w >> 30) & 1u;
            uint32_t u  = (w >> 29) & 1u;
            uint32_t rd = w & 31u;
            uint32_t rn = (w >> 5) & 31u;
            uint32_t rm = (w >> 16) & 31u;
            uint32_t lanes = q ? 4u : 2u;
            union neon_q vd, vn, vm;
            ns64_read_q(st, rd, &vd);
            ns64_read_q(st, rn, &vn);
            ns64_read_q(st, rm, &vm);
            uint32_t elem_off = 0;
            if (is_elm) {
                uint32_t h = (w >> 11) & 1u;
                uint32_t l = (w >> 21) & 1u;
                elem_off = ((h << 1) | l) * 4u;
            }
            for (uint32_t i = 0; i < lanes; i++) {
                uint32_t sum = vd.u32[i];
                uint32_t boff = is_elm ? elem_off : (i * 4u);
                for (uint32_t k = 0; k < 4u; k++) {
                    if (u) {
                        sum += (uint32_t)vn.b[i * 4u + k] * (uint32_t)vm.b[boff + k];
                    } else {
                        int32_t a = (int8_t)vn.b[i * 4u + k];
                        int32_t b = (int8_t)vm.b[boff + k];
                        sum += (uint32_t)(a * b);
                    }
                }
                vd.u32[i] = sum;
            }
            if (!q) { vd.u32[2] = 0u; vd.u32[3] = 0u; }
            ns64_write_q(st, rd, &vd);
            ss64_finish_emulate(st, pc + 4u);
            return 1;
        }
    }

    /* 7. FEAT_SHA3: EOR3, BCAX, RAX1, XAR (ARMv8.2-SHA3; absent on A12Z) */
    if ((w & 0xFF000000u) == 0xCE000000u) {
        int is_eor3 = ((w & 0xFFE08000u) == 0xCE000000u);
        int is_bcax = ((w & 0xFFE08000u) == 0xCE200000u);
        int is_rax1 = ((w & 0xFFE0FC00u) == 0xCE608C00u);
        int is_xar  = ((w & 0xFFE00000u) == 0xCE800000u);
        if (is_eor3 || is_bcax || is_rax1 || is_xar) {
            uint32_t rd = w & 31u;
            uint32_t rn = (w >> 5) & 31u;
            uint32_t rm = (w >> 16) & 31u;
            union neon_q vn, vm, vd;
            ns64_read_q(st, rn, &vn);
            ns64_read_q(st, rm, &vm);
            if (is_eor3 || is_bcax) {
                uint32_t ra = (w >> 10) & 31u;
                union neon_q va;
                ns64_read_q(st, ra, &va);
                for (uint32_t i = 0; i < 2u; i++) {
                    vd.u64[i] = is_eor3 ? (vn.u64[i] ^ vm.u64[i] ^ va.u64[i])
                                        : (vn.u64[i] ^ (vm.u64[i] & ~va.u64[i]));
                }
            } else if (is_rax1) {
                for (uint32_t i = 0; i < 2u; i++) {
                    uint64_t rot = (vm.u64[i] << 1u) | (vm.u64[i] >> 63u);
                    vd.u64[i] = vn.u64[i] ^ rot;
                }
            } else {
                uint32_t imm6 = (w >> 10) & 63u;
                for (uint32_t i = 0; i < 2u; i++) {
                    uint64_t x = vn.u64[i] ^ vm.u64[i];
                    vd.u64[i] = imm6 ? ((x >> imm6) | (x << (64u - imm6))) : x;
                }
            }
            ns64_write_q(st, rd, &vd);
            ss64_finish_emulate(st, pc + 4u);
            return 1;
        }
    }

    /* Unhandled EL0 SIGILL: print rate-limited diagnostic and fall through to XNU */
    if (g_sigill_log_cnt < 40u) {
        g_sigill_log_cnt++;
        uint64_t lr = *(const uint64_t *)(st + 0xF8u);
        darwin_printf4(k_fmt_sigill, (uint64_t)ec, pc, lr & 0x0000007FFFFFFFFFULL, (uint64_t)w);
    }
    return 0;
}

void diag_log_sigtrap(void *state_ptr, uint32_t esr) {
    if (g_sigtrap_log_cnt >= 30u) return;
    const char *st = (const char *)state_ptr;
    if (*(const uint32_t *)st != 0x15u) return;
    if ((*(const uint32_t *)(st + 0x110u) & 0x0Cu) != 0u) return;
    g_sigtrap_log_cnt++;
    uint64_t pc = *(const uint64_t *)(st + 0x108u);
    uint64_t lr = *(const uint64_t *)(st + 0xF8u);
    darwin_printf3(k_fmt_sigtrap, (uint64_t)esr, pc, lr & 0x0000007FFFFFFFFFULL);
}

__attribute__((naked)) void sleh_undef_emulate_trampoline(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-32]!\n"
        "str  x0, [sp, #16]\n"
        "mov  w1, #0\n"
        "bl   emulate_armv84_el0\n"
        "cbnz w0, 1f\n"
        "ldr  x0, [sp, #16]\n"
        "ldp  x29, x30, [sp], #32\n"
        "b    sleh_undef_orig\n"
        "1:\n"
        "ldp  x29, x30, [sp], #32\n"
        "ret\n"
    );
}

__attribute__((naked)) void sleh_msr_trap_trampoline(void) {
    __asm__ volatile(
        "mov  x0, x19\n"
        "mov  w1, #0x18\n"
        "bl   emulate_armv84_el0\n"
        "cbnz w0, 1f\n"
        "ldr  x0, [x19, #0x108]\n"
        "b    sleh_msr_trap_resume\n"
        "1:\n"
        "b    sleh_sync_clean_exit\n"
    );
}

__attribute__((naked)) void sleh_brk_diag_trampoline(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-32]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "bl   diag_log_sigtrap\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldp  x29, x30, [sp], #32\n"
        "b    sleh_brk_orig\n"
    );
}

/* ============================================================================
 * Block userspace RB_PANIC (0x0800) in sys_reboot (#55) so no daemon can halt
 * the live kernel during bring-up; log to UART and return EPERM instead.
 * ============================================================================ */
static const char k_fmt_up[] = "[blocked-userspace-panic] pid=%d opt=0x%x\n";

int reboot_is_userspace_panic(void *p, const void *uap) {
    uint32_t opt = *(const uint32_t *)uap;
    if ((opt & 0x0800u) == 0u) return 0; /* RB_PANIC = 0x0800 */
    int32_t pid = proc_pid_of(p);
    darwin_printf3(k_fmt_up, (uint64_t)(uint32_t)pid, (uint64_t)opt, 0ULL);
    return 1;
}

__attribute__((naked)) void reboot_block_panic_trampoline(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-48]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "str  x2, [sp, #32]\n"
        "bl   reboot_is_userspace_panic\n"
        "cbnz w0, 1f\n"
        "ldr  x2, [sp, #32]\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldp  x29, x30, [sp], #48\n"
        "pacibsp\n"
        "b    reboot_resume\n"
        "1:\n"
        "ldp  x29, x30, [sp], #48\n"
        "mov  w0, #1\n" /* EPERM */
        "ret\n"
    );
}

/* ============================================================================
 * Minimal macOS "Quarantine" MAC policy compatibility shim on __mac_syscall (#381).
 *
 * iPadOS 27.3 (24C69) does not include Quarantine.kext. macOS 27.3 daemons call:
 *   - _qtn_proc_apply_to_self() -> __mac_syscall("Quarantine", 0x57, ...) [cfprefsd exits 254 on ENOENT!]
 *   - responsibility_init()     -> __mac_syscall("Quarantine", 0xb5, ...) [launchd/opendirectoryd ENOPOLICY 103]
 *   - responsibility_set_*()    -> __mac_syscall("Quarantine", 0xb7..0xbb, ...)
 *   - qtn_*_getinfo / getproc   -> __mac_syscall("Quarantine", 0x50/52/54/55/58, ...) -> ENOENT ("not quarantined")
 *   - responsibility_get*()     -> __mac_syscall("Quarantine", 0xb4, ...) -> ENOENT
 * Returns -1 for any non-"Quarantine" policy so Sandbox/AMFI fall through untouched.
 * ============================================================================ */
int mac_syscall_handle_quarantine(const void *uap, int32_t *retval) {
    uint64_t u_policy = *(const uint64_t *)uap;
    if (!u_policy) return -1;
    char first = 0;
    if (copyin(u_policy, &first, 1) != 0 || first != 'Q') return -1;
    char pol[12];
    if (copyin(u_policy, pol, 11) != 0) return -1;
    if (pol[0] != 'Q' || pol[1] != 'u' || pol[2] != 'a' || pol[3] != 'r' ||
        pol[4] != 'a' || pol[5] != 'n' || pol[6] != 't' || pol[7] != 'i' ||
        pol[8] != 'n' || pol[9] != 'e' || pol[10] != '\0') {
        return -1;
    }
    int32_t call = *(const int32_t *)((const char *)uap + 8);
    uint64_t u_arg = *(const uint64_t *)((const char *)uap + 16);
    /*
     * 0xb4: ___qtn_syscall_responsibility_get(pid, &out_pid, &out_flags)
     *   a[0] = sxtw(pid), a[1] = uint64_t *out_pid, a[2] = uint64_t *out_flags
     *   Report every process as self-responsible with flags = 0.
     */
    if (call == 0xb4) {
        if (!u_arg) return 14; /* EFAULT */
        uint64_t a[3];
        if (copyin(u_arg, a, sizeof(a)) != 0) return 14;
        uint64_t rpid = a[0];
        uint64_t zero = 0;
        if (a[1] && copyout(&rpid, a[1], sizeof(rpid)) != 0) return 14;
        if (a[2] && copyout(&zero, a[2], sizeof(zero)) != 0) return 14;
        if (retval) retval[0] = 0;
        return 0;
    }
    /*
     * 0xb6: ___qtn_syscall_responsibility_get3(in_tok, out_tok, out_flags, ...)
     *   a[0] = pid (u32), a[1] = pidversion (u32), a[2] = audit_token_t *out_tok,
     *   a[3] = uint64_t *out_flags (must be zeroed on success; stub stores x2 there).
     *   tccd rejects ENOENT with "Failed to create attribution chain from message."
     *   Return the target process's own 32-byte audit_token_t matching
     *   set_security_token_task_internal so TCC / screencapture work natively.
     */
    if (call == 0xb6) {
        if (!u_arg) return 14; /* EFAULT */
        uint64_t a[24];
        if (copyin(u_arg, a, 4 * sizeof(uint64_t)) != 0) return 14;
        /*
         * responsibility_get_attribution_for_audittoken also invokes 0xb6, passing
         * a[2] == NULL and 24 qwords including output length pointers at indices
         * 3, 6, 8, 12 (&entitlement_len, init 0x4000), 14, and 22.
         * Zero those lengths and return 0 so tccd constructs a valid attribution
         * chain without deserializing 16 KB of zeroed "entitlements" (and without
         * failing on ENOENT).
         */
        int is_attr = (a[2] == 0);
        if (is_attr && copyin(u_arg, a, 24 * sizeof(uint64_t)) != 0) return 14;
        int pid = (int)(uint32_t)a[0];
        uint32_t req_pv = (uint32_t)a[1];
        void *tp = k_proc_find(pid);
        if (!tp) return 3; /* ESRCH */
        uint32_t pv = (uint32_t)k_proc_pidversion(tp);
        if (req_pv != 0 && pv != req_pv) {
            k_proc_rele(tp);
            return 3; /* ESRCH */
        }
        uint64_t zero = 0;
        if (is_attr) {
            k_proc_rele(tp);
            /* Zero team/entitlement/hosted lengths; populate empty NUL strings (len=1)
             * for binary_path (a[3]/a[4]) and signing_id (a[8]/a[9]) so callers like
             * replayd do not pass NULL to +[NSString stringWithUTF8String:]. */
            static const uint8_t zero_idx[4] = { 6, 12, 14, 22 };
            for (int i = 0; i < 4; i++) {
                uint64_t ptr = a[zero_idx[i]];
                if (ptr && copyout(&zero, ptr, sizeof(zero)) != 0) return 14;
            }
            uint64_t one = 1;
            char nul = '\0';
            if (a[3] && a[4]) {
                if (copyout(&nul, a[4], 1) != 0 || copyout(&one, a[3], sizeof(one)) != 0) return 14;
            } else if (a[3] && copyout(&zero, a[3], sizeof(zero)) != 0) {
                return 14;
            }
            if (a[8] && a[9]) {
                if (copyout(&nul, a[9], 1) != 0 || copyout(&one, a[8], sizeof(one)) != 0) return 14;
            } else if (a[8] && copyout(&zero, a[8], sizeof(zero)) != 0) {
                return 14;
            }
            if (retval) retval[0] = 0;
            return 0;
        }
        const uint8_t *cr = (const uint8_t *)proc_ucred(tp);
        const uint8_t *aia = cr ? *(const uint8_t *const *)(cr + 0x80) : (const uint8_t *)0;
        uint32_t auid = aia ? *(const uint32_t *)(aia + 0x00) : 0xffffffffu;
        uint32_t asid = aia ? *(const uint32_t *)(aia + 0x24) : 0u;
        if (asid == 0) {
            asid = proc_get_asid_for_token(tp);
        }
        uint32_t tok[8];
        tok[0] = auid;
        tok[1] = cr ? *(const uint32_t *)(cr + 0x18) : 0u; /* euid */
        tok[2] = cr ? *(const uint32_t *)(cr + 0x28) : 0u; /* egid */
        tok[3] = cr ? *(const uint32_t *)(cr + 0x1c) : 0u; /* ruid */
        tok[4] = cr ? *(const uint32_t *)(cr + 0x68) : 0u; /* rgid */
        tok[5] = (uint32_t)pid;
        tok[6] = asid;
        tok[7] = pv;
        k_proc_rele(tp);
        if (a[2] && copyout(tok, a[2], sizeof(tok)) != 0) return 14;
        if (a[3] && copyout(&zero, a[3], sizeof(zero)) != 0) return 14;
        if (retval) retval[0] = 0;
        return 0;
    }
    /*
     * 0x54 / 0x55: _qtn_proc_init_with_self / _pid (getprocinfo).
     *   Caller pre-zeroes its stack output struct; returning 0 yields a clean
     *   unquarantined qtn_proc_t so iconservicesagent enables quarantine cleanly.
     * 0x50/0x52/0x58: file/path quarantine queries -> ENOENT ("not quarantined").
     */
    if (call == 0x50 || call == 0x52 || call == 0x58) {
        return ENOENT;
    }
    if (retval) retval[0] = 0;
    return 0;
}

__attribute__((naked)) void mac_syscall_quarantine_trampoline(void) {
    __asm__ volatile(
        "stp  x29, x30, [sp, #-48]!\n"
        "stp  x0, x1, [sp, #16]\n"
        "str  x2, [sp, #32]\n"
        "mov  x0, x1\n"
        "mov  x1, x2\n"
        "bl   mac_syscall_handle_quarantine\n"
        "cmn  w0, #1\n"
        "b.ne 1f\n"
        "ldr  x2, [sp, #32]\n"
        "ldp  x0, x1, [sp, #16]\n"
        "ldp  x29, x30, [sp], #48\n"
        "pacibsp\n"
        "b    mac_syscall_resume\n"
        "1:\n"
        "ldp  x29, x30, [sp], #48\n"
        "ret\n"
    );
}

/* ============================================================================
 * Minimal macOS identitysvc (#293) syscall (CONFIG_EXT_RESOLVER).
 *
 * Without #293, opendirectoryd tight-loops trying to register/poll external
 * identity lookups, saturating CPU and flooding logd. KAUTH_EXTLOOKUP_WORKER
 * blocks interruptibly via bsd_sleep0 until deregistered or signaled.
 * ============================================================================ */
static uint32_t g_idsvc_chan;
static uint32_t g_idsvc_cache_sizes[2]; /* [0]=group_size, [1]=id_size */

int cave_identitysvc(void *p, void *uap, int32_t *retval) {
    (void)p;
    const uint64_t *args = (const uint64_t *)uap;
    uint32_t opcode = (uint32_t)args[0];
    uint64_t u_msg  = args[1];

    if (opcode == 0u /* KAUTH_EXTLOOKUP_REGISTER */ ||
        opcode == 1u /* KAUTH_EXTLOOKUP_RESULT */) {
        if (retval) retval[0] = 0;
        return 0;
    }
    if (opcode == 2u /* KAUTH_EXTLOOKUP_WORKER */) {
        /* Sleep interruptibly at 0% CPU until deregister or termination signal. */
        int err = bsd_sleep0(&g_idsvc_chan, PZERO | PCATCH, "kauth_idsvc", 0, (void *)0, (void *)0);
        if (retval) retval[0] = 0;
        return err ? err : 4 /* EINTR */;
    }
    if (opcode == 4u /* KAUTH_EXTLOOKUP_DEREGISTER */) {
        bsd_wakeup(&g_idsvc_chan);
        if (retval) retval[0] = 0;
        return 0;
    }
    if (opcode == 8u /* KAUTH_GET_CACHE_SIZES */) {
        if (!u_msg) return EFAULT;
        uint32_t sz[2];
        sz[0] = g_idsvc_cache_sizes[0] ? g_idsvc_cache_sizes[0] : 512u;
        sz[1] = g_idsvc_cache_sizes[1] ? g_idsvc_cache_sizes[1] : 1024u;
        int err = copyout(sz, u_msg, sizeof(sz));
        if (err) return err;
        if (retval) retval[0] = 0;
        return 0;
    }
    if (opcode == 16u /* KAUTH_SET_CACHE_SIZES */) {
        if (!u_msg) return EFAULT;
        uint32_t sz[2];
        int err = copyin(u_msg, sz, sizeof(sz));
        if (err) return err;
        g_idsvc_cache_sizes[0] = sz[0];
        g_idsvc_cache_sizes[1] = sz[1];
        if (retval) retval[0] = 0;
        return 0;
    }
    return EINVAL;
}

/* ============================================================================
 * AppleSEPKeyStore session keybag handle (-3) helper.
 *
 * Returns the calling process's BSM audit UID (auid) so AKS maps handle -3 to
 * -auid (matching macOS libaks) instead of iOS persona_id (-1 -> 0xe00002c2).
 * Returns 0 for root/system daemons (unset auid) so AKS falls back to device bag 0.
 * ============================================================================ */
uint32_t aks_get_session_auid(void) {
    void *thread;
    __asm__ volatile("mrs %0, tpidr_el1" : "=r"(thread));
    if (!thread) return 0u;
    void *task = k_get_threadtask(thread);
    if (!task || task == k_kernel_task_ptr[0]) return 0u;
    void *p = k_get_bsdtask_info(task);
    if (!p) return 0u;
    uint32_t auid = DEFAULT_AUID;
    proc_get_audit(p, &auid, (uint32_t *)0, (uint64_t *)0);
    if (auid == DEFAULT_AUID || auid == 0u) return 0u;
    return auid;
}

/* ============================================================================
 * IOAccessoryManagerUserClient::extConfigurePower wrapper.
 *
 * Port-USB-C@1 (AppleTCControllerType1, IOAccessoryManagerType == 0x4003) stays
 * stuck in IOPM transition (busy > 0) while wired to a host Mac, so calling
 * configureAccessoryPower() on it blocks accessoryd forever in uninterruptible
 * sleep (Us) before it reaches Port-Smart Connector@1 (0x2002 / Magic Keyboard).
 * Return kIOReturnSuccess (0) for 0x4003 and forward all other managers.
 * ============================================================================ */
int ioacc_configure_power_wrap(void *mgr, uint32_t mode) {
    if (!mgr) return 0;
    uint64_t vt = *(volatile uint64_t *)mgr;
    uint64_t vt_ctx = ((uint64_t)mgr & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
    __asm__ volatile("autda %0, %1" : "+r"(vt) : "r"(vt_ctx));
    uint64_t slot = vt + 0x620ULL;
    uint64_t fn = *(volatile uint64_t *)slot;
    uint64_t fn_ctx = (slot & 0x0000ffffffffffffULL) | (0xdf7fULL << 48);
    register uint64_t x0_val __asm__("x0") = (uint64_t)mgr;
    register uint64_t x16_val __asm__("x16") = fn;
    register uint64_t x17_val __asm__("x17") = fn_ctx;
    __asm__ volatile("blraa %1, %2"
                     : "+r"(x0_val)
                     : "r"(x16_val), "r"(x17_val)
                     : "x1", "x2", "x3", "x4", "x5", "x6", "x7",
                       "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
                       "x30", "memory");
    if ((uint32_t)x0_val == 0x4003u) return 0;
    return ioacc_configure_power_orig(mgr, mode);
}
