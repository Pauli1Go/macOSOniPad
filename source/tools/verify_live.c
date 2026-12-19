/*
 * verify_live.c — Quick live-boot smoke test for macOS on iPad (A12Z).
 *
 * Build (on host):
 *   clang -arch arm64 -Wall -Wextra -O2 tools/verify_live.c -o /tmp/verify_live -ldl
 *   codesign -f -s - /tmp/verify_live
 */

#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

extern int csr_get_active_config(uint32_t *config);
extern int csr_check(uint32_t mask);

struct mbuf {
    long mtype;
    char text[32];
};

int main(void) {
    printf("[1] AD-HOC EXEC: OK (pid=%d)\n", getpid());

    uint32_t cfg = 0;
    int rc = csr_get_active_config(&cfg);
    int c10 = csr_check(0x10);
    int c02 = csr_check(0x02);
    errno = 0;
    long bad_op = syscall(483, 99, &cfg, sizeof(cfg));
    printf("[2] CSR: rc=%d cfg=0x%08x check(0x10)=%d check(0x02)=%d bad_op=%ld(errno=%d)\n",
           rc, cfg, c10, c02, bad_op, errno);

    int qid = msgget(IPC_PRIVATE, 0600 | IPC_CREAT);
    if (qid >= 0) {
        struct mbuf s = { 7, "hello_sysv_msg" };
        struct mbuf r = { 0 };
        int s1 = msgsnd(qid, &s, 14, 0);
        ssize_t n = msgrcv(qid, &r, sizeof(r.text), 7, 0);
        struct msqid_ds ds = { 0 };
        int st = msgctl(qid, IPC_STAT, &ds);
        int rm = msgctl(qid, IPC_RMID, NULL);
        printf("[3] SYSV MSG: qid=%d snd=%d rcv=%zd mtype=%ld text=%.*s stat=%d(qnum=%lu) rmid=%d\n",
               qid, s1, n, r.mtype, (int)(n > 0 ? n : 0), r.text, st, (unsigned long)ds.msg_qnum, rm);
    } else {
        printf("[3] SYSV MSG: FAILED errno=%d (%s)\n", errno, strerror(errno));
    }

    off_t slen = 0;
    errno = 0;
    int sf = sendfile(0, 1, 0, &slen, NULL, 1 /* invalid flags */);
    printf("[4] SENDFILE(flags=1): rc=%d errno=%d (expect -1, 22 EINVAL)\n", sf, errno);

    void *lq = dlopen("/usr/lib/system/libquarantine.dylib", RTLD_LAZY);
    if (lq) {
        void *(*qalloc)(void) = dlsym(lq, "_qtn_file_alloc");
        int (*qinit)(void *, const char *) = dlsym(lq, "_qtn_file_init_with_path");
        void (*qfree)(void *) = dlsym(lq, "_qtn_file_free");
        void *qf = qalloc();
        errno = 0;
        int qrc = qinit(qf, "/tmp/verify_live");
        printf("[5] QUARANTINE: rc=%d errno=%d (expect -1, 93 ENOATTR)\n", qrc, errno);
        qfree(qf);
    }

    void *mkb = dlopen("/System/Library/PrivateFrameworks/MobileKeyBag.framework/MobileKeyBag", RTLD_LAZY);
    if (mkb) {
        int (*usb)(void) = dlsym(mkb, "MKBDeviceUnlockedSinceBoot");
        if (usb) printf("[6] MKBDeviceUnlockedSinceBoot: %d (expect 1)\n", usb());
    }
    return 0;
}
