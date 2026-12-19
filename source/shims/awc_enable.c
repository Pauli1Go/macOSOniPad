// Enable Bluetooth/non-airplane context and HIGH inductive power on Port-Inductive@101
// (primary port 257) so AWCSKext / Scorpius detects and attaches Apple Pencil 2.
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <IOKit/IOKitLib.h>

typedef io_service_t (*get_svc_fn)(int);
typedef IOReturn (*cfg_pwr_fn)(io_connect_t, uint32_t);
typedef IOReturn (*allow_feat_fn)(io_connect_t, uint32_t);

int main(int argc, char **argv) {
    void *h = dlopen("/usr/lib/libIOAccessoryManager.dylib", RTLD_NOW);
    if (!h) {
        fprintf(stderr, "awc_enable: dlopen failed: %s\n", dlerror());
        return 1;
    }
    get_svc_fn get_svc = (get_svc_fn)dlsym(h, "IOAccessoryManagerGetServiceWithPrimaryPort");
    cfg_pwr_fn cfg_pwr = (cfg_pwr_fn)dlsym(h, "IOAccessoryManagerConfigurePower");
    allow_feat_fn allow_feat = (allow_feat_fn)dlsym(h, "IOAccessoryManagerAllowFeatures");
    if (!get_svc || !cfg_pwr || !allow_feat) {
        fprintf(stderr, "awc_enable: missing libIOAccessoryManager symbols\n");
        return 1;
    }
    int port = argc > 1 ? atoi(argv[1]) : 257;
    uint32_t mask = argc > 2 ? (uint32_t)strtoul(argv[2], NULL, 0) : 0xF0000u;
    uint32_t pwr = argc > 3 ? (uint32_t)strtoul(argv[3], NULL, 0) : 3u;

    io_service_t svc = get_svc(port);
    if (!svc) {
        fprintf(stderr, "awc_enable: no IOAccessoryManager service for port %d\n", port);
        return 1;
    }
    io_connect_t conn = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "awc_enable: IOServiceOpen(%d) failed: 0x%x\n", port, kr);
        IOObjectRelease(svc);
        return 1;
    }
    kern_return_t kr_f = allow_feat(conn, mask);
    kern_return_t kr_p = cfg_pwr(conn, pwr);
    printf("awc_enable: port=%d allow(0x%x)=0x%x power(%u)=0x%x\n", port, mask, kr_f, pwr, kr_p);
    IOServiceClose(conn);
    IOObjectRelease(svc);
    return (kr_f == KERN_SUCCESS && kr_p == KERN_SUCCESS) ? 0 : 1;
}
