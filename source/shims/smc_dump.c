/*
 * smc_dump.c - Minimal AppleSMC key reader for battery/charger diagnostics.
 *
 * Queries AppleSMCClient selector 2 (kSMCHandleYPCEvent) via IOKit and dumps
 * key counts, battery/charger keys (BPCC, CHCC, BNum, BBIN, B0*, CH0*), and
 * scans the SMC key index for B/C-prefixed keys.
 */

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint32_t key;
    struct {
        uint8_t major;
        uint8_t minor;
        uint8_t build;
        uint8_t reserved;
        uint16_t release;
    } vers;
    struct {
        uint16_t version;
        uint16_t length;
        uint32_t cpuPLimit;
        uint32_t gpuPLimit;
        uint32_t memPLimit;
    } pLimitData;
    struct {
        uint32_t dataSize;
        uint32_t dataType;
        uint8_t dataAttributes;
    } keyInfo;
    uint8_t result;
    uint8_t status;
    uint8_t data8;
    uint32_t data32;
    uint8_t bytes[32];
} SMCParamStruct;

static uint32_t fcc(const char *s) {
    return ((uint32_t)(uint8_t)s[0] << 24) |
           ((uint32_t)(uint8_t)s[1] << 16) |
           ((uint32_t)(uint8_t)s[2] << 8) |
           ((uint32_t)(uint8_t)s[3]);
}

static void fmt_fcc(uint32_t v, char out[5]) {
    out[0] = (char)((v >> 24) & 0xff);
    out[1] = (char)((v >> 16) & 0xff);
    out[2] = (char)((v >> 8) & 0xff);
    out[3] = (char)(v & 0xff);
    out[4] = '\0';
}

static int smc_call(io_connect_t conn, const SMCParamStruct *in, SMCParamStruct *out) {
    size_t osz = sizeof(*out);
    memset(out, 0, sizeof(*out));
    return IOConnectCallStructMethod(conn, 2, in, sizeof(*in), out, &osz);
}

static void dump_key(io_connect_t conn, const char *name) {
    SMCParamStruct in, out;
    memset(&in, 0, sizeof(in));
    in.key = fcc(name);
    in.data8 = 9; /* kSMCGetKeyInfo */
    int kr = smc_call(conn, &in, &out);
    if (kr != 0 || out.result != 0) {
        printf("%-5s info kr=0x%x res=0x%02x\n", name, kr, out.result);
        return;
    }
    uint32_t sz = out.keyInfo.dataSize;
    char ts[5];
    fmt_fcc(out.keyInfo.dataType, ts);

    memset(&in, 0, sizeof(in));
    in.key = fcc(name);
    in.keyInfo.dataSize = sz;
    in.data8 = 5; /* kSMCReadKey */
    kr = smc_call(conn, &in, &out);
    printf("%-5s [%s %2u] res=0x%02x ", name, ts, sz, out.result);
    if (kr == 0 && out.result == 0) {
        for (uint32_t i = 0; i < sz && i < 32; i++) {
            printf("%02x ", out.bytes[i]);
        }
        if (sz == 2) {
            uint16_t be = (uint16_t)((out.bytes[0] << 8) | out.bytes[1]);
            uint16_t le = (uint16_t)((out.bytes[1] << 8) | out.bytes[0]);
            printf("(be=%u le=%u)", be, le);
        } else if (sz == 4) {
            uint32_t be = ((uint32_t)out.bytes[0] << 24) | ((uint32_t)out.bytes[1] << 16) |
                          ((uint32_t)out.bytes[2] << 8) | out.bytes[3];
            uint32_t le = ((uint32_t)out.bytes[3] << 24) | ((uint32_t)out.bytes[2] << 16) |
                          ((uint32_t)out.bytes[1] << 8) | out.bytes[0];
            printf("(be=%u le=%u)", be, le);
        }
    }
    printf("\n");
}

int main(int argc, char **argv) {
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleSMC"));
    if (!svc) {
        fprintf(stderr, "AppleSMC service not found\n");
        return 1;
    }
    io_connect_t conn = 0;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "IOServiceOpen(AppleSMC) failed: 0x%x\n", kr);
        return 1;
    }

    if (argc > 1) {
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--list") == 0) {
                for (uint32_t idx = 0; idx < 2048; idx++) {
                    SMCParamStruct in, out;
                    memset(&in, 0, sizeof(in));
                    in.data8 = 8; /* kSMCGetKeyFromIndex */
                    in.data32 = idx;
                    if (smc_call(conn, &in, &out) != 0 || out.result != 0) break;
                    char ks[5];
                    fmt_fcc(out.key, ks);
                    printf("%4u: %s\n", idx, ks);
                }
            } else if (strlen(argv[i]) == 4) {
                dump_key(conn, argv[i]);
            }
        }
        IOServiceClose(conn);
        return 0;
    }

    static const char *keys[] = {
        "#KEY", "BPCC", "CHCC", "BNum", "BBIN", "BATP", "BSCL",
        "B0FC", "B0RM", "B0RS", "B0AV", "B0AC", "B0CT", "BRSC",
        "CH0B", "CH0C", "CH0I", "CH0J", "AC-W", "AC-N", "AP-N", "AY-N",
        NULL
    };
    for (int i = 0; keys[i]; i++) {
        dump_key(conn, keys[i]);
    }
    IOServiceClose(conn);
    return 0;
}
