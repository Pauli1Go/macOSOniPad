/*
 * bt_btsync.c — Enable Broadcom BD_VSC_OP_BT_SYNC (0x16) in macOS bluetoothd.
 *
 * macOS 27.3 (26C62) bluetoothd zeroes out BTChipController::vsc_table[0x16]
 * (BD_VSC_OP_BT_SYNC) at init, causing Apple Pencil 2 hardware piconet clock
 * sync (HCI VSC 0xFD73) to fail with "VSC BD_VSC_OP_BT_SYNC, not supported".
 *
 * Loaded strictly via DYLD_INSERT_LIBRARIES in com.apple.bluetoothd.plist so
 * /usr/sbin/bluetoothd remains unmodified on disk (preserving its Apple cdhash
 * for System Keychain ACLs).
 */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <mach-o/dyld.h>
#include <os/log.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

/*
 * Suppress bluetoothd's "Bluetooth LE HID Activity" IOPMAssertionDeclareUserActivity
 * calls, which otherwise fire 20-30 ms into system sleep when Apple Pencil 2 is
 * paired/connected and immediately abort sleep back to FullWake. Real user input
 * (Magic Mouse/Keyboard/Trackpad/Touch) already declares activity via WindowServer.
 */
#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { \
        const void *replacement; \
        const void *replacee; \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(unsigned long)&_replacement, \
        (const void *)(unsigned long)&_replacee \
    };

static IOReturn my_IOPMAssertionDeclareUserActivity(CFStringRef AssertionName,
                                                    IOPMUserActiveType userType,
                                                    IOPMAssertionID *AssertionID) {
    if (AssertionName && CFEqual(AssertionName, CFSTR("Bluetooth LE HID Activity"))) {
        if (AssertionID) *AssertionID = 0;
        return kIOReturnSuccess;
    }
    return IOPMAssertionDeclareUserActivity(AssertionName, userType, AssertionID);
}
DYLD_INTERPOSE(my_IOPMAssertionDeclareUserActivity, IOPMAssertionDeclareUserActivity)

/* macOS 27.3 (26C62) arm64e /usr/sbin/bluetoothd offsets from Mach-O header */
#define BTD_CHIP_CTRL_SINGLETON_OFF 0xbc66b8ULL
#define BTD_CHIP_ID_OFF             0x368ULL
#define BTD_VSC_TABLE_OFF           0xa8ULL
#define BTD_VSC_OP_BT_SYNC          0x16u

static void *btsync_thread(void *arg) {
    (void)arg;
    os_log_t log = os_log_create("com.macosonipad.btsync", "init");

    uintptr_t bt_base = 0;
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "/bluetoothd")) {
            bt_base = (uintptr_t)_dyld_get_image_header(i);
            break;
        }
    }
    if (!bt_base) return NULL;

    volatile uintptr_t *singleton_ptr =
        (volatile uintptr_t *)(bt_base + BTD_CHIP_CTRL_SINGLETON_OFF);

    for (;;) {
        uintptr_t ctrl = *singleton_ptr;
        if (ctrl > 0x100000000ULL) {
            volatile uint32_t *chip_id = (volatile uint32_t *)(ctrl + BTD_CHIP_ID_OFF);
            volatile uint8_t *vsc_table = (volatile uint8_t *)(ctrl + BTD_VSC_TABLE_OFF);
            if (*chip_id != 0 && vsc_table[1] == 1 && vsc_table[BTD_VSC_OP_BT_SYNC] == 0) {
                vsc_table[BTD_VSC_OP_BT_SYNC] = 1;
                os_log(log, "Enabled BD_VSC_OP_BT_SYNC on BTChipController (chip_id=%u)",
                       *chip_id);
                /* Keep monitoring at low cadence in case controller re-inits after sleep/reset. */
                usleep(500000);
                continue;
            }
        }
        usleep(20000);
    }
    return NULL;
}

__attribute__((constructor))
static void init_btsync(void) {
    pthread_t th;
    if (pthread_create(&th, NULL, btsync_thread, NULL) == 0) {
        pthread_detach(th);
    }
}
