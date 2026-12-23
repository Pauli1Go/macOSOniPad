/*
 * ipad_buttond.c — Intercept iPad AppleM68Buttons hardware button chords.
 *
 * AppleM68Buttons is an IOHIDEventService (not an IOHIDDevice), so IOHIDManager
 * does not receive its button presses. Use IOHIDEventSystemClient (Monitor=1)
 * with kIOHIDEventTypeKeyboard to watch Consumer page (0x0C) events:
 *   - Volume Up   (0x0C:0xE9)
 *   - Power/Hold  (0x0C:0x30)
 *
 * When both are pressed within 400 ms, spawns `/usr/sbin/screencapture` in the
 * active console user's GUI session via `launchctl asuser`.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOMessage.h>
#include <IOKit/IOReturn.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <dispatch/dispatch.h>
#include <mach/mach_time.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

/* Private IOHIDEventSystemClient / IOHIDEvent SPI (matches mt_probe.m). */
typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef struct __IOHIDEvent *IOHIDEventRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;
typedef void (*IOHIDEventSystemClientEventCallback)(
    void *target, void *refcon, IOHIDServiceClientRef service, IOHIDEventRef event);

extern IOHIDEventSystemClientRef IOHIDEventSystemClientCreateWithType(
    CFAllocatorRef allocator, int clientType, CFDictionaryRef attributes);
extern void IOHIDEventSystemClientSetMatching(
    IOHIDEventSystemClientRef client, CFDictionaryRef match);
extern void IOHIDEventSystemClientRegisterEventCallback(
    IOHIDEventSystemClientRef client, IOHIDEventSystemClientEventCallback cb,
    void *target, void *refcon);
extern void IOHIDEventSystemClientScheduleWithRunLoop(
    IOHIDEventSystemClientRef client, CFRunLoopRef runloop, CFStringRef mode);
extern CFArrayRef IOHIDEventSystemClientCopyServices(IOHIDEventSystemClientRef client);

extern uint32_t IOHIDEventGetType(IOHIDEventRef event);
extern CFIndex IOHIDEventGetIntegerValue(IOHIDEventRef event, uint32_t field);

#define kIOHIDEventSystemClientTypeMonitor 1
#define kIOHIDEventTypeKeyboard            3
#define kIOHIDEventFieldKeyboardUsagePage  ((3u << 16) | 0u)
#define kIOHIDEventFieldKeyboardUsage      ((3u << 16) | 1u)
#define kIOHIDEventFieldKeyboardDown       ((3u << 16) | 2u)

#define USAGE_PAGE_CONSUMER 0x0C
#define USAGE_POWER         0x30
#define USAGE_VOL_UP        0xE9

#define CHORD_WINDOW_NS     (400ULL * 1000000ULL)
#define COOLDOWN_NS         (1200ULL * 1000000ULL)
#define SHORT_PRESS_MAX_NS  (1000ULL * 1000000ULL)
#define SLEEP_COOLDOWN_NS   (2500ULL * 1000000ULL)
#define WAKE_GRACE_NS       (3000ULL * 1000000ULL)
#define SLEEP_HOLD_NS       (5500LL * 1000000LL)

static mach_timebase_info_data_t g_tb;
static io_connect_t g_pm_root = 0;
static bool g_in_sleep = false;
static uint64_t g_last_wake_ts = 0;
static bool g_volup_down = false;
static bool g_power_down = false;
static bool g_power_chord_used = false;
static uint64_t g_volup_ts = 0;
static uint64_t g_power_ts = 0;
static uint64_t g_last_shot_ts = 0;
static uint64_t g_last_sleep_ts = 0;

static void wake_display(void) {
    IOPMAssertionID aid = 0;
    IOPMAssertionDeclareUserActivity(CFSTR("iPadWake"), kIOPMUserActiveLocal, &aid);
}

static uint64_t now_ns(void) {
    return mach_absolute_time() * g_tb.numer / g_tb.denom;
}

static void on_power_msg(void *refcon, io_service_t service, natural_t msg_type, void *msg_arg) {
    (void)refcon;
    (void)service;
    switch (msg_type) {
    case kIOMessageCanSystemSleep:
        IOAllowPowerChange(g_pm_root, (long)msg_arg);
        break;
    case kIOMessageSystemWillSleep:
        g_in_sleep = true;
        g_power_down = false;
        g_power_chord_used = true;
        /* powerd blocks dark wake -> sleep for 5 s after this message. The iPadOS kernel answers
         * that with a full wake instead of waiting, so keep it here until the block is gone.
         * The display is already off. The kernel waits up to 7 s. */
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, SLEEP_HOLD_NS), dispatch_get_main_queue(), ^{
            IOAllowPowerChange(g_pm_root, (long)msg_arg);
        });
        break;
    case kIOMessageSystemWillPowerOn:
        g_in_sleep = false;
        g_last_wake_ts = now_ns();
        g_power_down = false;
        g_power_chord_used = true;
        break;
    case kIOMessageSystemHasPoweredOn: {
        g_in_sleep = false;
        g_last_wake_ts = now_ns();
        g_power_down = false;
        g_power_chord_used = true;
        wake_display();
        break;
    }
    default:
        break;
    }
}

static uid_t console_uid(void) {
    struct stat st;
    if (stat("/dev/console", &st) == 0 && st.st_uid >= 500) {
        return st.st_uid;
    }
    return 501;
}

static void trigger_screenshot(void) {
    uid_t uid = console_uid();
    time_t t = time(NULL);
    struct tm tm_now;
    localtime_r(&t, &tm_now);

    struct passwd *pw = getpwuid(uid);
    if (!pw || !pw->pw_name || !pw->pw_dir) {
        fprintf(stderr, "ipad_buttond: no account for uid %u, screenshot skipped\n", (unsigned)uid);
        fflush(stderr);
        return;
    }
    char user[256];
    snprintf(user, sizeof(user), "%s", pw->pw_name);

    char path[1024];
    snprintf(path, sizeof(path),
             "%s/Desktop/Screenshot %04d-%02d-%02d at %02d.%02d.%02d.png",
             pw->pw_dir, tm_now.tm_year + 1900, tm_now.tm_mon + 1, tm_now.tm_mday,
             tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec);

    char uid_str[32];
    snprintf(uid_str, sizeof(uid_str), "%u", (unsigned)uid);

    char *argv[] = {
        "/bin/launchctl",
        "asuser",
        uid_str,
        "/usr/bin/sudo",
        "-u",
        user,
        "/usr/sbin/screencapture",
        path,
        NULL,
    };

    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], NULL, NULL, argv, environ);
    fprintf(stderr, "ipad_buttond: screenshot -> %s (rc=%d pid=%d)\n", path, rc, pid);
    fflush(stderr);
}

static void trigger_sleep(void) {
    char *argv[] = { "/usr/bin/pmset", "sleepnow", NULL };
    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], NULL, NULL, argv, environ);
    fprintf(stderr, "ipad_buttond: power button -> pmset sleepnow (rc=%d pid=%d)\n", rc, pid);
    fflush(stderr);
}

static void on_hid_event(void *target, void *refcon, IOHIDServiceClientRef service, IOHIDEventRef event) {
    (void)target;
    (void)refcon;
    (void)service;
    if (!event || IOHIDEventGetType(event) != kIOHIDEventTypeKeyboard) return;

    uint32_t page = (uint32_t)IOHIDEventGetIntegerValue(event, kIOHIDEventFieldKeyboardUsagePage);
    uint32_t usage = (uint32_t)IOHIDEventGetIntegerValue(event, kIOHIDEventFieldKeyboardUsage);
    CFIndex down = IOHIDEventGetIntegerValue(event, kIOHIDEventFieldKeyboardDown);

    if (page != USAGE_PAGE_CONSUMER) return;

    uint64_t ts = now_ns();
    if (usage == USAGE_VOL_UP) {
        g_volup_down = (down != 0);
        if (g_volup_down) g_volup_ts = ts;
    } else if (usage == USAGE_POWER) {
        bool now_down = (down != 0);
        if (now_down && g_in_sleep) wake_display();
        if (now_down && !g_power_down) {
            g_power_ts = ts;
            g_power_chord_used = false;
        } else if (!now_down && g_power_down) {
            uint64_t held = (ts >= g_power_ts) ? (ts - g_power_ts) : 0;
            bool in_wake_grace = g_in_sleep ||
                (g_last_wake_ts != 0 && ts >= g_last_wake_ts && (ts - g_last_wake_ts) < WAKE_GRACE_NS);
            if (!in_wake_grace && !g_power_chord_used && !g_volup_down &&
                held <= SHORT_PRESS_MAX_NS &&
                (g_last_sleep_ts == 0 || (ts - g_last_sleep_ts) >= SLEEP_COOLDOWN_NS)) {
                g_last_sleep_ts = ts;
                trigger_sleep();
            }
        }
        g_power_down = now_down;
    } else {
        return;
    }

    if (g_volup_down && g_power_down) {
        uint64_t diff = (g_volup_ts > g_power_ts) ? (g_volup_ts - g_power_ts) : (g_power_ts - g_volup_ts);
        if (diff <= CHORD_WINDOW_NS && (ts - g_last_shot_ts) >= COOLDOWN_NS) {
            g_last_shot_ts = ts;
            g_power_chord_used = true;
            trigger_screenshot();
        }
    }
}

int main(void) {
    mach_timebase_info(&g_tb);
    signal(SIGCHLD, SIG_IGN);

    IONotificationPortRef pm_port = NULL;
    io_object_t pm_notifier = 0;
    g_pm_root = IORegisterForSystemPower(NULL, &pm_port, on_power_msg, &pm_notifier);
    if (g_pm_root && pm_port) {
        CFRunLoopAddSource(CFRunLoopGetCurrent(),
                           IONotificationPortGetRunLoopSource(pm_port),
                           kCFRunLoopDefaultMode);
    }

    int page = USAGE_PAGE_CONSUMER;
    int usage = 0x01;
    CFNumberRef cf_page = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &page);
    CFNumberRef cf_usage = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &usage);
    const void *keys[] = { CFSTR("PrimaryUsagePage"), CFSTR("PrimaryUsage") };
    const void *vals[] = { cf_page, cf_usage };
    CFDictionaryRef match = CFDictionaryCreate(
        kCFAllocatorDefault, keys, vals, 2,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

    /* Wait until IOHIDEventSystem has enumerated AppleM68Buttons (>= 1 consumer service),
     * avoiding the early-boot race where Monitor connects before WindowServer/hidd is ready. */
    IOHIDEventSystemClientRef client = NULL;
    CFIndex matched = 0;
    for (int i = 0; i < 90; i++) {
        IOHIDEventSystemClientRef c = IOHIDEventSystemClientCreateWithType(
            kCFAllocatorDefault, kIOHIDEventSystemClientTypeMonitor, NULL);
        if (c) {
            IOHIDEventSystemClientSetMatching(c, match);
            CFArrayRef svcs = IOHIDEventSystemClientCopyServices(c);
            matched = svcs ? CFArrayGetCount(svcs) : 0;
            if (svcs) CFRelease(svcs);
            if (matched > 0 || i == 89) {
                client = c;
                break;
            }
            CFRelease(c);
        }
        sleep(1);
    }
    if (!client) {
        fprintf(stderr, "ipad_buttond: IOHIDEventSystemClientCreateWithType(Monitor) failed\n");
        CFRelease(match);
        CFRelease(cf_page);
        CFRelease(cf_usage);
        return 1;
    }

    IOHIDEventSystemClientRegisterEventCallback(client, on_hid_event, NULL, NULL);
    IOHIDEventSystemClientScheduleWithRunLoop(client, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);

    fprintf(stderr, "ipad_buttond: Monitor active, matched %ld consumer service(s)\n", (long)matched);
    fflush(stderr);

    CFRelease(match);
    CFRelease(cf_page);
    CFRelease(cf_usage);

    CFRunLoopRun();
    return 0;
}
