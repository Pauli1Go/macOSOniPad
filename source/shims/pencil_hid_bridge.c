/*
 * pencil_hid_bridge.c — Bridge Apple Pencil 2 stylus IOHIDEventSystemClient
 * events to a standard macOS USB HID Pen (IOHIDUserDevice, UsagePage=0x0D
 * Usage=0x02 Pen / 0x20 Stylus).
 *
 * macOS WindowServer/SkyLight drops iOS-style parser-type=4 stylus digitizer
 * events, but natively translates standard HID Pen reports into pointer
 * movement + NSEventTypeTabletPoint with full TipPressure and X/Y Tilt across
 * Preview, Freeform, Notes, Safari, and all AppKit/CoreGraphics apps.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOReturn.h>
#include <IOKit/hid/IOHIDKeys.h>
#include <IOKit/hid/IOHIDManager.h>
#include <IOKit/hidsystem/IOHIDUserDevice.h>
#include <dispatch/dispatch.h>
#include <mach/mach_time.h>
#include <math.h>
#include <os/log.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Private IOHIDEventSystemClient / IOHIDEvent SPI */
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
extern CFTypeRef IOHIDServiceClientCopyProperty(IOHIDServiceClientRef service, CFStringRef key);
extern Boolean IOHIDServiceClientSetProperty(IOHIDServiceClientRef service, CFStringRef key, CFTypeRef value);

extern uint32_t IOHIDEventGetType(IOHIDEventRef event);
extern uint64_t IOHIDEventGetTimeStamp(IOHIDEventRef event);
extern CFIndex IOHIDEventGetIntegerValue(IOHIDEventRef event, uint32_t field);
extern double IOHIDEventGetFloatValue(IOHIDEventRef event, uint32_t field);
extern CFArrayRef IOHIDEventGetChildren(IOHIDEventRef event);
extern void IOHIDEventGetVendorDefinedData(IOHIDEventRef event, uint8_t **data, CFIndex *length);
extern void IOHIDEventSystemClientSetMatchingMultiple(IOHIDEventSystemClientRef client, CFArrayRef multiple);

#define kIOHIDEventSystemClientTypeAdmin   0
#define kIOHIDEventSystemClientTypeMonitor 1
#define kVirtualPenVendorID                0x05AC
#define kVirtualPenProductID               0xF14C
#define kIOHIDEventTypeVendorDefined       1u
#define kIOHIDEventTypeDigitizer           11u
#define kMinMoveIntervalNs                 8000000ULL   /* 125 Hz mid-stroke coalesce (matches 120 Hz panel / 8 ms dext) */
#define kBleForceFreshNs                   150000000ULL /* Treat BLE force sample as fresh for 150 ms */
#define DIG_FIELD(n)                       ((kIOHIDEventTypeDigitizer << 16) | (uint32_t)(n))

#define kDigX                 DIG_FIELD(0)
#define kDigY                 DIG_FIELD(1)
#define kDigButtonMask        DIG_FIELD(3)
#define kDigType              DIG_FIELD(4)
#define kDigEventMask         DIG_FIELD(7)
#define kDigRange             DIG_FIELD(8)
#define kDigTouch             DIG_FIELD(9)
#define kDigPressure          DIG_FIELD(10)
#define kDigTiltX             DIG_FIELD(13)
#define kDigTiltY             DIG_FIELD(14)
#define kDigAltitude          DIG_FIELD(15)
#define kDigAzimuth           DIG_FIELD(16)
#define kDigCollection        DIG_FIELD(22)

#define kTransducerStylus     0

/*
 * Standard 10-byte HID Pen Report Descriptor (Report ID 0x01):
 *   byte 0: Report ID (1)
 *   byte 1: bits 0..4 = TipSwitch(0x42), BarrelSwitch(0x44), Eraser(0x45),
 *                        Invert(0x3C), InRange(0x32); bits 5..7 = padding
 *   bytes 2..3: X (u16 LE, 0..32767)
 *   bytes 4..5: Y (u16 LE, 0..32767)
 *   bytes 6..7: Tip Pressure (u16 LE, 0..4095)
 *   byte 8:     X Tilt (i8, -90..90 deg)
 *   byte 9:     Y Tilt (i8, -90..90 deg)
 */
static const uint8_t kPenReportDescriptor[] = {
    0x05, 0x0D,        /* Usage Page (Digitizers) */
    0x09, 0x02,        /* Usage (Pen) */
    0xA1, 0x01,        /* Collection (Application) */
    0x85, 0x01,        /*   Report ID (1) */
    0x09, 0x20,        /*   Usage (Stylus) */
    0xA1, 0x02,        /*   Collection (Logical) */
    0x09, 0x42,        /*     Usage (Tip Switch) */
    0x09, 0x44,        /*     Usage (Barrel Switch) */
    0x09, 0x45,        /*     Usage (Eraser) */
    0x09, 0x3C,        /*     Usage (Invert) */
    0x09, 0x32,        /*     Usage (In Range) */
    0x15, 0x00,        /*     Logical Minimum (0) */
    0x25, 0x01,        /*     Logical Maximum (1) */
    0x65, 0x00,        /*     Unit (None) */
    0x75, 0x01,        /*     Report Size (1) */
    0x95, 0x05,        /*     Report Count (5) */
    0x81, 0x02,        /*     Input (Data, Var, Abs) */
    0x15, 0x00,        /*     Logical Minimum (0) */
    0x25, 0x01,        /*     Logical Maximum (1) */
    0x65, 0x00,        /*     Unit (None) */
    0x75, 0x01,        /*     Report Size (1) */
    0x95, 0x03,        /*     Report Count (3) */
    0x81, 0x03,        /*     Input (Const, Var, Abs) */
    0x05, 0x01,        /*     Usage Page (Generic Desktop) */
    0x09, 0x30,        /*     Usage (X) */
    0x15, 0x00,        /*     Logical Minimum (0) */
    0x26, 0xFF, 0x7F,  /*     Logical Maximum (32767) */
    0x65, 0x00,        /*     Unit (None) */
    0x75, 0x10,        /*     Report Size (16) */
    0x95, 0x01,        /*     Report Count (1) */
    0x81, 0x02,        /*     Input (Data, Var, Abs) */
    0x09, 0x31,        /*     Usage (Y) */
    0x15, 0x00,        /*     Logical Minimum (0) */
    0x26, 0xFF, 0x7F,  /*     Logical Maximum (32767) */
    0x65, 0x00,        /*     Unit (None) */
    0x75, 0x10,        /*     Report Size (16) */
    0x95, 0x01,        /*     Report Count (1) */
    0x81, 0x02,        /*     Input (Data, Var, Abs) */
    0x05, 0x0D,        /*     Usage Page (Digitizers) */
    0x09, 0x30,        /*     Usage (Tip Pressure) */
    0x15, 0x00,        /*     Logical Minimum (0) */
    0x26, 0x00, 0x40,  /*     Logical Maximum (16384) */
    0x65, 0x00,        /*     Unit (None) */
    0x75, 0x10,        /*     Report Size (16) */
    0x95, 0x01,        /*     Report Count (1) */
    0x81, 0x02,        /*     Input (Data, Var, Abs) */
    0x09, 0x3D,        /*     Usage (X Tilt) */
    0x09, 0x3E,        /*     Usage (Y Tilt) */
    0x15, 0xC4,        /*     Logical Minimum (-60) */
    0x25, 0x3C,        /*     Logical Maximum (60) */
    0x65, 0x14,        /*     Unit (Eng Rot: Degrees) */
    0x75, 0x08,        /*     Report Size (8) */
    0x95, 0x02,        /*     Report Count (2) */
    0x81, 0x02,        /*     Input (Data, Var, Abs) */
    0xC0,              /*   End Collection */
    0xC0               /* End Collection */
};

typedef struct __attribute__((packed)) {
    uint8_t  report_id;
    uint8_t  flags;
    uint16_t x;
    uint16_t y;
    uint16_t pressure;
    int8_t   tilt_x;
    int8_t   tilt_y;
} pen_report_t;

static IOHIDUserDeviceRef g_dev = NULL;
static os_log_t g_log = NULL;
static int g_rotate_deg = 270; /* default landscapeRight (270 deg) */
static bool g_verbose = false;
static uint16_t g_last_x = 16384;
static uint16_t g_last_y = 16384;
static bool g_in_range = false;
static bool g_tip_down = false;
static bool g_barrel_down = false;
static bool g_low_threshold_ok = false;
static uint64_t g_event_count = 0;
static uint64_t g_max_ts = 0;
static uint64_t g_last_send_ns = 0;
static mach_timebase_info_data_t g_tb = {1, 1};

/* Latest real-time BLE force sample from AppleEmbeddedBluetoothForce (0xFF00:0x11) */
static double g_ble_force_grams = -1.0;
static uint64_t g_ble_force_ns = 0;
static uint64_t g_ble_force_count = 0;

static inline uint64_t ticks_to_ns(uint64_t ticks) {
    return (ticks / g_tb.denom) * g_tb.numer +
           ((ticks % g_tb.denom) * g_tb.numer) / g_tb.denom;
}

static double clamp01(double v) {
    if (v < 0.0) return 0.0;
    if (v > 1.0) return 1.0;
    return v;
}

static int8_t clamp_deg(double d) {
    if (d < -60.0) return -60;
    if (d > 60.0) return 60;
    return (int8_t)llround(d);
}

static void rotate_xy(double raw_x, double raw_y, double *out_x, double *out_y) {
    switch (g_rotate_deg) {
        case 90:
            *out_x = 1.0 - raw_y;
            *out_y = raw_x;
            break;
        case 180:
            *out_x = 1.0 - raw_x;
            *out_y = 1.0 - raw_y;
            break;
        case 270:
            *out_x = raw_y;
            *out_y = 1.0 - raw_x;
            break;
        default:
            *out_x = raw_x;
            *out_y = raw_y;
            break;
    }
}

static void rotate_tilt(double tx, double ty, double *out_tx, double *out_ty) {
    switch (g_rotate_deg) {
        case 90:
            *out_tx = -ty;
            *out_ty = tx;
            break;
        case 180:
            *out_tx = -tx;
            *out_ty = -ty;
            break;
        case 270:
            *out_tx = ty;
            *out_ty = -tx;
            break;
        default:
            *out_tx = tx;
            *out_ty = ty;
            break;
    }
}

static void send_pen_report(bool in_range, bool tip, bool barrel,
                            uint16_t x, uint16_t y, uint16_t pressure,
                            int8_t tx, int8_t ty, uint64_t ts) {
    if (!g_dev) return;
    pen_report_t rpt;
    memset(&rpt, 0, sizeof(rpt));
    rpt.report_id = 0x01;
    if (tip)      rpt.flags |= (1u << 0);
    if (barrel)   rpt.flags |= (1u << 1);
    if (in_range) rpt.flags |= (1u << 4);
    rpt.x = x;
    rpt.y = y;
    rpt.pressure = in_range ? pressure : 0;
    rpt.tilt_x = in_range ? tx : 0;
    rpt.tilt_y = in_range ? ty : 0;

    if (ts == 0) ts = mach_absolute_time();
    IOHIDUserDeviceHandleReportWithTimeStamp(g_dev, ts, (const uint8_t *)&rpt, sizeof(rpt));
}

static void handle_stylus_event(IOHIDEventRef ev, uint64_t fallback_ts) {
    double raw_x = IOHIDEventGetFloatValue(ev, kDigX);
    double raw_y = IOHIDEventGetFloatValue(ev, kDigY);
    CFIndex touching = IOHIDEventGetIntegerValue(ev, kDigTouch);
    CFIndex range = IOHIDEventGetIntegerValue(ev, kDigRange);
    CFIndex mask = IOHIDEventGetIntegerValue(ev, kDigEventMask);
    CFIndex buttons = IOHIDEventGetIntegerValue(ev, kDigButtonMask);
    double pressure = IOHIDEventGetFloatValue(ev, kDigPressure);
    double tx = IOHIDEventGetFloatValue(ev, kDigTiltX);
    double ty = IOHIDEventGetFloatValue(ev, kDigTiltY);
    double alt = IOHIDEventGetFloatValue(ev, kDigAltitude);
    double azi = IOHIDEventGetFloatValue(ev, kDigAzimuth);
    uint64_t ts = IOHIDEventGetTimeStamp(ev);
    if (ts == 0) ts = fallback_ts;
    /* Drop retroactive ForceCombinator update/flush events from the past. */
    if (ts != 0 && ts <= g_max_ts) {
        return;
    }
    if (ts > g_max_ts) {
        g_max_ts = ts;
    }

    bool tip = (touching != 0);
    bool barrel = ((buttons & 0x2) != 0);

    uint64_t now_ticks = mach_absolute_time();
    uint64_t now_ns = ticks_to_ns(now_ticks);

    /*
     * A12Z iPad Pro has no Pencil hover: after tip lifts, the stylus digitizer
     * keeps sending rng=1, tch=0 frames for 200 ms. Release tip immediately on
     * untouch, but keep in_range=1 across consecutive strokes (like a hovering
     * pen) so Freeform/PencilKit does not flap TabletProximity on every single
     * lift-up/touch-down; exit proximity only when the digitizer reports range=0.
     */
    if (!tip) {
        if (g_tip_down) {
            send_pen_report(true, false, false, g_last_x, g_last_y, 0, 0, 0, now_ticks);
            g_tip_down = false;
            g_barrel_down = false;
            g_last_send_ns = now_ns;
        }
        if (range == 0 && g_in_range) {
            send_pen_report(false, false, false, g_last_x, g_last_y, 0, 0, 0, now_ticks);
            g_in_range = false;
            g_last_send_ns = now_ns;
        }
        return;
    }

    /* Coalesce mid-stroke moves to 125 Hz (8 ms); never drop stroke starts or barrel changes. */
    if (g_tip_down && barrel == g_barrel_down &&
        g_last_send_ns != 0 && (now_ns - g_last_send_ns) < kMinMoveIntervalNs) {
        return;
    }

    /* Prefer live BLE force from AppleEmbeddedBluetoothForce when fresh. */
    if (g_ble_force_grams >= 0.0 && g_ble_force_ns != 0 &&
        now_ns >= g_ble_force_ns && (now_ns - g_ble_force_ns) <= kBleForceFreshNs) {
        pressure = g_ble_force_grams;
    }

    /* If TiltX/TiltY aren't directly filled, derive degrees from Altitude/Azimuth (radians). */
    if (fabs(tx) < 1e-4 && fabs(ty) < 1e-4 && (fabs(alt) > 1e-4 || fabs(azi) > 1e-4)) {
        double tilt_mag_deg = (M_PI_2 - alt) * (180.0 / M_PI);
        if (tilt_mag_deg < 0.0) tilt_mag_deg = 0.0;
        if (tilt_mag_deg > 90.0) tilt_mag_deg = 90.0;
        tx = tilt_mag_deg * cos(azi);
        ty = tilt_mag_deg * sin(azi);
    }

    double rx = 0.5, ry = 0.5, rtx = 0.0, rty = 0.0;
    rotate_xy(clamp01(raw_x), clamp01(raw_y), &rx, &ry);
    rotate_tilt(tx, ty, &rtx, &rty);

    uint16_t ux = g_last_x;
    uint16_t uy = g_last_y;
    if (!(raw_x == 0.0 && raw_y == 0.0)) {
        ux = (uint16_t)llround(clamp01(rx) * 32767.0);
        uy = (uint16_t)llround(clamp01(ry) * 32767.0);
        g_last_x = ux;
        g_last_y = uy;
    }

    /*
     * Map pressure (0..1 normalized or 0..500g) -> 0..16384.
     * AppleUserHIDEventDriver enforces a 75% (12288/16384) DigitizerTipThreshold
     * before synthesizing LeftMouseDown from a HID Pen report, so map active
     * tip-down strokes onto [12500..16384] to guarantee immediate clicks/drags
     * while preserving pressure variation across the stroke.
     */
    double norm = 0.25;
    if (pressure > 1.0) {
        norm = clamp01(pressure / 500.0);
    } else if (pressure > 0.001) {
        norm = clamp01(pressure);
    }
    uint16_t up = (uint16_t)llround(12500.0 + norm * (16384.0 - 12500.0));

    int8_t itx = clamp_deg(rtx);
    int8_t ity = clamp_deg(rty);

    if (g_verbose) {
        fprintf(stderr,
                "[pencil_bridge] #%llu mask=0x%lx rng=%ld tch=%ld raw=(%.4f,%.4f) rot=(%.4f,%.4f)->(%u,%u) p=%.4f->%u tilt=(%d,%d)\n",
                (unsigned long long)g_event_count, (unsigned long)mask,
                (long)range, (long)touching, raw_x, raw_y, rx, ry, ux, uy,
                pressure, up, itx, ity);
        fflush(stderr);
    }

    /*
     * On stroke start (tip false->true), move cursor to the exact touch-down
     * point via a hover-in-range frame first, then assert tip-down with a 1-LSB
     * (~0.03 px) nudge so LeftMouseDown fires immediately at the new location
     * without dragging from the previous stroke's lift-off coordinate.
     */
    if (!g_tip_down) {
        send_pen_report(true, false, false, ux, uy, 0, itx, ity, now_ticks);
        send_pen_report(true, true, barrel, (uint16_t)(ux ^ 1u), uy, up, itx, ity, now_ticks + 100);
    } else {
        send_pen_report(true, true, barrel, ux, uy, up, itx, ity, now_ticks);
    }
    g_event_count++;
    g_in_range = true;
    g_tip_down = true;
    g_barrel_down = barrel;
    g_last_send_ns = now_ns;
}

static uint64_t g_raw_cb_count = 0;

static void on_hid_event(void *target, void *refcon, IOHIDServiceClientRef service, IOHIDEventRef event) {
    (void)target;
    (void)refcon;
    if (!event) return;
    /* Guard against any self-feedback from our own virtual HID pen. */
    if (service) {
        CFTypeRef pid_ref = IOHIDServiceClientCopyProperty(service, CFSTR(kIOHIDProductIDKey));
        if (pid_ref) {
            int32_t pid = 0;
            if (CFGetTypeID(pid_ref) == CFNumberGetTypeID() &&
                CFNumberGetValue((CFNumberRef)pid_ref, kCFNumberSInt32Type, &pid) &&
                pid == kVirtualPenProductID) {
                CFRelease(pid_ref);
                return;
            }
            CFRelease(pid_ref);
        }
    }
    uint32_t ev_type = IOHIDEventGetType(event);
    if (ev_type == kIOHIDEventTypeVendorDefined) {
        uint8_t *vdata = NULL;
        CFIndex vlen = 0;
        IOHIDEventGetVendorDefinedData(event, &vdata, &vlen);
        if (vdata && vlen > 0) {
            double grams = -1.0;
            if (vlen == 17) {
                /* MTForceEventCombinator::parsePressureSynced: int32_t millinewtons/mg at +13 */
                int32_t mg = 0;
                memcpy(&mg, vdata + 13, sizeof(mg));
                grams = (double)mg / 1000.0;
            } else if (vlen == 14) {
                /* MTForceEventCombinator::parsePressure: int16_t raw at +4 (nominal 0.1g/LSB) */
                int16_t raw = 0;
                memcpy(&raw, vdata + 4, sizeof(raw));
                grams = (double)raw * 0.1;
            }
            if (g_ble_force_count < 8) {
                fprintf(stderr, "[pencil_bridge] ble_force #%llu len=%ld grams=%.2f hex=",
                        (unsigned long long)g_ble_force_count, (long)vlen, grams);
                for (CFIndex bi = 0; bi < vlen && bi < 20; bi++) {
                    fprintf(stderr, "%02x", vdata[bi]);
                }
                fprintf(stderr, "\n");
                fflush(stderr);
            }
            g_ble_force_count++;
            if (grams >= 0.0) {
                if (grams > 500.0) grams = 500.0;
                g_ble_force_grams = grams;
                g_ble_force_ns = ticks_to_ns(mach_absolute_time());
            }
        }
        return;
    }
    if (g_verbose && g_raw_cb_count < 10) {
        CFArrayRef ch = IOHIDEventGetChildren(event);
        fprintf(stderr, "[pencil_bridge] raw_cb #%llu ev_type=%u ttype=%ld coll=%ld children=%ld\n",
                (unsigned long long)g_raw_cb_count, ev_type,
                (long)IOHIDEventGetIntegerValue(event, kDigType),
                (long)IOHIDEventGetIntegerValue(event, kDigCollection),
                ch ? (long)CFArrayGetCount(ch) : 0L);
        fflush(stderr);
    }
    g_raw_cb_count++;
    if (ev_type != kIOHIDEventTypeDigitizer) return;

    uint64_t parent_ts = IOHIDEventGetTimeStamp(event);
    /* Walk children first (standard AppleMultitouchDevice collection structure). */
    CFArrayRef children = IOHIDEventGetChildren(event);
    bool handled_child = false;
    if (children) {
        CFIndex n = CFArrayGetCount(children);
        for (CFIndex i = 0; i < n; i++) {
            IOHIDEventRef child = (IOHIDEventRef)CFArrayGetValueAtIndex(children, i);
            if (!child || IOHIDEventGetType(child) != kIOHIDEventTypeDigitizer) continue;
            CFIndex ttype = IOHIDEventGetIntegerValue(child, kDigType);
            if (g_verbose && g_raw_cb_count <= 10) {
                fprintf(stderr, "[pencil_bridge]   child[%ld] ttype=%ld ts=%llu rng=%ld tch=%ld x=%.4f y=%.4f p=%.4f\n",
                        (long)i, (long)ttype, (unsigned long long)IOHIDEventGetTimeStamp(child),
                        (long)IOHIDEventGetIntegerValue(child, kDigRange),
                        (long)IOHIDEventGetIntegerValue(child, kDigTouch),
                        IOHIDEventGetFloatValue(child, kDigX),
                        IOHIDEventGetFloatValue(child, kDigY),
                        IOHIDEventGetFloatValue(child, kDigPressure));
                fflush(stderr);
            }
            if (ttype == kTransducerStylus) {
                handle_stylus_event(child, parent_ts);
                handled_child = true;
            }
        }
    }
    if (!handled_child) {
        CFIndex ttype = IOHIDEventGetIntegerValue(event, kDigType);
        CFIndex is_coll = IOHIDEventGetIntegerValue(event, kDigCollection);
        if (ttype == kTransducerStylus && !is_coll) {
            handle_stylus_event(event, parent_ts);
        }
    }
}

static bool configure_virtual_pen_threshold(void) {
    /*
     * AppleUserHIDEventDriver defaults DigitizerTipThreshold to 75 (% of
     * TipPressure LogicalMax). Lowering it to 1 allows light Pencil touches
     * to register clicks immediately while preserving full pressure range.
     */
    IOHIDEventSystemClientRef admin = IOHIDEventSystemClientCreateWithType(
        kCFAllocatorDefault, kIOHIDEventSystemClientTypeAdmin, NULL);
    if (!admin) return false;

    CFMutableDictionaryRef match = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int32_t pid = kVirtualPenProductID;
    CFNumberRef n_pid = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &pid);
    CFDictionarySetValue(match, CFSTR(kIOHIDProductIDKey), n_pid);
    CFRelease(n_pid);
    IOHIDEventSystemClientSetMatching(admin, match);
    CFRelease(match);

    bool ok = false;
    int32_t thresh = 1;
    CFNumberRef n_thresh = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &thresh);
    for (int attempt = 0; attempt < 20 && !ok; attempt++) {
        CFArrayRef svcs = IOHIDEventSystemClientCopyServices(admin);
        if (svcs && CFArrayGetCount(svcs) > 0) {
            IOHIDServiceClientRef svc = (IOHIDServiceClientRef)CFArrayGetValueAtIndex(svcs, 0);
            if (IOHIDServiceClientSetProperty(svc, CFSTR("DigitizerTipThreshold"), n_thresh)) {
                ok = true;
            }
        }
        if (svcs) CFRelease(svcs);
        if (!ok) usleep(100000);
    }
    CFRelease(n_thresh);
    CFRelease(admin);
    return ok;
}

static void on_ble_force_report(void *ctx, IOReturn res, void *sender,
                                IOHIDReportType type, uint32_t reportID,
                                uint8_t *report, CFIndex len) {
    (void)ctx; (void)res; (void)sender; (void)type;
    if (!report || len <= 0) return;
    double grams = -1.0;
    if (len == 17) {
        int32_t mg = 0;
        memcpy(&mg, report + 13, sizeof(mg));
        grams = (double)mg / 1000.0;
    } else if (len == 14) {
        int16_t raw = 0;
        memcpy(&raw, report + 4, sizeof(raw));
        grams = (double)raw * 0.1;
    }
    if (g_ble_force_count < 8) {
        fprintf(stderr, "[pencil_bridge] hid_force #%llu id=0x%x len=%ld grams=%.2f hex=",
                (unsigned long long)g_ble_force_count, reportID, (long)len, grams);
        for (CFIndex i = 0; i < len && i < 20; i++) fprintf(stderr, "%02x", report[i]);
        fprintf(stderr, "\n");
        fflush(stderr);
    }
    g_ble_force_count++;
    if (len == 17 || len == 14) {
        if (grams < 0.0) grams = 0.0;
        if (grams > 500.0) grams = 500.0;
        g_ble_force_grams = grams;
        g_ble_force_ns = ticks_to_ns(mach_absolute_time());
    }
}

static IOHIDManagerRef start_ble_force_monitor(void) {
    IOHIDManagerRef mgr = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
    if (!mgr) return NULL;
    CFMutableDictionaryRef m = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int32_t vid = 0x004C, pid = 0x014C, up = 0xFF00, u = 0x11;
    CFNumberRef n_vid = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &vid);
    CFNumberRef n_pid = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &pid);
    CFNumberRef n_up  = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &up);
    CFNumberRef n_u   = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &u);
    CFDictionarySetValue(m, CFSTR(kIOHIDVendorIDKey), n_vid);
    CFDictionarySetValue(m, CFSTR(kIOHIDProductIDKey), n_pid);
    CFDictionarySetValue(m, CFSTR(kIOHIDPrimaryUsagePageKey), n_up);
    CFDictionarySetValue(m, CFSTR(kIOHIDPrimaryUsageKey), n_u);
    CFRelease(n_vid); CFRelease(n_pid); CFRelease(n_up); CFRelease(n_u);
    IOHIDManagerSetDeviceMatching(mgr, m);
    CFRelease(m);
    IOHIDManagerRegisterInputReportCallback(mgr, on_ble_force_report, NULL);
    IOHIDManagerScheduleWithRunLoop(mgr, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
    IOReturn kr = IOHIDManagerOpen(mgr, kIOHIDOptionsTypeNone);
    fprintf(stderr, "[pencil_bridge] IOHIDManager BLE Force monitor open: 0x%x\n", kr);
    fflush(stderr);
    return mgr;
}

static IOHIDUserDeviceRef create_virtual_pen(void) {
    CFMutableDictionaryRef props = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

    CFDataRef desc = CFDataCreate(kCFAllocatorDefault, kPenReportDescriptor, sizeof(kPenReportDescriptor));
    CFDictionarySetValue(props, CFSTR(kIOHIDReportDescriptorKey), desc);
    CFRelease(desc);

    int32_t vid = kVirtualPenVendorID;
    int32_t pid = kVirtualPenProductID; /* Distinct from real stylus PID to avoid plugin collision */
    int32_t report_interval = 4000; /* 250 Hz */
    CFNumberRef n_vid = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &vid);
    CFNumberRef n_pid = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &pid);
    CFNumberRef n_int = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &report_interval);

    CFDictionarySetValue(props, CFSTR(kIOHIDVendorIDKey), n_vid);
    CFDictionarySetValue(props, CFSTR(kIOHIDProductIDKey), n_pid);
    CFDictionarySetValue(props, CFSTR(kIOHIDReportIntervalKey), n_int);
    CFDictionarySetValue(props, CFSTR(kIOHIDProductKey), CFSTR("Apple Pencil"));
    CFDictionarySetValue(props, CFSTR(kIOHIDManufacturerKey), CFSTR("Apple Inc."));
    CFDictionarySetValue(props, CFSTR(kIOHIDTransportKey), CFSTR("Virtual"));

    CFRelease(n_vid);
    CFRelease(n_pid);
    CFRelease(n_int);

    IOHIDUserDeviceRef dev = IOHIDUserDeviceCreateWithProperties(kCFAllocatorDefault, props, 0);
    CFRelease(props);
    return dev;
}

static void on_sig(int sig) {
    (void)sig;
    if (g_in_range) {
        send_pen_report(false, false, false, g_last_x, g_last_y, 0, 0, 0, 0);
    }
    CFRunLoopStop(CFRunLoopGetMain());
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--rotate") == 0 && i + 1 < argc) {
            g_rotate_deg = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "-v") == 0) {
            g_verbose = true;
        }
    }

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    mach_timebase_info(&g_tb);
    if (g_tb.denom == 0) { g_tb.numer = 1; g_tb.denom = 1; }
    g_log = os_log_create("com.macosonipad.pencil-bridge", "hid");

    g_dev = create_virtual_pen();
    if (!g_dev) {
        fprintf(stderr, "[pencil_bridge] ERROR: IOHIDUserDeviceCreateWithProperties failed (check entitlements)\n");
        return 1;
    }
    IOHIDUserDeviceSetDispatchQueue(g_dev, dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0));
    IOHIDUserDeviceActivate(g_dev);

    g_low_threshold_ok = configure_virtual_pen_threshold();

    IOHIDEventSystemClientRef client = IOHIDEventSystemClientCreateWithType(
        kCFAllocatorDefault, kIOHIDEventSystemClientTypeMonitor, NULL);
    if (!client) {
        fprintf(stderr, "[pencil_bridge] ERROR: IOHIDEventSystemClientCreateWithType failed\n");
        return 1;
    }

    /*
     * Match stylus digitizer (0x0D:0x20) AND AppleEmbeddedBluetoothForce
     * (0xFF00:0x11) for real-time BLE tip pressure; never match finger touch (0x04).
     */
    CFMutableArrayRef matches = CFArrayCreateMutable(kCFAllocatorDefault, 2, &kCFTypeArrayCallBacks);
    const int32_t pairs[2][2] = { { 0x0D, 0x20 }, { 0xFF00, 0x11 } };
    for (int p = 0; p < 2; p++) {
        CFMutableDictionaryRef m = CFDictionaryCreateMutable(
            kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFNumberRef n_up = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &pairs[p][0]);
        CFNumberRef n_u = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &pairs[p][1]);
        CFDictionarySetValue(m, CFSTR("PrimaryUsagePage"), n_up);
        CFDictionarySetValue(m, CFSTR("PrimaryUsage"), n_u);
        CFRelease(n_up);
        CFRelease(n_u);
        CFArrayAppendValue(matches, m);
        CFRelease(m);
    }
    IOHIDEventSystemClientSetMatchingMultiple(client, matches);
    CFRelease(matches);

    CFArrayRef svcs = IOHIDEventSystemClientCopyServices(client);
    CFIndex n_svcs = svcs ? CFArrayGetCount(svcs) : 0;
    fprintf(stderr, "[pencil_bridge] Virtual HID Pen active (rotate=%d deg, low_thresh=%d). Matched %ld stylus service(s).\n",
            g_rotate_deg, g_low_threshold_ok ? 1 : 0, (long)n_svcs);
    fflush(stderr);
    os_log(g_log, "Virtual HID Pen active (rotate=%d deg, low_thresh=%d), matched %ld stylus service(s)",
           g_rotate_deg, g_low_threshold_ok ? 1 : 0, (long)n_svcs);
    if (svcs) CFRelease(svcs);

    IOHIDEventSystemClientRegisterEventCallback(client, on_hid_event, NULL, NULL);
    IOHIDEventSystemClientScheduleWithRunLoop(client, CFRunLoopGetMain(), kCFRunLoopDefaultMode);

    IOHIDManagerRef force_mgr = start_ble_force_monitor();

    CFRunLoopRun();

    if (force_mgr) {
        IOHIDManagerClose(force_mgr, kIOHIDOptionsTypeNone);
        CFRelease(force_mgr);
    }

    IOHIDUserDeviceCancel(g_dev);
    CFRelease(g_dev);
    CFRelease(client);
    return 0;
}
