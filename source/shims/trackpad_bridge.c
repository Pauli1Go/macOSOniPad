// trackpad_bridge - makes standard HID touchpads usable on macOS.
//
// macOS has no driver for touchpads that report plain multitouch digitizer data (usage 0x0d/0x05),
// such as the one of the Logitech Combo Touch. This reads their contacts and feeds a virtual Magic
// Trackpad 2, so that the pointer, clicks and all gestures come from Apple's own multitouch driver.
// Protocol values: VoodooInput (acidanthera) and Linux hid-magicmouse.
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/hid/IOHIDLib.h>
#include <IOKit/hidsystem/IOHIDUserDevice.h>
#include <mach/mach_init.h>
#include <mach/mach_time.h>
#include <mach/thread_act.h>
#include <mach/thread_policy.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define VENDOR_APPLE 0x05ac
#define PRODUCT_MT2  0x0265
#define MT2_MAX_X 8134
#define MT2_MAX_Y 5206
#define MAX_FINGERS 5
#define MAX_IDS 16

static const uint8_t mt2_desc[] = {
    0x05,0x01,0x09,0x02,0xa1,0x01,0x09,0x01,0xa1,0x00,0x05,0x09,0x19,0x01,0x29,0x03,0x15,0x00,0x25,0x01,
    0x85,0x02,0x95,0x03,0x75,0x01,0x81,0x02,0x95,0x01,0x75,0x05,0x81,0x01,0x05,0x01,0x09,0x30,0x09,0x31,
    0x15,0x81,0x25,0x7f,0x75,0x08,0x95,0x02,0x81,0x06,0x95,0x04,0x75,0x08,0x81,0x01,0xc0,0xc0,
    0x05,0x0d,0x09,0x05,0xa1,0x01,0x06,0x00,0xff,0x09,0x0c,0x15,0x00,0x26,0xff,0x00,0x75,0x08,0x95,0x10,
    0x85,0x3f,0x81,0x22,0xc0,
    0x06,0x00,0xff,0x09,0x0c,0xa1,0x01,0x06,0x00,0xff,0x09,0x0c,0x15,0x00,0x26,0xff,0x00,0x85,0x44,0x75,
    0x08,0x96,0x6b,0x05,0x81,0x00,0xc0,
};

// One contact inside the source report, in bits
struct field { int pos, size; int max; bool ok; };
struct contact { struct field tip, conf, id, x, y; };

struct pad {
    IOHIDDeviceRef dev;
    IOHIDUserDeviceRef out;
    dispatch_queue_t queue;
    uint8_t in[256], reply[80];
    size_t reply_len;
    int rid, n;
    struct contact c[MAX_FINGERS];
    struct field button;
    int width, height;          // 0.01 mm
    bool pressed, down[MAX_IDS];
    int lx[MAX_IDS], ly[MAX_IDS];
    uint64_t start;
    long frames;
};

static int verbose;

static void say(const char *what, long v) {
    char t[16]; time_t now = time(NULL);
    strftime(t, sizeof t, "%H:%M:%S", localtime(&now));
    printf("%s %s 0x%lx\n", t, what, v);
    fflush(stdout);
}

static uint64_t to_ms(uint64_t abs) {
    static mach_timebase_info_data_t tb;
    if (!tb.denom) mach_timebase_info(&tb);
    return abs * tb.numer / tb.denom / 1000000;
}

// ---- virtual Magic Trackpad 2 ----------------------------------------------------------------

static size_t feature(struct pad *p, uint8_t id, uint8_t *o) {
    static const uint8_t d1[] = { 0xd1, 0x81 };
    static const uint8_t d3[] = { 0xd3, 0x01, 0x16, 0x1e, 0x03, 0x95, 0x00, 0x14, 0x1e, 0x62, 0x05, 0x00, 0x00 };
    static const uint8_t d0[] = { 0xd0, 0x02, 0x01, 0x00, 0x14, 0x01, 0x00, 0x1e, 0x00, 0x02, 0x14, 0x02, 0x01, 0x0e, 0x02, 0x00 };
    static const uint8_t a1[] = { 0xa1, 0x00, 0x00, 0x05, 0x00, 0xfc, 0x01 };
    static const uint8_t f7[] = { 0x7f, 0x00, 0x00, 0x00, 0x00 };
    uint8_t d9[] = { 0xd9, p->width, p->width >> 8, 0, 0, p->height, p->height >> 8, 0, 0,
                     0x44, 0xe3, 0x52, 0xff, 0xbd, 0x1e, 0xe4, 0x26 };
#define ANSWER(a) (memcpy(o, a, sizeof a), sizeof a)
    switch (id) {
    case 0x00: o[0] = 0x00; o[1] = 0x01; return 2;
    case 0x02: o[0] = 0x02; o[1] = 0x01; return 2;
    case 0xc8: o[0] = 0xc8; o[1] = 0x08; return 2;
    case 0xd1: return ANSWER(d1);
    case 0xd3: return ANSWER(d3);
    case 0xd0: return ANSWER(d0);
    case 0xa1: return ANSWER(a1);
    case 0xd9: return ANSWER(d9);
    case 0x7f: return ANSWER(f7);
    case 0xdb: {
        size_t n = 0;
        const uint8_t head[] = { 0xdb, 0x01, 0x02, 0x00 };
        n += (memcpy(o, head, sizeof head), sizeof head);
#define BLOCK(a) (memcpy(o + n, a, sizeof a), n += sizeof a)
#define LENGTH(a) (o[n] = sizeof a, o[n + 1] = 0, n += 2)
        BLOCK(d1);
        LENGTH(d3); BLOCK(d3);
        LENGTH(d0); BLOCK(d0);
        LENGTH(a1); BLOCK(a1);
        LENGTH(d9); BLOCK(d9);
        BLOCK(f7);
        return n;
    }
    }
    return 0;
}

// The host writes a report ID to feature 1 and then reads that report's size from it
static void select_report(struct pad *p, uint8_t id) {
    uint8_t tmp[96];
    size_t n = feature(p, id, tmp);
    p->reply_len = 0;
    if (!n || id < 0x7f) return;
    if (id == 0xd9) {
        memcpy(p->reply, tmp, n);
        p->reply_len = n;
        return;
    }
    if (id != 0xdb) n--;
    const uint8_t r[] = { 0x01, id, 0x00, n, 0x00 };
    memcpy(p->reply, r, sizeof r);
    p->reply_len = sizeof r;
}

static void add_finger(uint8_t *f, int x, int y, int id, int state, bool button) {
    bool touch = state != 7;
    uint32_t v = (uint32_t)(x & 0x1fff) | (uint32_t)(y & 0x1fff) << 13 | (uint32_t)(2 + id % 5) << 26 | (uint32_t)state << 29;
    memcpy(f, &v, 4);
    f[4] = f[5] = touch ? 20 : 0;
    f[6] = touch ? 10 : 0;
    f[7] = touch ? (button ? 120 : 5) : 0;
    f[8] = (id % 15 + 1) | 4 << 5;
}

static void header(struct pad *p, uint8_t *r, bool button, bool active, uint64_t ms) {
    (void)p;
    memset(r, 0, 12);
    r[0] = 0x02;
    r[1] = button;
    r[7] = active ? 3 : 2;
    r[8] = 0x31;
    r[9] = ms << 3 | 4;
    r[10] = ms >> 5;
    r[11] = ms >> 13;
}

static void send(struct pad *p, uint64_t ts, const uint8_t *r, size_t n) {
    IOReturn e = IOHIDUserDeviceHandleReportWithTimeStamp(p->out, ts, r, n);
    if (e && verbose) say("report not accepted", e);
}

// ---- source touchpad -------------------------------------------------------------------------

static int get(const uint8_t *r, CFIndex len, struct field f) {
    int v = 0;
    for (int i = 0; i < f.size; i++) {
        int b = f.pos + i;
        if (b / 8 < len && r[b / 8] >> (b % 8) & 1) v |= 1 << i;
    }
    return v;
}

static void on_report(void *ctx, IOReturn res, void *sender, IOHIDReportType type, uint32_t id,
                      uint8_t *r, CFIndex len, uint64_t ts) {
    (void)sender;
    struct pad *p = ctx;
    if (res || type != kIOHIDReportTypeInput || (int)id != p->rid) return;  // never look at the keys
    uint8_t o[12 + 9 * MAX_IDS];
    bool button = p->button.ok && get(r, len, p->button), seen[MAX_IDS] = { 0 };
    int n = 0, active = 0;
    for (int i = 0; i < p->n; i++) {
        struct contact *c = &p->c[i];
        int cid = get(r, len, c->id);
        if (cid >= MAX_IDS || seen[cid]) continue;
        bool tip = get(r, len, c->tip) && (!c->conf.ok || get(r, len, c->conf));
        if (!tip) continue;
        seen[cid] = true;
        // origin at the center, Y grows upwards in both devices
        p->lx[cid] = get(r, len, c->x) * MT2_MAX_X / c->x.max - MT2_MAX_X / 2;
        p->ly[cid] = get(r, len, c->y) * MT2_MAX_Y / c->y.max - MT2_MAX_Y / 2;
        add_finger(o + 12 + 9 * n++, p->lx[cid], p->ly[cid], cid, p->down[cid] ? 4 : 3, button);
        p->down[cid] = true;
        active++;
    }
    for (int i = 0; i < MAX_IDS; i++) {
        if (!p->down[i] || seen[i]) continue;
        add_finger(o + 12 + 9 * n++, p->lx[i], p->ly[i], i, 7, false);
        p->down[i] = false;
    }
    if (!n && !button && !p->pressed) return;
    p->pressed = button;
    uint64_t ms = to_ms(ts - p->start);
    header(p, o, button, active || button, ms);
    send(p, ts, o, 12 + 9 * n);
    if (verbose && p->frames++ % 32 == 0) printf("frame %ld: %d contacts, button %d, x %d y %d\n", p->frames, active, button, (int16_t)((o[12] | o[13] << 8) << 3) >> 3, n), fflush(stdout);
    if (!active && !button) {       // all fingers up: inactive, then an empty frame
        if (n) {
            header(p, o, false, false, ms + 10);
            o[12 + 3] = 0;          // finger type and state
            send(p, ts, o, 12 + 9 * n);
        }
        header(p, o, false, false, ms + 20);
        send(p, ts, o, 12);
    }
}

// Walks the report descriptor: macOS does not list the elements in report order
static bool parse(struct pad *p) {
    CFDataRef data = IOHIDDeviceGetProperty(p->dev, CFSTR(kIOHIDReportDescriptorKey));
    if (!data || CFGetTypeID(data) != CFDataGetTypeID()) return false;
    const uint8_t *d = CFDataGetBytePtr(data);
    CFIndex n = CFDataGetLength(data);
    uint32_t page = 0, usage[16] = { 0 }, umin = 0;
    int nu = 0, size = 0, count = 0, rid = 0, lmax = 0, pmax = 0, depth = 0, pad = 0, finger = 0, pos = 8;
    p->rid = -1;
    for (CFIndex o = 0; o < n;) {
        int sz = (d[o] & 3) == 3 ? 4 : d[o] & 3, kind = d[o] >> 2 & 3, tag = d[o] >> 4;
        if (d[o] == 0xfe || o + 1 + sz > n) return false;
        uint32_t v = 0;
        for (int i = 0; i < sz; i++) v |= (uint32_t)d[o + 1 + i] << 8 * i;
        o += 1 + sz;
        if (kind == 1) {
            if (tag == 0) page = v;
            if (tag == 2) lmax = (int)v;
            if (tag == 4) pmax = (int)v;
            if (tag == 7) size = (int)v;
            if (tag == 8) rid = (int)v;
            if (tag == 9) count = (int)v;
            if (tag == 10 || tag == 11) return false;   // push, pop
            continue;
        }
        if (kind == 2) {
            if (tag == 0 && nu < 16) usage[nu++] = sz == 4 ? v : page << 16 | v;
            if (tag == 1) umin = page << 16 | v;
            if (tag == 2) for (uint32_t u = umin; u <= (page << 16 | v) && nu < 16; u++) usage[nu++] = u;
            continue;
        }
        if (tag == 10) {
            depth++;
            if (depth == 1 && nu && usage[0] == 0x0d0005) pad = depth;
            if (pad && depth == 2 && nu && usage[0] == 0x0d0022 && p->n < MAX_FINGERS) { finger = depth; p->n++; }
        } else if (tag == 12) {
            if (depth == finger) finger = 0;
            if (depth == pad) pad = 0;
            depth--;
        } else if (tag == 8 && pad) {
            if (p->rid < 0) p->rid = rid;
            for (int i = 0; rid == p->rid && i < count; i++, pos += size) {
                uint32_t u = v & 1 || !nu ? 0 : usage[i < nu ? i : nu - 1];
                struct field f = { pos, size, lmax, true };
                struct contact *c = finger ? &p->c[p->n - 1] : NULL;
                if (u == 0x090001) p->button = f;
                if (!c) continue;
                if (u == 0x0d0042) c->tip = f;
                if (u == 0x0d0047) c->conf = f;
                if (u == 0x0d0038 || u == 0x0d0051) c->id = f;
                if (u == 0x010030) { c->x = f; p->width = pmax * 10; }      // source unit is 0.1 mm
                if (u == 0x010031) { c->y = f; p->height = pmax * 10; }
            }
        }
        nu = 0;
    }
    if (verbose) printf("report %d, %d bytes, button bit %d, first x bit %d max %d, last y bit %d max %d, %d x %d\n", p->rid, pos / 8,
                        p->button.pos, p->c[0].x.pos, p->c[0].x.max, p->c[p->n ? p->n - 1 : 0].y.pos, p->c[0].y.max, p->width, p->height);
    bool ok = p->n > 0 && pos <= (int)sizeof p->in * 8;
    for (int i = 0; i < p->n; i++) {
        struct contact *c = &p->c[i];
        ok &= c->tip.ok && c->id.ok && c->x.ok && c->y.ok && c->x.max > 0 && c->y.max > 0 && c->id.size < 8;
    }
    return ok;
}

static void num(CFMutableDictionaryRef d, CFStringRef k, int v) {
    CFNumberRef n = CFNumberCreate(NULL, kCFNumberIntType, &v);
    CFDictionarySetValue(d, k, n);
    CFRelease(n);
}

static bool create(struct pad *p) {
    CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDataRef desc = CFDataCreate(NULL, mt2_desc, sizeof mt2_desc);
    CFDictionarySetValue(d, CFSTR(kIOHIDReportDescriptorKey), desc);
    CFRelease(desc);
    num(d, CFSTR(kIOHIDVendorIDKey), VENDOR_APPLE);
    num(d, CFSTR(kIOHIDProductIDKey), PRODUCT_MT2);
    num(d, CFSTR(kIOHIDVersionNumberKey), 0x804);
    num(d, CFSTR(kIOHIDPrimaryUsagePageKey), kHIDPage_GenericDesktop);
    num(d, CFSTR(kIOHIDPrimaryUsageKey), kHIDUsage_GD_Mouse);
    num(d, CFSTR(kIOHIDLocationIDKey), 0x14400000);
    CFDictionarySetValue(d, CFSTR(kIOHIDTransportKey), CFSTR("Virtual"));
    CFDictionarySetValue(d, CFSTR(kIOHIDManufacturerKey), CFSTR("macOSOniPad"));
    CFDictionarySetValue(d, CFSTR(kIOHIDProductKey), CFSTR("Keyboard Trackpad"));
    p->out = IOHIDUserDeviceCreateWithProperties(NULL, d, 0);
    CFRelease(d);
    if (!p->out) return false;
    IOHIDUserDeviceRegisterGetReportBlock(p->out, ^IOReturn(IOHIDReportType type, uint32_t id, uint8_t *r, CFIndex *len) {
        uint8_t tmp[96];
        size_t n = (id & 0xff) == 1 ? p->reply_len : feature(p, id & 0xff, tmp);
        if (verbose) printf("get type %d id %x len %ld -> %zu\n", type, id, (long)*len, n), fflush(stdout);
        if (!n) return kIOReturnUnsupported;
        if (n > (size_t)*len) n = (size_t)*len;
        memcpy(r, (id & 0xff) == 1 ? p->reply : tmp, n);
        *len = (CFIndex)n;
        return kIOReturnSuccess;
    });
    IOHIDUserDeviceRegisterSetReportBlock(p->out, ^IOReturn(IOHIDReportType type, uint32_t id, const uint8_t *r, CFIndex len) {
        if (verbose) printf("set type %d id %x len %ld: %x %x %x\n", type, id, (long)len, len ? r[0] : 0, len > 1 ? r[1] : 0, len > 2 ? r[2] : 0), fflush(stdout);
        if ((id & 0xff) == 1 && len > 1) select_report(p, r[1]);
        return kIOReturnSuccess;
    });
    p->queue = dispatch_queue_create("trackpad_bridge", DISPATCH_QUEUE_SERIAL);
    IOHIDUserDeviceSetDispatchQueue(p->out, p->queue);
    IOHIDUserDeviceSetCancelHandler(p->out, ^{ CFRelease(p->out); free(p); });
    IOHIDUserDeviceActivate(p->out);
    return true;
}

static void removed(void *ctx, IOReturn res, void *sender) {
    (void)res; (void)sender;
    struct pad *p = ctx;
    say("touchpad removed", 0);
    CFRelease(p->dev);
    IOHIDUserDeviceCancel(p->out);
}

static void matched(void *ctx, IOReturn res, void *sender, IOHIDDeviceRef dev) {
    (void)ctx; (void)res; (void)sender;
    int vid = 0;
    CFTypeRef v = IOHIDDeviceGetProperty(dev, CFSTR(kIOHIDVendorIDKey));
    if (v) CFNumberGetValue(v, kCFNumberIntType, &vid);
    if (vid == VENDOR_APPLE) return;        // includes the virtual one
    struct pad *p = calloc(1, sizeof *p);
    p->dev = dev; p->start = mach_absolute_time();
    if (!parse(p)) { say("touchpad layout not usable, contacts", p->n); free(p); return; }
    IOReturn r = IOHIDDeviceOpen(dev, kIOHIDOptionsTypeNone);
    say("touchpad found, open", r);
    if (r) { free(p); return; }
    if (!create(p)) { say("virtual trackpad could not be created", 0); IOHIDDeviceClose(dev, 0); free(p); return; }
    CFRetain(dev);
    say("virtual trackpad, contacts", p->n);
    IOHIDDeviceRegisterInputReportWithTimeStampCallback(dev, p->in, sizeof p->in, on_report, p);
    IOHIDDeviceRegisterRemovalCallback(dev, removed, p);
    IOHIDDeviceScheduleWithRunLoop(dev, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
}

// The pointer stops as soon as this thread has to wait for a busy CPU, so it runs in real time,
// like the threads of macOS that handle input. A report takes well below 0.5 ms.
static void run_realtime(void) {
    mach_timebase_info_data_t tb;
    mach_timebase_info(&tb);
    double ms = 1e6 * tb.denom / tb.numer;
    thread_time_constraint_policy_data_t t = {
        .period = 0, .computation = 0.5 * ms, .constraint = 2 * ms, .preemptible = 1,
    };
    kern_return_t e = thread_policy_set(mach_thread_self(), THREAD_TIME_CONSTRAINT_POLICY, (thread_policy_t)&t, THREAD_TIME_CONSTRAINT_POLICY_COUNT);
    if (e) say("no real time priority, result", e);
}

int main(int argc, char **argv) {
    verbose = argc > 1 && !strcmp(argv[1], "-v");
    run_realtime();
    IOHIDManagerRef mgr = IOHIDManagerCreate(NULL, kIOHIDOptionsTypeNone);
    if (!mgr) return 1;
    CFMutableDictionaryRef m = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    num(m, CFSTR(kIOHIDDeviceUsagePageKey), 0x0d);
    num(m, CFSTR(kIOHIDDeviceUsageKey), 0x05);
    IOHIDManagerSetDeviceMatching(mgr, m);
    IOHIDManagerRegisterDeviceMatchingCallback(mgr, matched, NULL);
    IOHIDManagerScheduleWithRunLoop(mgr, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
    say("waiting for touchpads", 0);
    CFRunLoopRun();
    return 0;
}
