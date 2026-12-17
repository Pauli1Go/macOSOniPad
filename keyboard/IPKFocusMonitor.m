#import "IPKFocusMonitor.h"
#import <dlfcn.h>
#import <stdio.h>

// Dynamic Accessibility bindings (clean under arm64-apple-ios18.0-macabi Catalyst SDK)
typedef const void *IPKAXElementRef;
typedef int32_t IPKAXError;
enum { kIPKAXSuccess = 0 };

typedef Boolean (*fn_AXIsProcessTrustedWithOptions)(CFDictionaryRef);
typedef Boolean (*fn_AXIsProcessTrusted)(void);
typedef IPKAXElementRef (*fn_AXUIElementCreateSystemWide)(void);
typedef IPKAXError (*fn_AXUIElementCopyAttributeValue)(IPKAXElementRef, CFStringRef, CFTypeRef *);
typedef IPKAXError (*fn_AXUIElementIsAttributeSettable)(IPKAXElementRef, CFStringRef, Boolean *);
typedef IPKAXError (*fn_AXUIElementCopyElementAtPosition)(IPKAXElementRef, float, float, IPKAXElementRef *);
typedef Boolean (*fn_AXValueGetValue)(CFTypeRef, int32_t, void *);

static fn_AXIsProcessTrustedWithOptions pAXIsProcessTrustedWithOptions;
static fn_AXIsProcessTrusted pAXIsProcessTrusted;
static fn_AXUIElementCreateSystemWide pAXCreateSystemWide;
static fn_AXUIElementCopyAttributeValue pAXCopyAttr;
static fn_AXUIElementIsAttributeSettable pAXIsSettable;
static fn_AXUIElementCopyElementAtPosition pAXCopyAtPos;
static fn_AXValueGetValue pAXValueGetValue;

static void init_ax_symbols(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *h = dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", RTLD_LAZY);
        if (!h) return;
        pAXIsProcessTrustedWithOptions = dlsym(h, "AXIsProcessTrustedWithOptions");
        pAXIsProcessTrusted            = dlsym(h, "AXIsProcessTrusted");
        pAXCreateSystemWide            = dlsym(h, "AXUIElementCreateSystemWide");
        pAXCopyAttr                    = dlsym(h, "AXUIElementCopyAttributeValue");
        pAXIsSettable                  = dlsym(h, "AXUIElementIsAttributeSettable");
        pAXCopyAtPos                   = dlsym(h, "AXUIElementCopyElementAtPosition");
        pAXValueGetValue               = dlsym(h, "AXValueGetValue");
    });
}

@implementation IPKFocusedFieldInfo
@end

@interface IPKFocusMonitor () {
    CFMachPortRef _eventTap;
    CFRunLoopSourceRef _runLoopSource;
    NSTimeInterval _lastTouchEventTime;
    uint64_t _evalGeneration;
}
@end

@implementation IPKFocusMonitor

- (instancetype)init {
    self = [super init];
    if (self) {
        init_ax_symbols();
        _triggerMode = IPKTriggerModeMouseAndTouch;
    }
    return self;
}

- (BOOL)accessibilityTrusted {
    return pAXIsProcessTrusted ? (pAXIsProcessTrusted() ? YES : NO) : NO;
}

static NSString *copyAXString(IPKAXElementRef el, CFStringRef attr) {
    if (!el || !pAXCopyAttr) return nil;
    CFTypeRef val = NULL;
    if (pAXCopyAttr(el, attr, &val) != kIPKAXSuccess || !val) return nil;
    NSString *res = nil;
    if (CFGetTypeID(val) == CFStringGetTypeID()) {
        res = [(__bridge NSString *)val copy];
    }
    CFRelease(val);
    return res;
}

static BOOL copyAXBool(IPKAXElementRef el, CFStringRef attr, BOOL defaultVal) {
    if (!el || !pAXCopyAttr) return defaultVal;
    CFTypeRef val = NULL;
    if (pAXCopyAttr(el, attr, &val) != kIPKAXSuccess || !val) return defaultVal;
    BOOL res = defaultVal;
    if (CFGetTypeID(val) == CFBooleanGetTypeID()) {
        res = CFBooleanGetValue((CFBooleanRef)val) ? YES : NO;
    }
    CFRelease(val);
    return res;
}

static BOOL isAXSettable(IPKAXElementRef el, CFStringRef attr) {
    if (!el || !pAXIsSettable) return NO;
    Boolean settable = false;
    if (pAXIsSettable(el, attr, &settable) != kIPKAXSuccess) return NO;
    return settable ? YES : NO;
}

static BOOL elementLooksEditable(IPKAXElementRef el, BOOL *outSecure, NSString **outRole, NSString **outContext) {
    if (!el) return NO;
    NSString *role    = copyAXString(el, CFSTR("AXRole"));
    NSString *subrole = copyAXString(el, CFSTR("AXSubrole"));
    if (outRole) *outRole = role;

    BOOL enabled = copyAXBool(el, CFSTR("AXEnabled"), YES);
    if (!enabled) return NO;

    BOOL isSecure = [subrole isEqualToString:@"AXSecureTextField"];
    if (outSecure) *outSecure = isSecure;

    BOOL editable = NO;
    if ([role isEqualToString:@"AXTextField"] ||
        [role isEqualToString:@"AXTextArea"]  ||
        [role isEqualToString:@"AXComboBox"]  ||
        [role isEqualToString:@"AXSearchField"]) {
        // Make sure it's not a read-only static text area (e.g. Help viewer / log box)
        // Terminal.app reports AXTextArea with settable AXSelectedTextRange (and sometimes non-settable AXValue)
        BOOL valSettable = isAXSettable(el, CFSTR("AXValue"));
        BOOL selSettable = isAXSettable(el, CFSTR("AXSelectedTextRange"));
        BOOL axEditable  = copyAXBool(el, CFSTR("AXEditable"), NO);
        editable = valSettable || selSettable || axEditable || [role isEqualToString:@"AXTextField"] || [role isEqualToString:@"AXComboBox"] || [role isEqualToString:@"AXSearchField"];
    } else if ([subrole isEqualToString:@"AXSearchField"] || isSecure) {
        editable = YES;
    } else if (copyAXBool(el, CFSTR("AXEditable"), NO)) {
        // WebKit / Safari / Chrome / Electron contenteditable & DOM inputs
        editable = YES;
    } else if (([role isEqualToString:@"AXWebArea"] || [role isEqualToString:@"AXGroup"] || [role isEqualToString:@"AXStaticText"]) &&
               isAXSettable(el, CFSTR("AXValue"))) {
        editable = YES;
    }

    if (editable && !isSecure && outContext) {
        NSString *val = copyAXString(el, CFSTR("AXValue"));
        if (val.length > 0) {
            // Keep last 64 chars around caret for predictive bar / autocorrect context
            if (val.length > 64) {
                val = [val substringFromIndex:val.length - 64];
            }
            *outContext = val;
        }
    }
    return editable;
}

- (IPKFocusedFieldInfo *)queryFieldWithOptionalHitPoint:(const CGPoint *)hitPt {
    IPKFocusedFieldInfo *info = [IPKFocusedFieldInfo new];
    if (!pAXCreateSystemWide || !pAXCopyAttr) return info;

    IPKAXElementRef sys = pAXCreateSystemWide();
    if (!sys) return info;

    CFTypeRef focused = NULL;
    if (pAXCopyAttr(sys, CFSTR("AXFocusedUIElement"), &focused) == kIPKAXSuccess && focused) {
        BOOL sec = NO;
        NSString *role = nil;
        NSString *ctx = nil;
        if (elementLooksEditable(focused, &sec, &role, &ctx)) {
            info.isEditableTextField = YES;
            info.isSecure = sec;
            info.role = role;
            info.contextText = ctx;
        } else {
            info.role = role;
            // Some webviews / Electron apps focus a child inside an editable parent, or vice versa:
            // check immediate AXParent once for AXEditable / AXTextField / AXComboBox.
            CFTypeRef parent = NULL;
            if (pAXCopyAttr(focused, CFSTR("AXParent"), &parent) == kIPKAXSuccess && parent) {
                if (elementLooksEditable(parent, &sec, &role, &ctx)) {
                    info.isEditableTextField = YES;
                    info.isSecure = sec;
                    info.role = role;
                    info.contextText = ctx;
                }
                CFRelease(parent);
            }
        }
        CFRelease(focused);
    }

    // Fallback: if focused element wasn't recognized (e.g., certain Chromium/Electron inputs before AX tree refreshes),
    // inspect the element directly under the clicked point!
    if (!info.isEditableTextField && hitPt && pAXCopyAtPos) {
        IPKAXElementRef hitEl = NULL;
        if (pAXCopyAtPos(sys, (float)hitPt->x, (float)hitPt->y, &hitEl) == kIPKAXSuccess && hitEl) {
            BOOL sec = NO;
            NSString *role = nil;
            NSString *ctx = nil;
            if (elementLooksEditable(hitEl, &sec, &role, &ctx)) {
                info.isEditableTextField = YES;
                info.isSecure = sec;
                info.role = role;
                info.contextText = ctx;
            }
            CFRelease(hitEl);
        }
    }

    CFRelease(sys);
    return info;
}

- (IPKFocusedFieldInfo *)queryCurrentFocusedField {
    return [self queryFieldWithOptionalHitPoint:NULL];
}

static BOOL eventLooksLikeDirectTouch(CGEventRef event, NSTimeInterval lastTouchTS) {
    // Check macOS CGEvent mouse subtype (kCGMouseEventSubtype == 3 is NX_SUBTYPE_TABLET_POINT,
    // and direct touch / BKHIDDirectTouchEventProcessor also sets gesture/touch event types 29/30).
    int64_t subtype = CGEventGetIntegerValueField(event, kCGMouseEventSubtype);
    if (subtype == 1 || subtype == 2 || subtype == 3) {
        return YES;
    }
    NSTimeInterval now = CFAbsoluteTimeGetCurrent();
    if (now - lastTouchTS < 0.25) {
        return YES;
    }
    return NO;
}

static CGEventRef eventTapCallback(CGEventTapProxy proxy, CGEventType type, CGEventRef event, void *refcon) {
    IPKFocusMonitor *mon = (__bridge IPKFocusMonitor *)refcon;
    if (type == kCGEventTapDisabledByTimeout || type == kCGEventTapDisabledByUserInput) {
        if (mon->_eventTap) CGEventTapEnable(mon->_eventTap, true);
        return event;
    }
    // Track native touch/gesture events (NSEventTypeGesture = 29, NSEventTypeDirectTouch = 37)
    if ((int)type == 29 || (int)type == 37 || (int)type == 30) {
        mon->_lastTouchEventTime = CFAbsoluteTimeGetCurrent();
        return event;
    }
    if (type == kCGEventLeftMouseUp) {
        CGPoint loc = CGEventGetLocation(event);
        BOOL isTouch = eventLooksLikeDirectTouch(event, mon->_lastTouchEventTime);
        id<IPKFocusMonitorDelegate> del = mon.delegate;
        if (!del) return event;
        if ([del focusMonitorShouldIgnoreCGPoint:loc]) {
            return event;
        }
        uint64_t gen = ++mon->_evalGeneration;
        // Wait 70ms for the target app (Safari, Notes, Terminal, Electron) to update AXFocusedUIElement
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(70 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
            if (mon->_evalGeneration != gen) return;
            IPKFocusedFieldInfo *info = [mon queryFieldWithOptionalHitPoint:&loc];
            [del focusMonitorDidDetectField:info triggeredByTouch:isTouch];
        });
    }
    return event;
}

- (BOOL)start {
    if (_eventTap) return YES;

    if (pAXIsProcessTrustedWithOptions && !self.accessibilityTrusted) {
        NSDictionary *opts = @{@"AXTrustedCheckOptionPrompt": @YES};
        pAXIsProcessTrustedWithOptions((__bridge CFDictionaryRef)opts);
    }
    if (!CGPreflightPostEventAccess()) {
        CGRequestPostEventAccess();
    }

    // Listen to left-mouse-up plus direct-touch/gesture events (passive listen-only — never blocks input!)
    CGEventMask mask = CGEventMaskBit(kCGEventLeftMouseUp) |
                       (1ULL << 29) | (1ULL << 30) | (1ULL << 37);
    _eventTap = CGEventTapCreate(kCGSessionEventTap,
                                 kCGHeadInsertEventTap,
                                 kCGEventTapOptionListenOnly,
                                 mask,
                                 eventTapCallback,
                                 (__bridge void *)self);
    if (!_eventTap) {
        fprintf(stderr, "[IPKFocusMonitor] WARNING: CGEventTapCreate failed (grant Input Monitoring & Accessibility permissions).\n");
        return NO;
    }
    _runLoopSource = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, _eventTap, 0);
    CFRunLoopAddSource(CFRunLoopGetMain(), _runLoopSource, kCFRunLoopCommonModes);
    CGEventTapEnable(_eventTap, true);
    fprintf(stderr, "[IPKFocusMonitor] Started (AXTrusted=%d, triggerMode=%s)\n",
            self.accessibilityTrusted,
            self.triggerMode == IPKTriggerModeTouchOnly ? "touch-only" : "mouse+touch");
    return YES;
}

- (void)stop {
    if (_runLoopSource) {
        CFRunLoopRemoveSource(CFRunLoopGetMain(), _runLoopSource, kCFRunLoopCommonModes);
        CFRelease(_runLoopSource);
        _runLoopSource = NULL;
    }
    if (_eventTap) {
        CFRelease(_eventTap);
        _eventTap = NULL;
    }
}

- (void)dealloc {
    [self stop];
}

@end
