/*
 * IPKMain.m - Real Apple iPadOS 27.3 UIKeyboard host for macOS 27 (Mac Catalyst).
 *
 * Features:
 *   - Genuine UIKitCore UIKeyboardViewController + UIKeyboardLayoutStar backed by
 *     Apple's real 24C69 KBLayouts_iPad.dat inside a non-activating floating NSPanel
 *     with genuine macOS behind-window NSVisualEffectView frosted blur.
 *   - Automatic macOS Light Mode / Dark Mode awareness across backdrop, Apple
 *     UIKeyboardLayoutStar, Magic Keyboard overlay, Top Bar, and Emoji picker.
 *   - Default Apple Magic Keyboard (MJLX4) layout (esc before ~, •/⇪ caps lock,
 *     Globe, Control, Option, Command, Space, Command, Option, inverted-T arrows)
 *     plus one-tap .?123 / ABC Numbers & Symbols keyplane toggle.
 *   - Built-in iPadOS-style candidate & prediction bar:
 *       * Chinese Pinyin (Simplified & Traditional) powered directly by Apple's
 *         native /usr/lib/libmecabra.dylib (sentence segmentation, partial prefix
 *         selection, emoji predictions, fullwidth punctuation — zero shrink!).
 *       * English predictive text powered by UIKit UITextChecker (auto-hidden when idle).
 *   - Live Emoji picker backed by macOS 27.3 EmojiFoundation (all 9 Apple categories).
 *   - Smart Return auto-dismiss & unobtrusive circular AssistiveTouch-style toggle dot.
 */

#import <UIKit/UIKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <math.h>
#import <stdio.h>

#import "IPKInjector.h"
#import "IPKInputSources.h"
#import "IPKCandidateEngine.h"
#import "IPKFocusMonitor.h"
#import "IPKFloatingButton.h"
#import "IPKTopBar.h"
#import "IPKMagicOverlay.h"
#import "IPKEmojiView.h"

// ---------------------------------------------------------------------------
// Global UIKitCore keyboard runtime configuration & swizzles
// ---------------------------------------------------------------------------

static id g_kbSerializer = nil;
static IMP g_origSetKBName = NULL;
static IMP g_origSubsume = NULL;
static IMP g_origTraitsForKey = NULL;

static CGFloat g_targetKBWidth = 1366.0;
static NSString *g_activeKBLayoutName = @"Wildcat-LandscapeFudge-QWERTY";
static BOOL g_magicModeActive = YES;
static BOOL g_symbolsModeActive = NO;
static CGRect g_dfR1Left   = { {0, 0}, {0, 0} };
static CGRect g_dfR1Second = { {0, 0}, {0, 0} };
static CGRect g_dfR1Right  = { {0, 0}, {0, 0} };
static CGRect g_dfR3A      = { {0, 0}, {0, 0} };
static CGRect g_dfR3S      = { {0, 0}, {0, 0} };
static CGRect g_dfR5Union  = { {0, 0}, {0, 0} };

static IPKLayoutStyle g_initialLayoutStyle = IPKLayoutStyleMagicMJLX4;
static IPKTriggerMode g_initialTriggerMode = IPKTriggerModeMouseAndTouch;
static IPKReturnDismissMode g_initialReturnMode = IPKReturnDismissSmart;
static NSInteger g_forcedAppearance = 0; // 0=auto, 1=light, 2=dark
static BOOL g_initialFullWidth = NO;
static BOOL g_showOnLaunch = NO;

@class IPKKeyboardHostVC;
static __weak IPKKeyboardHostVC *g_hostVC = nil;

static BOOL system_is_dark_mode(void) {
    if (g_forcedAppearance == 1) return NO;
    if (g_forcedAppearance == 2) return YES;
    CFPropertyListRef val = CFPreferencesCopyAppValue(CFSTR("AppleInterfaceStyle"), kCFPreferencesAnyApplication);
    BOOL isDark = NO;
    if (val) {
        if (CFGetTypeID(val) == CFStringGetTypeID()) {
            isDark = (CFStringCompare((CFStringRef)val, CFSTR("Dark"), kCFCompareCaseInsensitive) == kCFCompareEqualTo);
        }
        CFRelease(val);
    }
    return isDark;
}

static CGRect kb_tree_padded_frame(id tree) {
    if ([tree respondsToSelector:sel_registerName("paddedFrame")]) {
        CGRect pf = ((CGRect (*)(id, SEL))objc_msgSend)(tree, sel_registerName("paddedFrame"));
        if (pf.size.width > 1.0 && pf.size.height > 1.0) return pf;
    }
    if ([tree respondsToSelector:sel_registerName("frame")]) {
        return ((CGRect (*)(id, SEL))objc_msgSend)(tree, sel_registerName("frame"));
    }
    return CGRectZero;
}

static BOOL is_magic_replaced_key(id key, id keyplane) {
    if (!g_magicModeActive || !key || !keyplane) return NO;
    CGRect kpFrame = [keyplane respondsToSelector:sel_registerName("frame")]
        ? ((CGRect (*)(id, SEL))objc_msgSend)(keyplane, sel_registerName("frame")) : CGRectZero;
    if (kpFrame.size.width < 100.0 || kpFrame.size.height < 100.0) return NO;
    CGFloat W = kpFrame.size.width;
    CGFloat H = kpFrame.size.height;
    NSString *name = [key respondsToSelector:sel_registerName("name")]
        ? (((id (*)(id, SEL))objc_msgSend)(key, sel_registerName("name")) ?: @"") : @"";
    if ([name containsString:@"Tab"] || [name containsString:@"Shift"]) return NO;

    CGRect pf = kb_tree_padded_frame(key);
    if (pf.size.width < 1.0 || pf.size.height < 1.0) return NO;

    // Always replace Row 5 in Magic Keyboard mode
    BOOL isRow5 = (pf.origin.y >= 0.78 * H);
    if (isRow5) return YES;

    // On Alternate (Numbers & Symbols) keyplane, let Apple's real Row 1 & Row 3 (#+=) keys show!
    if (g_symbolsModeActive) return NO;

    BOOL isRow1Left = (pf.origin.y < 0.12 * H) &&
                      ([name containsString:@"Grave-Accent"] || [name containsString:@"Tilde"] || pf.origin.x < 0.04 * W);
    BOOL isRow3Caps = ([name containsString:@"Caps-Lock"] || [name containsString:@"Roman-to-Non-Roman"]);
    return (isRow1Left || isRow3Caps);
}

static id swz_traitsForKey(id self, SEL _cmd, id key, id keyplane) {
    id orig = ((id (*)(id, SEL, id, id))g_origTraitsForKey)(self, _cmd, key, keyplane);

    // Record Apple's EXACT rendered displayFrame (rounded-rect visual keycap inside UIKBKeyplaneView!)
    if (!g_symbolsModeActive && orig && key && keyplane && [orig respondsToSelector:sel_registerName("geometry")]) {
        id geom = ((id (*)(id, SEL))objc_msgSend)(orig, sel_registerName("geometry"));
        if (geom && [geom respondsToSelector:sel_registerName("displayFrame")]) {
            CGRect df = ((CGRect (*)(id, SEL))objc_msgSend)(geom, sel_registerName("displayFrame"));
            CGRect kpFrame = [keyplane respondsToSelector:sel_registerName("frame")]
                ? ((CGRect (*)(id, SEL))objc_msgSend)(keyplane, sel_registerName("frame")) : CGRectZero;
            if (df.size.width > 10.0 && df.size.height > 10.0 && kpFrame.size.width > 100.0 && kpFrame.size.height > 100.0) {
                CGFloat kpW = kpFrame.size.width;
                CGFloat kpH = kpFrame.size.height;
                NSString *name = [key respondsToSelector:sel_registerName("name")]
                    ? (((id (*)(id, SEL))objc_msgSend)(key, sel_registerName("name")) ?: @"") : @"";
                if (df.origin.y < 0.14 * kpH && ![name containsString:@"Tab"]) {
                    if ([name containsString:@"Grave-Accent"] || [name containsString:@"Tilde"] || df.origin.x < 0.04 * kpW) {
                        g_dfR1Left = df;
                    } else if (df.origin.x >= 0.05 * kpW && df.origin.x < 0.14 * kpW) {
                        if (g_dfR1Second.size.width < 1.0 || df.origin.x < g_dfR1Second.origin.x) {
                            g_dfR1Second = df;
                        }
                    } else if ([name containsString:@"Delete"] || CGRectGetMaxX(df) > 0.92 * kpW) {
                        g_dfR1Right = df;
                    }
                } else if (df.origin.y >= 0.34 * kpH && df.origin.y < 0.56 * kpH) {
                    if (![name containsString:@"Caps-Lock"] && ![name containsString:@"Roman-to-Non-Roman"] &&
                        df.origin.x >= 0.10 * kpW && df.origin.x < 0.25 * kpW) {
                        if (g_dfR3A.size.width < 1.0 || df.origin.x < g_dfR3A.origin.x) {
                            if (g_dfR3A.size.width > 1.0 && df.origin.x < g_dfR3A.origin.x) g_dfR3S = g_dfR3A;
                            g_dfR3A = df;
                        } else if (df.origin.x > g_dfR3A.origin.x + 20.0 &&
                                   (g_dfR3S.size.width < 1.0 || df.origin.x < g_dfR3S.origin.x)) {
                            g_dfR3S = df;
                        }
                    }
                } else if (df.origin.y >= 0.76 * kpH) {
                    if (g_dfR5Union.size.width < 1.0) g_dfR5Union = df;
                    else g_dfR5Union = CGRectUnion(g_dfR5Union, df);
                }
            }
        }
    }

    if (is_magic_replaced_key(key, keyplane)) {
        Class rt = objc_getClass("UIKBRenderTraits");
        if (rt && [rt respondsToSelector:sel_registerName("emptyTraits")]) {
            return ((id (*)(id, SEL))objc_msgSend)(rt, sel_registerName("emptyTraits"));
        }
        return nil;
    }
    return orig;
}

static void fix_key_labels(id tree) {
    if (!tree || ![tree isKindOfClass:objc_getClass("UIKBTree")]) return;
    NSString *name = ((id (*)(id, SEL))objc_msgSend)(tree, sel_registerName("name"));
    NSString *disp = ((id (*)(id, SEL))objc_msgSend)(tree, sel_registerName("displayString"));
    NSString *repr = [tree respondsToSelector:sel_registerName("representedString")]
        ? ((id (*)(id, SEL))objc_msgSend)(tree, sel_registerName("representedString")) : nil;

    // Replace generic currency/symbol placeholders (¤ -> $, $1 -> $, $2 -> •, $3 -> €, $4 -> £)
    NSDictionary<NSString *, NSString *> *placeholders = @{
        @"¤": @"$", @"$1": @"$", @"$2": @"•", @"$3": @"€", @"$4": @"£",
    };
    if (disp.length && placeholders[disp]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tree, sel_registerName("setDisplayString:"), placeholders[disp]);
    } else if ([disp containsString:@"¤"]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tree, sel_registerName("setDisplayString:"),
            [disp stringByReplacingOccurrencesOfString:@"¤" withString:@"$"]);
    }
    if (repr.length && placeholders[repr]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tree, sel_registerName("setRepresentedString:"), placeholders[repr]);
    } else if ([repr containsString:@"¤"]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tree, sel_registerName("setRepresentedString:"),
            [repr stringByReplacingOccurrencesOfString:@"¤" withString:@"$"]);
    }
    if ([tree respondsToSelector:sel_registerName("secondaryDisplayStrings")]) {
        NSArray *secs = ((id (*)(id, SEL))objc_msgSend)(tree, sel_registerName("secondaryDisplayStrings"));
        if ([secs isKindOfClass:[NSArray class]] && secs.count > 0) {
            BOOL dirty = NO;
            NSMutableArray *m = [NSMutableArray arrayWithCapacity:secs.count];
            for (id s in secs) {
                if ([s isKindOfClass:[NSString class]] && [s containsString:@"¤"]) {
                    [m addObject:[s stringByReplacingOccurrencesOfString:@"¤" withString:@"$"]];
                    dirty = YES;
                } else {
                    [m addObject:s];
                }
            }
            if (dirty && [tree respondsToSelector:sel_registerName("setSecondaryDisplayStrings:")]) {
                ((void (*)(id, SEL, id))objc_msgSend)(tree, sel_registerName("setSecondaryDisplayStrings:"), m);
            }
        }
    }
    if ([tree respondsToSelector:sel_registerName("secondaryRepresentedStrings")]) {
        NSArray *secs = ((id (*)(id, SEL))objc_msgSend)(tree, sel_registerName("secondaryRepresentedStrings"));
        if ([secs isKindOfClass:[NSArray class]] && secs.count > 0) {
            BOOL dirty = NO;
            NSMutableArray *m = [NSMutableArray arrayWithCapacity:secs.count];
            for (id s in secs) {
                if ([s isKindOfClass:[NSString class]] && [s containsString:@"¤"]) {
                    [m addObject:[s stringByReplacingOccurrencesOfString:@"¤" withString:@"$"]];
                    dirty = YES;
                } else {
                    [m addObject:s];
                }
            }
            if (dirty && [tree respondsToSelector:sel_registerName("setSecondaryRepresentedStrings:")]) {
                ((void (*)(id, SEL, id))objc_msgSend)(tree, sel_registerName("setSecondaryRepresentedStrings:"), m);
            }
        }
    }

    if ([disp isEqualToString:@"more"] || [name containsString:@"More-Key"]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tree, sel_registerName("setDisplayString:"), @".?123");
    } else if ([disp isEqualToString:@"international"] || [name containsString:@"International-Key"]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tree, sel_registerName("setDisplayString:"), @"🌐");
    } else if ([name containsString:@"Caps-Lock-Key"]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tree, sel_registerName("setDisplayString:"), @"caps lock");
    } else if ([name containsString:@"Delete-Key"]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tree, sel_registerName("setDisplayString:"), @"delete");
    } else if ([name containsString:@"Return-Key"] && (!disp.length || [disp isEqualToString:@"\n"])) {
        ((void (*)(id, SEL, id))objc_msgSend)(tree, sel_registerName("setDisplayString:"), @"return");
    } else if ([name containsString:@"Shift-Key"]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tree, sel_registerName("setDisplayString:"), @"shift");
    }
    NSArray *subs = ((id (*)(id, SEL))objc_msgSend)(tree, sel_registerName("subtrees"));
    for (id st in subs) fix_key_labels(st);
}

static NSString *locate_kb_layouts_dat(void) {
    NSString *bundled = [[NSBundle mainBundle] pathForResource:@"KBLayouts_iPad" ofType:@"dat"];
    if (bundled && [[NSFileManager defaultManager] fileExistsAtPath:bundled]) return bundled;
    const char *envPath = getenv("IPK_KBLAYOUTS_PATH");
    if (envPath && envPath[0]) {
        NSString *ep = [NSString stringWithUTF8String:envPath];
        if ([[NSFileManager defaultManager] fileExistsAtPath:ep]) return ep;
    }
    NSArray<NSString *> *fallbacks = @[
        @"/System/Library/PrivateFrameworks/TextInputUI.framework/KBLayouts_iPad.dat",
    ];
    for (NSString *p in fallbacks) {
        if ([[NSFileManager defaultManager] fileExistsAtPath:p]) return p;
    }
    return nil;
}

static id load_kb_tree(NSString *requestedName) {
    if (!g_kbSerializer) {
        Class gs = objc_getClass("TUIKBGraphSerialization");
        NSString *path = locate_kb_layouts_dat();
        if (!path) {
            fprintf(stderr, "[IPK] ERROR: KBLayouts_iPad.dat not found!\n");
            return nil;
        }
        NSData *dat = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
        g_kbSerializer = [[gs alloc] init];
        ((void (*)(id, SEL, id))objc_msgSend)(g_kbSerializer, sel_registerName("setSerializedData:"), dat);
        fprintf(stderr, "[IPK] Loaded Apple KBLayouts_iPad.dat (%lu bytes) from %s\n",
                (unsigned long)dat.length, path.UTF8String);
    }
    NSString *name = g_activeKBLayoutName.length ? g_activeKBLayoutName : requestedName;
    if (!name.length) name = @"Wildcat-LandscapeFudge-QWERTY";
    id kb = ((id (*)(id, SEL, id))objc_msgSend)(g_kbSerializer, sel_registerName("keyboardForName:"), name);
    if (!kb) kb = ((id (*)(id, SEL, id))objc_msgSend)(g_kbSerializer, sel_registerName("keyboardForName:"), @"Wildcat-LandscapeFudge-QWERTY");
    if (!kb) kb = ((id (*)(id, SEL, id))objc_msgSend)(g_kbSerializer, sel_registerName("keyboardForName:"), @"Wildcat-Landscape-QWERTY");
    id copy = [kb copy];
    fix_key_labels(copy);
    return copy;
}

static void ret_void(id self, SEL _cmd) { (void)self; (void)_cmd; }
static BOOL ret_NO(id self, SEL _cmd) { return NO; }
static BOOL ret_YES(id self, SEL _cmd) { return YES; }
static BOOL ret_YES_1(id self, SEL _cmd, id a) { return YES; }
static BOOL ret_NO_1(id self, SEL _cmd, BOOL a) { return NO; }
static BOOL ret_NO_3(id self, SEL _cmd, id a, BOOL b, BOOL c) { return NO; }
static NSInteger ret_iPadIdiom(id self, SEL _cmd) { return UIUserInterfaceIdiomPad; }
static CGFloat ret_kbWidth(id self, SEL _cmd) { return g_targetKBWidth; }
static CGRect ret_traitsBounds(id self, SEL _cmd) { return CGRectMake(0, 0, g_targetKBWidth, 1024.0); }
static CGFloat ret_btnBarWidth(id self, SEL _cmd, id tc, NSInteger ori) { return 220.0; }

static BOOL swz_subsume(id self, SEL _cmd, id d, id i, id f, BOOL r) {
    @try {
        return ((BOOL (*)(id, SEL, id, id, id, BOOL))g_origSubsume)(self, _cmd, d, i, f, r);
    } @catch (NSException *ex) {
        return NO;
    }
}

static Class swz_layoutClass(id self, SEL _cmd, NSString *inputMode, NSInteger kbType, id traits) {
    return objc_getClass("UIKeyboardLayoutStar");
}
static id swz_kbFromFactory(id self, SEL _cmd, NSString *name, id traits) { return load_kb_tree(name); }
static CGSize swz_kbSize(id self, SEL _cmd, id mode, id traits, NSInteger kbType) {
    return CGSizeMake(g_targetKBWidth, [g_activeKBLayoutName containsString:@"Fudge"] ? 416.0 : 352.0);
}
static void swz_setKBName(id self, SEL _cmd, NSString *name, NSInteger appearance) {
    NSString *target = g_activeKBLayoutName.length ? g_activeKBLayoutName : @"Wildcat-LandscapeFudge-QWERTY";
    ((void (*)(id, SEL, id, NSInteger))g_origSetKBName)(self, _cmd, target, appearance);
}

static void swizzle(Class cls, SEL sel, IMP imp, BOOL isCls, IMP *origOut) {
    if (!cls) return;
    Method m = class_getInstanceMethod(isCls ? object_getClass((id)cls) : cls, sel);
    if (m) {
        IMP prev = method_setImplementation(m, imp);
        if (origOut) *origOut = prev;
    }
}

// ---------------------------------------------------------------------------
// Text Proxy: routes real UIKeyboardImpl keystrokes to our controller
// ---------------------------------------------------------------------------

@protocol IPKTextProxyDelegate <NSObject>
- (void)textProxyInsertText:(NSString *)text;
- (void)textProxyDeleteBackwardCount:(NSUInteger)count;
@end

@interface IPKTextProxy : UITextView
@property (nonatomic, weak, nullable) id<IPKTextProxyDelegate> proxyDelegate;
@property (nonatomic, assign) BOOL suppressForwarding;
- (void)syncContextSilently:(nullable NSString *)context secure:(BOOL)secure;
@end

@implementation IPKTextProxy

- (BOOL)canBecomeFirstResponder { return YES; }

- (void)syncContextSilently:(nullable NSString *)context secure:(BOOL)secure {
    self.suppressForwarding = YES;
    self.secureTextEntry = secure;
    // Keep UIKitCore internal autocorrect off (we provide live UITextChecker + Mecabra candidates in IPKTopBar!)
    self.autocorrectionType = UITextAutocorrectionTypeNo;
    self.spellCheckingType  = UITextSpellCheckingTypeNo;
    self.text = (!secure && context) ? context : @"";
    self.selectedRange = NSMakeRange(self.text.length, 0);
    self.suppressForwarding = NO;
}

- (void)insertText:(NSString *)text {
    if (!self.suppressForwarding && text.length > 0) {
        [self.proxyDelegate textProxyInsertText:text];
    }
    [super insertText:text];
    if (self.text.length > 256) {
        self.suppressForwarding = YES;
        self.text = [self.text substringFromIndex:self.text.length - 64];
        self.selectedRange = NSMakeRange(self.text.length, 0);
        self.suppressForwarding = NO;
    }
}

- (void)deleteBackward {
    if (!self.suppressForwarding) {
        [self.proxyDelegate textProxyDeleteBackwardCount:1];
    }
    [super deleteBackward];
}

- (void)replaceRange:(UITextRange *)range withText:(NSString *)text {
    if (!self.suppressForwarding && range) {
        NSInteger startIdx = [self offsetFromPosition:self.beginningOfDocument toPosition:range.start];
        NSInteger endIdx   = [self offsetFromPosition:self.beginningOfDocument toPosition:range.end];
        NSInteger delCount = MAX(0, endIdx - startIdx);
        if (delCount > 0) [self.proxyDelegate textProxyDeleteBackwardCount:(NSUInteger)delCount];
        if (text.length > 0) [self.proxyDelegate textProxyInsertText:text];
    }
    BOOL prev = self.suppressForwarding;
    self.suppressForwarding = YES;
    [super replaceRange:range withText:text];
    self.suppressForwarding = prev;
}

@end

// ---------------------------------------------------------------------------
// Non-activating NSPanel class
// ---------------------------------------------------------------------------

static Class get_or_register_keyboard_panel_class(void) {
    Class existing = objc_getClass("IPKKeyboardPanel");
    if (existing) return existing;
    Class nsPanel = objc_getClass("NSPanel");
    Class sub = objc_allocateClassPair(nsPanel, "IPKKeyboardPanel", 0);
    class_addMethod(sub, sel_registerName("canBecomeKeyWindow"), (IMP)ret_NO, "B16@0:8");
    class_addMethod(sub, sel_registerName("canBecomeMainWindow"), (IMP)ret_NO, "B16@0:8");
    objc_registerClassPair(sub);
    return sub;
}

// ---------------------------------------------------------------------------
// Main Keyboard Host Controller
// ---------------------------------------------------------------------------

@interface IPKKeyboardHostVC : UIViewController <
    IPKFocusMonitorDelegate,
    IPKFloatingButtonDelegate,
    IPKTopBarDelegate,
    IPKMagicOverlayDelegate,
    IPKEmojiViewDelegate,
    IPKTextProxyDelegate
>
@property (nonatomic, strong) UIView *backdropTint;
@property (nonatomic, strong) IPKTopBar *topBar;
@property (nonatomic, strong) UIViewController *kbVC;
@property (nonatomic, strong) IPKMagicOverlay *magicOverlay;
@property (nonatomic, strong) IPKEmojiView *emojiView;
@property (nonatomic, strong) IPKTextProxy *proxy;
@property (nonatomic, strong) IPKCandidateEngine *candidateEngine;
@property (nonatomic, strong) IPKFocusMonitor *focusMonitor;
@property (nonatomic, strong) IPKFloatingButtonController *floatingBtn;
@property (nonatomic, strong) id keyboardPanel;
@property (nonatomic, strong) id panelVisualEffectView;

@property (nonatomic, strong) IPKInputSource *activeInputSource;
@property (nonatomic, copy, nullable) NSString *lastLoadedKBLayoutName;
@property (nonatomic, assign) BOOL darkMode;
@property (nonatomic, assign) BOOL lastLoadedDarkMode;
@property (nonatomic, assign) BOOL symbolsActive;
@property (nonatomic, assign) IPKLayoutStyle layoutStyle;
@property (nonatomic, assign) IPKReturnDismissMode returnDismissMode;
@property (nonatomic, copy, nullable) NSString *focusedFieldRole;
@property (nonatomic, assign) BOOL keyboardShown;
@property (nonatomic, assign) BOOL emojiShown;
@property (nonatomic, assign) BOOL manuallyPinned;
@property (nonatomic, assign) BOOL fullWidth;
@property (nonatomic, assign) BOOL panelReady;
@property (nonatomic, assign) CGRect currentVisiblePanelFrame;

- (void)hideKeyboardFromDismissKey;
- (void)cycleLanguageSafely;
- (void)onSystemAppearanceChanged;
@end

static void swz_dismissKB(id self, SEL _cmd) {
    dispatch_async(dispatch_get_main_queue(), ^{ [g_hostVC hideKeyboardFromDismissKey]; });
}
static void swz_hideKB(id self, SEL _cmd) {
    dispatch_async(dispatch_get_main_queue(), ^{ [g_hostVC hideKeyboardFromDismissKey]; });
}
static void swz_advanceInputMode(id self, SEL _cmd) {
    dispatch_async(dispatch_get_main_queue(), ^{ [g_hostVC cycleLanguageSafely]; });
}
static void swz_advanceInputMode1(id self, SEL _cmd, id a) {
    (void)self; (void)_cmd; (void)a;
    dispatch_async(dispatch_get_main_queue(), ^{ [g_hostVC cycleLanguageSafely]; });
}

@implementation IPKKeyboardHostVC

- (void)viewDidLoad {
    [super viewDidLoad];
    g_hostVC = self;
    _layoutStyle = g_initialLayoutStyle;
    _returnDismissMode = g_initialReturnMode;
    _fullWidth = g_initialFullWidth;
    _darkMode = system_is_dark_mode();
    _lastLoadedDarkMode = _darkMode;
    self.activeInputSource = [[IPKInputSources shared] currentSource];
    g_activeKBLayoutName = [self resolvedKBDatLayoutName];

    self.candidateEngine = [IPKCandidateEngine new];
    [self syncCandidateEngineMode];

    self.view.backgroundColor = [UIColor clearColor];

    // Translucent frosted tint sitting directly on top of AppKit's behind-window NSVisualEffectView!
    self.backdropTint = [[UIView alloc] initWithFrame:self.view.bounds];
    self.backdropTint.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    self.backdropTint.layer.cornerRadius = 18.0;
    self.backdropTint.layer.maskedCorners = kCALayerMinXMinYCorner | kCALayerMaxXMinYCorner;
    self.backdropTint.layer.masksToBounds = YES;
    self.backdropTint.layer.borderWidth = 0.75;
    [self.view addSubview:self.backdropTint];

    // Crisp, perfectly Y-aligned iPadOS-style Top Bar (Undo/Redo/Paste | Live Candidates | .?123/Lang/Emoji/Dismiss)
    self.topBar = [[IPKTopBar alloc] initWithFrame:CGRectMake(0, 0, 1366, 48)];
    self.topBar.delegate = self;
    self.topBar.darkMode = _darkMode;
    self.topBar.languageBadge = self.activeInputSource.shortBadge;
    [self.view addSubview:self.topBar];

    // Hidden UITextView proxy receiving UIKeyboardImpl keystrokes
    self.proxy = [[IPKTextProxy alloc] initWithFrame:CGRectMake(0, -120, 100, 30)];
    self.proxy.proxyDelegate = self;
    self.proxy.alpha = 0.01;
    self.proxy.keyboardAppearance = _darkMode ? UIKeyboardAppearanceDark : UIKeyboardAppearanceLight;
    self.proxy.autocorrectionType = UITextAutocorrectionTypeNo;
    self.proxy.spellCheckingType = UITextSpellCheckingTypeNo;
    [self.view addSubview:self.proxy];

    // Real Apple UIKeyboardViewController
    Class kbvcCls = objc_getClass("UIKeyboardViewController");
    self.kbVC = ((id (*)(id, SEL, NSUInteger))objc_msgSend)([kbvcCls alloc], sel_registerName("initWithServiceRole:"), 0);
    ((void (*)(id, SEL, id))objc_msgSend)(self.kbVC, sel_registerName("setTextInputView:"), self.proxy);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(self.kbVC, sel_registerName("setResizable:"), YES);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(self.kbVC, sel_registerName("setShouldUpdateLayoutAutomatically:"), YES);

    [self addChildViewController:self.kbVC];
    [self.view addSubview:self.kbVC.view];
    [self.kbVC didMoveToParentViewController:self];

    // Magic Keyboard (MJLX4) pass-through overlay on top of kbVC.view
    self.magicOverlay = [[IPKMagicOverlay alloc] initWithFrame:CGRectZero];
    self.magicOverlay.delegate = self;
    self.magicOverlay.darkMode = _darkMode;
    self.magicOverlay.languageBadge = self.activeInputSource.shortBadge;
    self.magicOverlay.hidden = (_layoutStyle != IPKLayoutStyleMagicMJLX4);
    [self.view addSubview:self.magicOverlay];

    // Native Apple EmojiFoundation Emoji picker drawer
    self.emojiView = [[IPKEmojiView alloc] initWithFrame:CGRectMake(0, 48, 1366, 442)];
    self.emojiView.delegate = self;
    self.emojiView.darkMode = _darkMode;
    self.emojiView.hidden = YES;
    [self.view addSubview:self.emojiView];

    self.focusMonitor = [IPKFocusMonitor new];
    self.focusMonitor.triggerMode = g_initialTriggerMode;
    self.focusMonitor.delegate = self;

    self.floatingBtn = [IPKFloatingButtonController new];
    self.floatingBtn.delegate = self;

    // Live-follow macOS Light Mode / Dark Mode changes via NSDistributedNotificationCenter!
    Class dncCls = objc_getClass("NSDistributedNotificationCenter");
    if (dncCls) {
        id dnc = ((id (*)(id, SEL))objc_msgSend)(dncCls, sel_registerName("defaultCenter"));
        ((void (*)(id, SEL, id, SEL, id, id))objc_msgSend)(
            dnc, sel_registerName("addObserver:selector:name:object:"),
            self, sel_registerName("onSystemAppearanceChanged"),
            @"AppleInterfaceThemeChangedNotification", nil);
    }

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [self setupNonActivatingPanel];
    });
}

// ---------------------------------------------------------------------------
// Input Source & Candidate Engine Mode Helpers
// ---------------------------------------------------------------------------

- (BOOL)isBuiltInMecabraPinyinSource:(IPKInputSource *)src {
    if (!src) return NO;
    NSString *lowID = src.sourceID.lowercaseString;
    NSString *lowNm = src.localizedName.lowercaseString;
    return [lowID containsString:@"scim"] || [lowNm containsString:@"pinyin"] ||
           [lowID containsString:@"tcim.pinyin"] || [lowID containsString:@"shuangpin"];
}

- (void)syncCandidateEngineMode {
    IPKInputSource *src = self.activeInputSource;
    if ([self isBuiltInMecabraPinyinSource:src]) {
        BOOL trad = [src.sourceID.lowercaseString containsString:@"tcim"] ||
                    [src.localizedName.lowercaseString containsString:@"traditional"];
        self.candidateEngine.mode = trad ? IPKCandidateModePinyinTraditional : IPKCandidateModePinyinSimplified;
        // Keep macOS TIS on U.S. while our built-in Apple libmecabra engine handles on-screen Pinyin,
        // so macOS's tiny floating desktop SCIM popup never clashes with our iPadOS candidate bar!
        [[IPKInputSources shared] selectSourceWithID:@"com.apple.keylayout.US"];
    } else if ([src.shortBadge isEqualToString:@"EN"] || [src.shortBadge isEqualToString:@"UK"]) {
        self.candidateEngine.mode = IPKCandidateModeEnglish;
    } else {
        self.candidateEngine.mode = IPKCandidateModeNone;
    }
    [self refreshTopBarCandidates];
}

- (void)refreshTopBarCandidates {
    BOOL isPinyin = (self.candidateEngine.mode == IPKCandidateModePinyinSimplified ||
                     self.candidateEngine.mode == IPKCandidateModePinyinTraditional);
    [self.topBar updateCandidates:self.candidateEngine.candidates
                  composingBuffer:self.candidateEngine.composingBuffer
                         isPinyin:isPinyin];
}

- (NSString *)resolvedKBDatLayoutName {
    if (self.layoutStyle == IPKLayoutStyleiPad4Row) {
        NSString *fudge = self.activeInputSource.ipadLayoutName ?: @"Wildcat-LandscapeFudge-QWERTY";
        return [fudge stringByReplacingOccurrencesOfString:@"LandscapeFudge" withString:@"Landscape"];
    }
    return self.activeInputSource.ipadLayoutName ?: @"Wildcat-LandscapeFudge-QWERTY";
}

// ---------------------------------------------------------------------------
// Light Mode / Dark Mode Appearance Synchronization
// ---------------------------------------------------------------------------

- (void)applySystemAppearance:(BOOL)dark reloadKB:(BOOL)reloadKB {
    self.darkMode = dark;

    // 1. UIKit window appearance
    if (self.view.window) {
        self.view.window.overrideUserInterfaceStyle = dark ? UIUserInterfaceStyleDark : UIUserInterfaceStyleLight;
    }

    // 2. AppKit behind-window NSVisualEffectView material + appearance
    if (self.panelVisualEffectView) {
        Class nsAppCls = objc_getClass("NSAppearance");
        NSString *appName = dark ? @"NSAppearanceNameDarkAqua" : @"NSAppearanceNameAqua";
        id appearance = ((id (*)(id, SEL, id))objc_msgSend)(nsAppCls, sel_registerName("appearanceNamed:"), appName);
        if (appearance) {
            ((void (*)(id, SEL, id))objc_msgSend)(self.panelVisualEffectView, sel_registerName("setAppearance:"), appearance);
        }
        // Dark: HUDWindow (13) strong frosted dark glass; Light: Sheet (11) crisp iPadOS light glass
        NSInteger mat = dark ? 13 : 11;
        ((void (*)(id, SEL, NSInteger))objc_msgSend)(self.panelVisualEffectView, sel_registerName("setMaterial:"), mat);
    }

    // 3. Translucent frosting tint (ensures high legibility over both pure white pages and dark wallpapers!)
    if (dark) {
        self.backdropTint.backgroundColor = [UIColor colorWithRed:0.11 green:0.115 blue:0.13 alpha:0.62];
        self.backdropTint.layer.borderColor = [[UIColor whiteColor] colorWithAlphaComponent:0.16].CGColor;
    } else {
        self.backdropTint.backgroundColor = [UIColor colorWithRed:0.84 green:0.855 blue:0.88 alpha:0.74];
        self.backdropTint.layer.borderColor = [[UIColor blackColor] colorWithAlphaComponent:0.12].CGColor;
    }

    // 4. Child UI components
    self.topBar.darkMode = dark;
    self.magicOverlay.darkMode = dark;
    self.emojiView.darkMode = dark;
    self.proxy.keyboardAppearance = dark ? UIKeyboardAppearanceDark : UIKeyboardAppearanceLight;

    // 5. Apple UIKeyboardLayoutStar renderConfig (darkConfig vs defaultConfig for crisp Light Mode!)
    if (reloadKB && self.panelReady && self.lastLoadedDarkMode != dark) {
        [self reloadKeyboardLayoutInPlaceForce:YES];
    }
}

- (void)onSystemAppearanceChanged {
    BOOL dark = system_is_dark_mode();
    if (dark != self.darkMode) {
        fprintf(stderr, "[IPK] System appearance changed -> %s\n", dark ? "Dark" : "Light");
        fflush(stderr);
        [self applySystemAppearance:dark reloadKB:YES];
    }
}

// ---------------------------------------------------------------------------
// Non-Activating NSPanel + Real AppKit Behind-Window NSVisualEffectView Blur
// ---------------------------------------------------------------------------

- (CGRect)computeTargetPanelFrame {
    id mainScr = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("mainScreen"));
    CGRect sf = ((CGRect (*)(id, SEL))objc_msgSend)(mainScr, sel_registerName("frame"));
    CGRect vf = ((CGRect (*)(id, SEL))objc_msgSend)(mainScr, sel_registerName("visibleFrame"));

    BOOL is5Row = (self.layoutStyle != IPKLayoutStyleiPad4Row);
    CGFloat idealMacH = is5Row ? 386.0 : 336.0;
    CGFloat winW, winX, winY;

    if (_fullWidth || sf.size.width <= 1450.0) {
        winW = sf.size.width;
        winX = sf.origin.x;
        winY = sf.origin.y;
    } else {
        winW = 1052.0;
        winX = sf.origin.x + (sf.size.width - winW) * 0.5;
        winY = vf.origin.y + 8.0;
    }
    return CGRectMake(winX, winY, winW, idealMacH);
}

- (void)setupNonActivatingPanel {
    id nsApp = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSApplication"), sel_registerName("sharedApplication"));
    NSArray *wins = ((id (*)(id, SEL))objc_msgSend)(nsApp, sel_registerName("windows"));
    id origWin = wins.firstObject;
    if (!origWin) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [self setupNonActivatingPanel];
        });
        return;
    }

    CGRect targetFrame = [self computeTargetPanelFrame];
    self.currentVisiblePanelFrame = targetFrame;

    id sceneContainer = ((id (*)(id, SEL))objc_msgSend)(origWin, sel_registerName("contentView"));
    ((void (*)(id, SEL, CGRect, BOOL))objc_msgSend)(origWin, sel_registerName("setFrame:display:"), targetFrame, NO);
    ((void (*)(id, SEL, id))objc_msgSend)(origWin, sel_registerName("orderOut:"), nil);

    Class panelCls = get_or_register_keyboard_panel_class();
    self.keyboardPanel = ((id (*)(id, SEL, CGRect, NSUInteger, NSUInteger, BOOL))objc_msgSend)(
        [panelCls alloc], sel_registerName("initWithContentRect:styleMask:backing:defer:"),
        targetFrame, (1 << 7), 2, NO);
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(self.keyboardPanel, sel_registerName("setLevel:"), 101);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setFloatingPanel:"), YES);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setHidesOnDeactivate:"), NO);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setOpaque:"), NO);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setHasShadow:"), YES);
    id clearColor = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSColor"), sel_registerName("clearColor"));
    ((void (*)(id, SEL, id))objc_msgSend)(self.keyboardPanel, sel_registerName("setBackgroundColor:"), clearColor);
    ((void (*)(id, SEL, NSUInteger))objc_msgSend)(self.keyboardPanel, sel_registerName("setCollectionBehavior:"), (1 | 16 | 64 | 256));

    // Real AppKit NSVisualEffectView (BlendingModeBehindWindow) so text/apps behind the keyboard
    // get true GPU Gaussian blur (just like macOS Spotlight / Control Center / iPadOS frosted keyboard)!
    CGRect localBounds = CGRectMake(0, 0, targetFrame.size.width, targetFrame.size.height);
    Class vfxCls = objc_getClass("NSVisualEffectView");
    id vfx = ((id (*)(id, SEL, CGRect))objc_msgSend)([vfxCls alloc], sel_registerName("initWithFrame:"), localBounds);
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(vfx, sel_registerName("setBlendingMode:"), 0 /* BehindWindow */);
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(vfx, sel_registerName("setState:"), 1 /* Active */);
    ((void (*)(id, SEL, NSUInteger))objc_msgSend)(vfx, sel_registerName("setAutoresizingMask:"), 18 /* Width|Height */);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(vfx, sel_registerName("setWantsLayer:"), YES);
    CALayer *vfxLayer = ((id (*)(id, SEL))objc_msgSend)(vfx, sel_registerName("layer"));
    vfxLayer.cornerRadius = 14.0;
    // AppKit layer origin is bottom-left, so MaxY = TOP corners!
    vfxLayer.maskedCorners = kCALayerMinXMaxYCorner | kCALayerMaxXMaxYCorner;
    vfxLayer.masksToBounds = YES;
    self.panelVisualEffectView = vfx;

    ((void (*)(id, SEL, CGRect))objc_msgSend)(sceneContainer, sel_registerName("setFrame:"), localBounds);
    ((void (*)(id, SEL, NSUInteger))objc_msgSend)(sceneContainer, sel_registerName("setAutoresizingMask:"), 18 /* Width|Height */);
    ((void (*)(id, SEL, id))objc_msgSend)(vfx, sel_registerName("addSubview:"), sceneContainer);
    ((void (*)(id, SEL, id))objc_msgSend)(self.keyboardPanel, sel_registerName("setContentView:"), vfx);

    [self applySystemAppearance:system_is_dark_mode() reloadKB:NO];
    ((void (*)(id, SEL, id))objc_msgSend)(self.keyboardPanel, sel_registerName("orderFrontRegardless"), nil);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [self activateAndLayoutKeyboard];
        self.panelReady = YES;
        if (!g_showOnLaunch) {
            ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setIgnoresMouseEvents:"), YES);
            ((void (*)(id, SEL, CGFloat))objc_msgSend)(self.keyboardPanel, sel_registerName("setAlphaValue:"), 0.0);
            self.view.transform = CGAffineTransformMakeTranslation(0, self.view.bounds.size.height);
            self.keyboardShown = NO;
        } else {
            ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setIgnoresMouseEvents:"), NO);
            self.view.transform = CGAffineTransformIdentity;
            self.keyboardShown = YES;
            self.manuallyPinned = YES;
        }
        [self.floatingBtn show];
        self.floatingBtn.keyboardVisible = self.keyboardShown;
        [self.focusMonitor start];
        fprintf(stderr, "[IPK] Ready! (AXTrusted=%d, PostEvent=%d, theme=%s, lang=%s, layout=%s)\n",
                self.focusMonitor.accessibilityTrusted, CGPreflightPostEventAccess(),
                self.darkMode ? "Dark" : "Light",
                self.activeInputSource.localizedName.UTF8String, g_activeKBLayoutName.UTF8String);
        fflush(stderr);
    });
}

// ---------------------------------------------------------------------------
// Live Geometry Sync & Layout Management
// ---------------------------------------------------------------------------

- (void)syncMagicOverlayGeometry {
    CGFloat W = self.magicOverlay.bounds.size.width;
    CGFloat H = self.magicOverlay.bounds.size.height;
    if (W < 100 || H < 100) return;

    if (self.layoutStyle != IPKLayoutStyleMagicMJLX4) return;

    id impl = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("UIKeyboardImpl"), sel_registerName("sharedInstance"));
    id lay  = ((id (*)(id, SEL))objc_msgSend)(impl, sel_registerName("_layout"));

    UIView *srcView = nil;
    if (lay && [lay isKindOfClass:[UIView class]]) {
        UIView *layView = (UIView *)lay;
        for (UIView *sub in layView.subviews) {
            if ([NSStringFromClass([sub class]) containsString:@"KeyplaneView"]) {
                srcView = sub;
                break;
            }
        }
        if (!srcView) srcView = layView;
    }

    if (srcView && g_dfR1Left.size.width > 10.0 && g_dfR1Second.size.width > 10.0 && g_dfR3A.size.width > 10.0) {
        CGRect dR1L = [srcView convertRect:g_dfR1Left   toView:self.magicOverlay];
        CGRect dR1S = [srcView convertRect:g_dfR1Second toView:self.magicOverlay];
        CGRect dR1R = (g_dfR1Right.size.width > 10.0) ? [srcView convertRect:g_dfR1Right toView:self.magicOverlay] : CGRectZero;
        CGRect dR3A = [srcView convertRect:g_dfR3A      toView:self.magicOverlay];
        CGRect dR3S = (g_dfR3S.size.width > 10.0) ? [srcView convertRect:g_dfR3S toView:self.magicOverlay] : CGRectZero;
        CGRect dR5  = (g_dfR5Union.size.width > 100.0) ? [srcView convertRect:g_dfR5Union toView:self.magicOverlay] : CGRectZero;

        // Measure Apple's EXACT horizontal key-to-key gap from [a] -> [s] (fallback: [~] -> [1])!
        CGFloat measuredGap = (dR3S.size.width > 10.0 && dR3S.origin.x > CGRectGetMaxX(dR3A))
            ? (dR3S.origin.x - CGRectGetMaxX(dR3A))
            : (dR1S.origin.x - CGRectGetMaxX(dR1L));
        CGFloat gap        = MAX(7.5 * (W / 1366.0), measuredGap);
        CGFloat leftMargin = dR1L.origin.x;
        CGFloat rightEdge  = (dR1R.size.width > 10.0) ? CGRectGetMaxX(dR1R) : (W - leftMargin);

        CGRect r1Slot = CGRectMake(leftMargin, dR1S.origin.y, dR1S.origin.x - gap - leftMargin, dR1S.size.height);
        CGRect r3Slot = CGRectMake(leftMargin, dR3A.origin.y, dR3A.origin.x - gap - leftMargin, dR3A.size.height);
        CGFloat r5Y = (dR5.size.height > 20.0) ? dR5.origin.y : (CGRectGetMaxY(dR3A) + dR3A.size.height + 2.0 * gap);
        CGFloat r5H = (dR5.size.height > 20.0) ? dR5.size.height : dR3A.size.height;
        CGRect r5Band = CGRectMake(leftMargin, r5Y, rightEdge - leftMargin, r5H);

        [self.magicOverlay applyLiveRow1Slot:r1Slot row3Slot:r3Slot row5Band:r5Band keyGap:gap];
        return;
    }

    CGFloat padX = 8.0 * (W / 1366.0);
    CGFloat gap  = 9.5 * (W / 1366.0);
    CGRect r1Slot = CGRectMake(padX, 6.0, 88.0 * (W / 1366.0), 56.0);
    CGRect r3Slot = CGRectMake(padX, 162.0, 152.0 * (W / 1366.0), 72.0);
    CGRect r5Band = CGRectMake(padX, 338.0, W - 2 * padX, 72.0);
    [self.magicOverlay applyLiveRow1Slot:r1Slot row3Slot:r3Slot row5Band:r5Band keyGap:gap];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    if (self.panelReady && !self.magicOverlay.hidden) {
        [self syncMagicOverlayGeometry];
    }
}

- (id)currentKBRenderConfig {
    Class rcCls = objc_getClass("UIKBRenderConfig");
    if (self.darkMode) {
        return ((id (*)(id, SEL))objc_msgSend)(rcCls, sel_registerName("darkConfig"));
    }
    if ([rcCls respondsToSelector:sel_registerName("defaultConfig")]) {
        return ((id (*)(id, SEL))objc_msgSend)(rcCls, sel_registerName("defaultConfig"));
    }
    return ((id (*)(id, SEL))objc_msgSend)(rcCls, sel_registerName("darkConfig"));
}

- (void)activateAndLayoutKeyboard {
    g_magicModeActive = (self.layoutStyle == IPKLayoutStyleMagicMJLX4);
    g_symbolsModeActive = NO;
    self.symbolsActive = NO;
    self.topBar.symbolsActive = NO;
    self.magicOverlay.symbolsMode = NO;

    CGFloat uiW = self.view.bounds.size.width;
    CGFloat uiH = self.view.bounds.size.height;
    if (uiW < 100.0) uiW = 1366.0;
    if (uiH < 100.0) uiH = 490.0;
    g_targetKBWidth = uiW;

    CGFloat barH = 48.0;
    self.topBar.frame = CGRectMake(0, 0, uiW, barH);

    CGRect kbRect = CGRectMake(0, barH, uiW, uiH - barH);
    self.kbVC.view.frame = kbRect;
    self.magicOverlay.frame = kbRect;
    self.magicOverlay.hidden = self.emojiShown || (self.layoutStyle != IPKLayoutStyleMagicMJLX4);
    self.emojiView.frame = kbRect;
    self.emojiView.hidden = !self.emojiShown;
    self.kbVC.view.hidden = self.emojiShown;

    [self.view bringSubviewToFront:self.magicOverlay];
    [self.view bringSubviewToFront:self.emojiView];
    [self.view bringSubviewToFront:self.topBar];

    [self.proxy becomeFirstResponder];
    id impl = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("UIKeyboardImpl"), sel_registerName("sharedInstance"));
    id kb   = ((id (*)(id, SEL))objc_msgSend)(self.kbVC, sel_registerName("keyboard"));
    ((void (*)(id, SEL, id, BOOL))objc_msgSend)(impl, sel_registerName("setDelegate:force:"), self.proxy, YES);
    ((void (*)(id, SEL, BOOL, BOOL))objc_msgSend)(impl, sel_registerName("setInHardwareKeyboardMode:forceRebuild:"), NO, YES);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(impl, sel_registerName("_showKeyboardIgnoringPolicyDelegate:"), YES);
    ((void (*)(id, SEL))objc_msgSend)(kb, sel_registerName("activate"));
    ((void (*)(id, SEL))objc_msgSend)(impl, sel_registerName("updateLayout"));

    id rc = [self currentKBRenderConfig];
    NSInteger kbApp = self.darkMode ? UIKeyboardAppearanceDark : UIKeyboardAppearanceLight;
    id lay = ((id (*)(id, SEL))objc_msgSend)(impl, sel_registerName("_layout"));
    if (lay && rc) {
        g_dfR1Left = g_dfR1Second = g_dfR1Right = g_dfR3A = g_dfR3S = g_dfR5Union = CGRectZero;
        [UIView performWithoutAnimation:^{
            [CATransaction begin];
            [CATransaction setDisableActions:YES];
            ((void (*)(id, SEL, id))objc_msgSend)(lay, sel_registerName("setRenderConfig:"), rc);
            ((void (*)(id, SEL, id, NSInteger))objc_msgSend)(lay, sel_registerName("setKeyboardName:appearance:"), g_activeKBLayoutName, kbApp);
            ((void (*)(id, SEL))objc_msgSend)(lay, sel_registerName("reloadCurrentKeyplane"));
            [CATransaction commit];
        }];
        self.lastLoadedKBLayoutName = [g_activeKBLayoutName copy];
        self.lastLoadedDarkMode = self.darkMode;
    }
    [self syncMagicOverlayGeometry];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(120 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
        [self syncMagicOverlayGeometry];
    });
}

- (void)reloadKeyboardLayoutInPlaceForce:(BOOL)force {
    g_magicModeActive = (self.layoutStyle == IPKLayoutStyleMagicMJLX4);
    NSString *newLayout = [self resolvedKBDatLayoutName];
    g_activeKBLayoutName = newLayout;
    self.magicOverlay.languageBadge = self.activeInputSource.shortBadge;
    self.topBar.languageBadge = self.activeInputSource.shortBadge;
    self.magicOverlay.hidden = self.emojiShown || (self.layoutStyle != IPKLayoutStyleMagicMJLX4);

    // CRITICAL: Skip reloading UIKeyboardLayoutStar when switching between two languages sharing
    // the exact same QWERTY keyplane (e.g. EN <-> Pinyin)! Zero shrink animation, zero flicker!
    BOOL needsKBReload = force ||
        ![self.lastLoadedKBLayoutName isEqualToString:newLayout] ||
        (self.lastLoadedDarkMode != self.darkMode);

    if (needsKBReload) {
        id impl = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("UIKeyboardImpl"), sel_registerName("sharedInstance"));
        id lay = ((id (*)(id, SEL))objc_msgSend)(impl, sel_registerName("_layout"));
        id rc = [self currentKBRenderConfig];
        NSInteger kbApp = self.darkMode ? UIKeyboardAppearanceDark : UIKeyboardAppearanceLight;
        if (lay) {
            if (!g_symbolsModeActive) {
                g_dfR1Left = g_dfR1Second = g_dfR1Right = g_dfR3A = g_dfR3S = g_dfR5Union = CGRectZero;
            }
            [UIView performWithoutAnimation:^{
                [CATransaction begin];
                [CATransaction setDisableActions:YES];
                ((void (*)(id, SEL, id, NSInteger))objc_msgSend)(lay, sel_registerName("setKeyboardName:appearance:"), newLayout, kbApp);
                if (rc) ((void (*)(id, SEL, id))objc_msgSend)(lay, sel_registerName("setRenderConfig:"), rc);
                ((void (*)(id, SEL))objc_msgSend)(lay, sel_registerName("setToInitialKeyplane"));
                ((void (*)(id, SEL))objc_msgSend)(lay, sel_registerName("reloadCurrentKeyplane"));
                [CATransaction commit];
            }];
            self.lastLoadedKBLayoutName = [newLayout copy];
            self.lastLoadedDarkMode = self.darkMode;
        }
        [self syncMagicOverlayGeometry];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(100 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
            [self syncMagicOverlayGeometry];
        });
    }
    fprintf(stderr, "[IPK] Active input source -> %s (%s) layout=%s reloaded=%d\n",
            self.activeInputSource.localizedName.UTF8String,
            self.activeInputSource.shortBadge.UTF8String,
            newLayout.UTF8String, needsKBReload);
    fflush(stderr);
}

- (void)toggleSymbolsKeyplane {
    if (self.emojiShown) [self setEmojiDrawerVisible:NO];
    if (self.candidateEngine.isComposingPinyin) {
        NSString *raw = [self.candidateEngine commitRawComposingBuffer];
        if (raw.length) [IPKInjector insertText:raw modifiers:0 preferVirtualKeycodes:NO];
        [self refreshTopBarCandidates];
    }

    self.symbolsActive = !self.symbolsActive;
    g_symbolsModeActive = self.symbolsActive;
    self.topBar.symbolsActive = self.symbolsActive;
    self.magicOverlay.symbolsMode = self.symbolsActive;

    id impl = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("UIKeyboardImpl"), sel_registerName("sharedInstance"));
    id lay  = ((id (*)(id, SEL))objc_msgSend)(impl, sel_registerName("_layout"));
    if (!lay) return;

    id kbTree = [lay respondsToSelector:sel_registerName("keyboard")]
        ? ((id (*)(id, SEL))objc_msgSend)(lay, sel_registerName("keyboard")) : nil;
    NSArray *kps = (kbTree && [kbTree respondsToSelector:sel_registerName("subtrees")])
        ? ((id (*)(id, SEL))objc_msgSend)(kbTree, sel_registerName("subtrees")) : nil;

    id targetKP = nil;
    for (id kp in kps) {
        NSString *nm = [kp respondsToSelector:sel_registerName("name")]
            ? ((id (*)(id, SEL))objc_msgSend)(kp, sel_registerName("name")) : @"";
        if (self.symbolsActive) {
            if ([nm containsString:@"Alternate"] || [nm containsString:@"Numbers"]) { targetKP = kp; break; }
        } else {
            if ([nm containsString:@"Small-Letters"] && ![nm containsString:@"Small-Display"]) { targetKP = kp; break; }
        }
    }

    [UIView performWithoutAnimation:^{
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        if (targetKP && [lay respondsToSelector:sel_registerName("changeToKeyplane:")]) {
            ((void (*)(id, SEL, id))objc_msgSend)(lay, sel_registerName("changeToKeyplane:"), targetKP);
        } else {
            ((void (*)(id, SEL))objc_msgSend)(lay, sel_registerName("setToInitialKeyplane"));
        }
        ((void (*)(id, SEL))objc_msgSend)(lay, sel_registerName("reloadCurrentKeyplane"));
        [CATransaction commit];
    }];
}

- (void)cycleLanguageSafely {
    if (self.emojiShown) [self setEmojiDrawerVisible:NO];
    if (self.symbolsActive) [self toggleSymbolsKeyplane];
    if (self.candidateEngine.isComposingPinyin) {
        NSString *raw = [self.candidateEngine commitRawComposingBuffer];
        if (raw.length) [IPKInjector insertText:raw modifiers:0 preferVirtualKeycodes:NO];
    }

    // Cycle through macOS enabled input sources cleanly in order
    NSArray<IPKInputSource *> *list = [[IPKInputSources shared] enabledSources];
    if (list.count > 1) {
        NSUInteger idx = 0;
        for (NSUInteger i = 0; i < list.count; i++) {
            if ([list[i].sourceID isEqualToString:self.activeInputSource.sourceID]) {
                idx = (i + 1) % list.count;
                break;
            }
        }
        self.activeInputSource = list[idx];
    } else if (list.count == 1) {
        self.activeInputSource = list.firstObject;
    }

    // For non-Mecabra external IMEs (e.g. Japanese Romaji), sync macOS TIS; for Chinese Pinyin we use
    // Apple's built-in libmecabra.dylib directly inside IPKTopBar and keep macOS TIS on U.S.!
    if (![self isBuiltInMecabraPinyinSource:self.activeInputSource]) {
        [[IPKInputSources shared] selectSourceWithID:self.activeInputSource.sourceID];
    }
    [self syncCandidateEngineMode];
    [self reloadKeyboardLayoutInPlaceForce:NO];
}

- (void)setEmojiDrawerVisible:(BOOL)visible {
    self.emojiShown = visible;
    self.emojiView.hidden = !visible;
    self.kbVC.view.hidden = visible;
    self.magicOverlay.hidden = visible || (self.layoutStyle != IPKLayoutStyleMagicMJLX4);
}

- (void)toggleEmojiPicker {
    [self setEmojiDrawerVisible:!self.emojiShown];
}

// ---------------------------------------------------------------------------
// Show / Hide (fixed-frame + UIKit transform slide — never breaks touch pipeline!)
// ---------------------------------------------------------------------------

- (void)showKeyboardAnimated:(BOOL)animated {
    if (!self.panelReady) return;
    // Live-check macOS Light/Dark mode on show
    BOOL dark = system_is_dark_mode();
    if (dark != self.darkMode) {
        [self applySystemAppearance:dark reloadKB:YES];
    }

    CGRect target = [self computeTargetPanelFrame];
    self.currentVisiblePanelFrame = target;
    if (self.keyboardShown) {
        ((void (*)(id, SEL, id))objc_msgSend)(self.keyboardPanel, sel_registerName("orderFrontRegardless"), nil);
        return;
    }

    self.keyboardShown = YES;
    self.floatingBtn.keyboardVisible = YES;
    ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setIgnoresMouseEvents:"), NO);
    ((void (*)(id, SEL, id))objc_msgSend)(self.keyboardPanel, sel_registerName("orderFrontRegardless"), nil);

    if (animated) {
        ((void (*)(id, SEL, CGFloat))objc_msgSend)(self.keyboardPanel, sel_registerName("setAlphaValue:"), 1.0);
        [UIView animateWithDuration:0.20
                              delay:0
                            options:UIViewAnimationOptionCurveEaseOut | UIViewAnimationOptionAllowUserInteraction
                         animations:^{
                             self.view.transform = CGAffineTransformIdentity;
                         }
                         completion:nil];
    } else {
        self.view.transform = CGAffineTransformIdentity;
        ((void (*)(id, SEL, CGFloat))objc_msgSend)(self.keyboardPanel, sel_registerName("setAlphaValue:"), 1.0);
    }
}

- (void)hideKeyboardAnimated:(BOOL)animated {
    if (!self.panelReady || !self.keyboardShown) return;
    if (self.candidateEngine.isComposingPinyin) {
        NSString *raw = [self.candidateEngine commitRawComposingBuffer];
        if (raw.length) [IPKInjector insertText:raw modifiers:0 preferVirtualKeycodes:NO];
    }
    [self.candidateEngine reset];
    [self refreshTopBarCandidates];

    self.keyboardShown = NO;
    self.manuallyPinned = NO;
    self.floatingBtn.keyboardVisible = NO;
    [self.magicOverlay clearAllModifiers];
    [self setEmojiDrawerVisible:NO];
    ((void (*)(id, SEL, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setIgnoresMouseEvents:"), YES);

    CGFloat dy = self.view.bounds.size.height > 10 ? self.view.bounds.size.height : 500.0;
    if (animated) {
        [UIView animateWithDuration:0.18
                              delay:0
                            options:UIViewAnimationOptionCurveEaseIn
                         animations:^{
                             self.view.transform = CGAffineTransformMakeTranslation(0, dy);
                         }
                         completion:^(BOOL finished) {
                             if (!self.keyboardShown) {
                                 ((void (*)(id, SEL, CGFloat))objc_msgSend)(self.keyboardPanel, sel_registerName("setAlphaValue:"), 0.0);
                             }
                         }];
    } else {
        self.view.transform = CGAffineTransformMakeTranslation(0, dy);
        ((void (*)(id, SEL, CGFloat))objc_msgSend)(self.keyboardPanel, sel_registerName("setAlphaValue:"), 0.0);
    }
}

- (void)hideKeyboardFromDismissKey {
    [self hideKeyboardAnimated:YES];
}

// ---------------------------------------------------------------------------
// IPKTextProxyDelegate (keystrokes from Apple's real UIKeyboardLayoutStar)
// ---------------------------------------------------------------------------

- (BOOL)shouldDismissOnReturn {
    if (self.returnDismissMode == IPKReturnDismissAlways) return YES;
    if (self.returnDismissMode == IPKReturnDismissNever)  return NO;
    if ([self.focusedFieldRole isEqualToString:@"AXTextField"] ||
        [self.focusedFieldRole isEqualToString:@"AXSearchField"] ||
        [self.focusedFieldRole isEqualToString:@"AXComboBox"]) {
        return YES;
    }
    return NO;
}

- (void)textProxyInsertText:(NSString *)text {
    CGEventFlags mods = (self.layoutStyle == IPKLayoutStyleMagicMJLX4) ? [self.magicOverlay activeModifierFlags] : 0;
    NSString *outText = text;
    if (self.magicOverlay.capsLocked && mods == 0 && outText.length == 1) {
        outText = [outText uppercaseString];
    }

    // 1. Built-in Apple libmecabra Chinese Pinyin path (when no Cmd/Opt/Ctrl modifier is held)
    if (mods == 0 && (self.candidateEngine.mode == IPKCandidateModePinyinSimplified ||
                      self.candidateEngine.mode == IPKCandidateModePinyinTraditional)) {
        NSString *committed = nil;
        if ([self.candidateEngine handlePinyinCharacter:outText committedOut:&committed]) {
            if (committed.length > 0) {
                [IPKInjector insertText:committed modifiers:0 preferVirtualKeycodes:NO];
            }
            [self refreshTopBarCandidates];
            return;
        }
    }

    // 2. Standard injection (English, shortcuts, external IMEs, symbols)
    BOOL useExternalVK = (mods != 0) ||
        (self.activeInputSource.usesVirtualKeycodes && ![self isBuiltInMecabraPinyinSource:self.activeInputSource]);
    [IPKInjector insertText:outText modifiers:mods preferVirtualKeycodes:useExternalVK];
    [self.magicOverlay consumeOneShotModifiers];

    // 3. Update live English predictive text in IPKTopBar
    if (mods == 0 && self.candidateEngine.mode == IPKCandidateModeEnglish) {
        [self.candidateEngine trackEnglishCharacter:outText];
        [self refreshTopBarCandidates];
    }

    // 4. Smart Return auto-dismiss
    if (mods == 0 && ([outText isEqualToString:@"\n"] || [outText isEqualToString:@"\r"])) {
        if ([self shouldDismissOnReturn]) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(80 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
                [self hideKeyboardAnimated:YES];
            });
        }
    }
}

- (void)textProxyDeleteBackwardCount:(NSUInteger)count {
    CGEventFlags mods = (self.layoutStyle == IPKLayoutStyleMagicMJLX4) ? [self.magicOverlay activeModifierFlags] : 0;
    if (mods == 0 && count == 1 && [self.candidateEngine handlePinyinBackspace]) {
        [self refreshTopBarCandidates];
        return;
    }
    [IPKInjector deleteBackwardCount:count modifiers:mods];
    [self.magicOverlay consumeOneShotModifiers];
    if (mods == 0 && self.candidateEngine.mode == IPKCandidateModeEnglish) {
        for (NSUInteger i = 0; i < count; i++) [self.candidateEngine trackEnglishBackspace];
        [self refreshTopBarCandidates];
    }
}

// ---------------------------------------------------------------------------
// IPKTopBarDelegate
// ---------------------------------------------------------------------------

- (void)topBarDidTapUndo          { [IPKInjector sendUndo]; }
- (void)topBarDidTapRedo          { [IPKInjector sendRedo]; }
- (void)topBarDidTapPaste         { [IPKInjector sendPaste]; }
- (void)topBarDidTapSymbolsToggle { [self toggleSymbolsKeyplane]; }
- (void)topBarDidTapLanguage      { [self cycleLanguageSafely]; }
- (void)topBarDidTapEmoji         { [self toggleEmojiPicker]; }
- (void)topBarDidTapDismiss       { [self hideKeyboardFromDismissKey]; }

- (void)topBarDidSelectCandidateAtIndex:(NSUInteger)index {
    NSUInteger delCount = 0;
    NSString *text = [self.candidateEngine selectCandidateAtIndex:index deleteBeforeInsertOut:&delCount];
    if (delCount > 0) {
        [IPKInjector deleteBackwardCount:delCount modifiers:0];
        usleep(8000);
    }
    if (text.length > 0) {
        [IPKInjector insertText:text modifiers:0 preferVirtualKeycodes:NO];
    }
    [self refreshTopBarCandidates];
}

// ---------------------------------------------------------------------------
// IPKMagicOverlayDelegate (MJLX4 Magic Keyboard keys)
// ---------------------------------------------------------------------------

- (void)magicOverlayDidTapEscape {
    if (self.candidateEngine.isComposingPinyin) {
        [self.candidateEngine reset];
        [self refreshTopBarCandidates];
        return;
    }
    CGEventFlags mods = [self.magicOverlay activeModifierFlags];
    [IPKInjector sendEscapeWithModifiers:mods];
    [self.magicOverlay consumeOneShotModifiers];
}

- (void)magicOverlayDidTapTilde:(BOOL)shifted {
    BOOL klsShifted = NO;
    id impl = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("UIKeyboardImpl"), sel_registerName("sharedInstance"));
    if (impl && [impl respondsToSelector:sel_registerName("isShifted")]) {
        klsShifted = ((BOOL (*)(id, SEL))objc_msgSend)(impl, sel_registerName("isShifted"));
    }
    CGEventFlags mods = [self.magicOverlay activeModifierFlags];
    NSString *ch = (shifted || klsShifted) ? @"~" : @"`";
    [IPKInjector insertText:ch modifiers:mods preferVirtualKeycodes:YES];
    [self.magicOverlay consumeOneShotModifiers];
}

- (void)magicOverlayDidToggleCapsLock:(BOOL)locked {
    id impl = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("UIKeyboardImpl"), sel_registerName("sharedInstance"));
    if ([impl respondsToSelector:sel_registerName("setShiftLocked:")]) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(impl, sel_registerName("setShiftLocked:"), locked);
    }
}

- (void)magicOverlayDidTapGlobe          { [self cycleLanguageSafely]; }
- (void)magicOverlayDidLongPressGlobe    { [self toggleEmojiPicker]; }

- (void)magicOverlayDidTapSpace {
    CGEventFlags mods = [self.magicOverlay activeModifierFlags];
    if (mods == 0 && self.candidateEngine.isComposingPinyin) {
        NSString *committed = [self.candidateEngine selectCandidateAtIndex:0 deleteBeforeInsertOut:NULL];
        if (committed.length > 0) {
            [IPKInjector insertText:committed modifiers:0 preferVirtualKeycodes:NO];
        }
        [self refreshTopBarCandidates];
        return;
    }
    [IPKInjector insertText:@" " modifiers:mods preferVirtualKeycodes:YES];
    [self.magicOverlay consumeOneShotModifiers];
    if (mods == 0 && self.candidateEngine.mode == IPKCandidateModeEnglish) {
        [self.candidateEngine trackEnglishCharacter:@" "];
        [self refreshTopBarCandidates];
    }
}

- (void)magicOverlayDidTapArrowKeyCode:(CGKeyCode)keyCode {
    CGEventFlags mods = [self.magicOverlay activeModifierFlags];
    [IPKInjector sendVirtualKey:keyCode flags:mods];
    [self.magicOverlay consumeOneShotModifiers];
}

// ---------------------------------------------------------------------------
// IPKEmojiViewDelegate
// ---------------------------------------------------------------------------

- (void)emojiView:(id)view didSelectEmoji:(NSString *)emoji {
    [IPKInjector insertText:emoji modifiers:0 preferVirtualKeycodes:NO];
}
- (void)emojiViewDidTapBackspace:(id)view {
    [IPKInjector deleteBackwardCount:1 modifiers:0];
}
- (void)emojiViewDidTapDismissToLetters:(id)view {
    [self setEmojiDrawerVisible:NO];
}

// ---------------------------------------------------------------------------
// IPKFocusMonitorDelegate
// ---------------------------------------------------------------------------

- (BOOL)focusMonitorShouldIgnoreCGPoint:(CGPoint)cgPoint {
    if ([self.floatingBtn containsCGPoint:cgPoint]) return YES;
    if (self.keyboardShown && self.keyboardPanel) {
        id mainScr = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("mainScreen"));
        CGRect sf = ((CGRect (*)(id, SEL))objc_msgSend)(mainScr, sel_registerName("frame"));
        CGPoint akPt = CGPointMake(cgPoint.x, sf.size.height - cgPoint.y);
        CGRect pf = ((CGRect (*)(id, SEL))objc_msgSend)(self.keyboardPanel, sel_registerName("frame"));
        if (CGRectContainsPoint(pf, akPt)) return YES;
    }
    return NO;
}

- (void)focusMonitorDidDetectField:(IPKFocusedFieldInfo *)info triggeredByTouch:(BOOL)isTouch {
    if (info.isEditableTextField) {
        if (self.focusMonitor.triggerMode == IPKTriggerModeTouchOnly && !isTouch) {
            return;
        }
        self.focusedFieldRole = info.role;
        [self.candidateEngine reset];
        [self refreshTopBarCandidates];
        [self.proxy syncContextSilently:info.contextText secure:info.isSecure];
        if (!self.keyboardShown) {
            fprintf(stderr, "[IPK] Focused text field (role=%s, secure=%d, touch=%d) -> showing keyboard\n",
                    info.role ? info.role.UTF8String : "?", info.isSecure, isTouch);
            fflush(stderr);
            self.manuallyPinned = NO;
            [self showKeyboardAnimated:YES];
        }
    } else {
        self.focusedFieldRole = info.role;
        if (self.keyboardShown && !self.manuallyPinned) {
            fprintf(stderr, "[IPK] Clicked non-text element (role=%s) -> hiding keyboard\n",
                    info.role ? info.role.UTF8String : "?");
            fflush(stderr);
            [self hideKeyboardAnimated:YES];
        }
    }
}

// ---------------------------------------------------------------------------
// IPKFloatingButtonDelegate
// ---------------------------------------------------------------------------

- (void)floatingButtonDidTapToggle:(id)sender {
    if (self.keyboardShown) {
        [self hideKeyboardAnimated:YES];
    } else {
        IPKFocusedFieldInfo *info = [self.focusMonitor queryCurrentFocusedField];
        self.focusedFieldRole = info.role;
        [self.candidateEngine reset];
        [self refreshTopBarCandidates];
        [self.proxy syncContextSilently:info.contextText secure:info.isSecure];
        self.manuallyPinned = YES;
        [self showKeyboardAnimated:YES];
    }
}

- (void)floatingButtonDidTapEmoji:(id)sender {
    if (!self.keyboardShown) {
        self.manuallyPinned = YES;
        [self showKeyboardAnimated:YES];
    }
    [self setEmojiDrawerVisible:YES];
}

- (void)floatingButtonDidSelectInputSourceID:(NSString *)sourceID {
    for (IPKInputSource *s in [[IPKInputSources shared] enabledSources]) {
        if ([s.sourceID isEqualToString:sourceID]) {
            self.activeInputSource = s;
            break;
        }
    }
    if (![self isBuiltInMecabraPinyinSource:self.activeInputSource]) {
        [[IPKInputSources shared] selectSourceWithID:sourceID];
    }
    [self setEmojiDrawerVisible:NO];
    [self syncCandidateEngineMode];
    [self reloadKeyboardLayoutInPlaceForce:NO];
}

- (void)floatingButtonDidSelectTriggerMode:(IPKTriggerMode)mode {
    self.focusMonitor.triggerMode = mode;
}

- (void)floatingButtonDidSelectLayoutStyle:(IPKLayoutStyle)style {
    self.layoutStyle = style;
    self.magicOverlay.hidden = self.emojiShown || (style != IPKLayoutStyleMagicMJLX4);
    CGRect target = [self computeTargetPanelFrame];
    self.currentVisiblePanelFrame = target;
    ((void (*)(id, SEL, CGRect, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setFrame:display:"), target, YES);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.12 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [self activateAndLayoutKeyboard];
    });
}

- (void)floatingButtonDidSelectReturnDismissMode:(IPKReturnDismissMode)mode {
    self.returnDismissMode = mode;
}

- (void)floatingButtonDidSelectFullWidth:(BOOL)fullWidth {
    self.fullWidth = fullWidth;
    CGRect target = [self computeTargetPanelFrame];
    self.currentVisiblePanelFrame = target;
    ((void (*)(id, SEL, CGRect, BOOL))objc_msgSend)(self.keyboardPanel, sel_registerName("setFrame:display:"), target, YES);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.15 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [self activateAndLayoutKeyboard];
    });
}

- (void)floatingButtonDidRequestQuit {
    [self.focusMonitor stop];
    exit(0);
}

- (IPKTriggerMode)currentTriggerMode             { return self.focusMonitor.triggerMode; }
- (IPKLayoutStyle)currentLayoutStyle             { return self.layoutStyle; }
- (IPKReturnDismissMode)currentReturnDismissMode { return self.returnDismissMode; }
- (BOOL)currentFullWidth                         { return self.fullWidth; }

@end

// ---------------------------------------------------------------------------
// Scene & App Delegates + Swizzle Installation
// ---------------------------------------------------------------------------

@interface IPKSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (strong, nonatomic) UIWindow *window;
@end

@implementation IPKSceneDelegate
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)connectionOptions {
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.backgroundColor = [UIColor clearColor];
    self.window.overrideUserInterfaceStyle = system_is_dark_mode() ? UIUserInterfaceStyleDark : UIUserInterfaceStyleLight;
    self.window.rootViewController = [IPKKeyboardHostVC new];
    [self.window makeKeyAndVisible];
}
@end

@interface IPKAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation IPKAppDelegate
- (UISceneConfiguration *)application:(UIApplication *)application
configurationForConnectingSceneSession:(UISceneSession *)connectingSceneSession
                              options:(UISceneConnectionOptions *)options {
    UISceneConfiguration *cfg = [[UISceneConfiguration alloc] initWithName:@"Default Configuration"
                                                               sessionRole:connectingSceneSession.role];
    cfg.delegateClass = [IPKSceneDelegate class];
    return cfg;
}
@end

static void install_all_swizzles(void) {
    dlopen("/System/iOSSupport/System/Library/PrivateFrameworks/TextInputUI.framework/Versions/A/TextInputUI", RTLD_NOW);

    swizzle(objc_getClass("UINSSceneView"), sel_registerName("acceptsFirstMouse:"), (IMP)ret_YES_1, NO, NULL);
    swizzle(objc_getClass("UINSInputView"), sel_registerName("acceptsFirstMouse:"), (IMP)ret_YES_1, NO, NULL);

    Class kb     = objc_getClass("UIKeyboard");
    Class kbi    = objc_getClass("UIKeyboardImpl");
    Class kls    = objc_getClass("UIKeyboardLayoutStar");
    Class tree   = objc_getClass("UIKBTree");
    Class traits = objc_getClass("UIKBScreenTraits");
    Class asst   = objc_getClass("UISystemInputAssistantViewController");

    class_addMethod(asst, sel_registerName("_buttonBarWidthForTraitCollection:interfaceOrientation:"), (IMP)ret_btnBarWidth, "d32@0:8@16q24");
    swizzle(asst, sel_registerName("_isAssistantPreferenceEnabled"), (IMP)ret_NO, NO, NULL);
    swizzle(asst, sel_registerName("assistantEnabledPreference"), (IMP)ret_NO, NO, NULL);

    swizzle(kbi, sel_registerName("layoutClassForInputMode:keyboardType:screenTraits:"), (IMP)swz_layoutClass, YES, NULL);
    swizzle(kls, sel_registerName("keyboardFromFactoryWithName:screenTraits:"), (IMP)swz_kbFromFactory, YES, NULL);
    swizzle(kls, sel_registerName("keyboardWithName:screenTraits:"), (IMP)swz_kbFromFactory, YES, NULL);
    swizzle(kls, sel_registerName("keyboardSizeForInputMode:screenTraits:keyboardType:"), (IMP)swz_kbSize, YES, NULL);
    swizzle(kls, sel_registerName("setKeyboardName:appearance:"), (IMP)swz_setKBName, NO, &g_origSetKBName);
    swizzle(tree, sel_registerName("subsumeDisappearingKeyName:intoKeyName:factors:inRightToLeft:"), (IMP)swz_subsume, NO, &g_origSubsume);
    swizzle(objc_getClass("UIKBRenderFactory"), sel_registerName("traitsForKey:onKeyplane:"), (IMP)swz_traitsForKey, NO, &g_origTraitsForKey);

    swizzle(kbi, sel_registerName("dismissKeyboard"), (IMP)swz_dismissKB, NO, NULL);
    swizzle(kbi, sel_registerName("hideKeyboard"), (IMP)swz_hideKB, NO, NULL);
    swizzle(kbi, sel_registerName("advanceToNextInputMode"), (IMP)swz_advanceInputMode, NO, NULL);
    swizzle(kbi, sel_registerName("handleNextInputModeWithExecutionContext:"), (IMP)swz_advanceInputMode1, NO, NULL);
    swizzle(kbi, sel_registerName("setInputModeToNextInPreferredListWithExecutionContext:"), (IMP)swz_advanceInputMode1, NO, NULL);
    swizzle(kbi, sel_registerName("setInputModeFromPreferences"), (IMP)ret_void, NO, NULL);

    swizzle(traits, sel_registerName("touchInput"), (IMP)ret_YES, NO, NULL);
    swizzle(traits, sel_registerName("idiom"), (IMP)ret_iPadIdiom, NO, NULL);
    swizzle(traits, sel_registerName("keyboardWidth"), (IMP)ret_kbWidth, NO, NULL);
    swizzle(traits, sel_registerName("bounds"), (IMP)ret_traitsBounds, NO, NULL);

    swizzle(kb, sel_registerName("isInHardwareKeyboardMode"), (IMP)ret_NO, YES, NULL);
    swizzle(kb, sel_registerName("shouldMinimizeForHardwareKeyboard"), (IMP)ret_NO, YES, NULL);
    swizzle(kb, sel_registerName("keyboardIdiom"), (IMP)ret_iPadIdiom, NO, NULL);

    swizzle(kbi, sel_registerName("isInHardwareKeyboardMode"), (IMP)ret_NO, NO, NULL);
    swizzle(kbi, sel_registerName("isAttachedHardwareKeyboard"), (IMP)ret_NO, NO, NULL);
    swizzle(kbi, sel_registerName("isHardwareKeyboardAttachedNow"), (IMP)ret_NO, NO, NULL);
    swizzle(kbi, sel_registerName("hardwareKeyboardAttached"), (IMP)ret_NO, NO, NULL);
    swizzle(kbi, sel_registerName("_shouldMinimizeForHardwareKeyboard"), (IMP)ret_NO, NO, NULL);
    swizzle(kbi, sel_registerName("_shouldSuppressSoftwareKeyboard"), (IMP)ret_NO, NO, NULL);
    swizzle(kbi, sel_registerName("_shouldSuppressSoftwareKeyboardAndAssistantView"), (IMP)ret_NO, NO, NULL);
    swizzle(kbi, sel_registerName("_shouldSuppressSoftwareKeyboardIgnoringPolicyDelegate:"), (IMP)ret_NO_1, NO, NULL);
    swizzle(kbi, sel_registerName("_shouldSuppressSoftwareKeyboardForResponder:ignoringPolicyDelegate:ignoreNumberPad:"), (IMP)ret_NO_3, NO, NULL);

    swizzle(objc_getClass("UIDevice"), sel_registerName("userInterfaceIdiom"), (IMP)ret_iPadIdiom, NO, NULL);
}

int main(int argc, char *argv[]) {
    @autoreleasepool {
        for (int i = 1; i < argc; i++) {
            NSString *arg = [NSString stringWithUTF8String:argv[i]];
            if ([arg isEqualToString:@"--trigger=touch"]) {
                g_initialTriggerMode = IPKTriggerModeTouchOnly;
            } else if ([arg isEqualToString:@"--trigger=mouse"]) {
                g_initialTriggerMode = IPKTriggerModeMouseAndTouch;
            } else if ([arg isEqualToString:@"--width=full"]) {
                g_initialFullWidth = YES;
            } else if ([arg isEqualToString:@"--width=tablet"]) {
                g_initialFullWidth = NO;
            } else if ([arg isEqualToString:@"--show"]) {
                g_showOnLaunch = YES;
            } else if ([arg isEqualToString:@"--layout=magic"]) {
                g_initialLayoutStyle = IPKLayoutStyleMagicMJLX4;
            } else if ([arg isEqualToString:@"--layout=5row"]) {
                g_initialLayoutStyle = IPKLayoutStyleiPadPro5Row;
            } else if ([arg isEqualToString:@"--layout=4row"]) {
                g_initialLayoutStyle = IPKLayoutStyleiPad4Row;
            } else if ([arg isEqualToString:@"--return-dismiss=always"]) {
                g_initialReturnMode = IPKReturnDismissAlways;
            } else if ([arg isEqualToString:@"--return-dismiss=never"]) {
                g_initialReturnMode = IPKReturnDismissNever;
            } else if ([arg isEqualToString:@"--appearance=light"]) {
                g_forcedAppearance = 1;
            } else if ([arg isEqualToString:@"--appearance=dark"]) {
                g_forcedAppearance = 2;
            }
        }
        install_all_swizzles();
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([IPKAppDelegate class]));
    }
}
