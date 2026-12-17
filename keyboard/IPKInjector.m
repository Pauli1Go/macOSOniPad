#import "IPKInjector.h"
#import <unistd.h>

enum {
    kIPKKeyA = 0,
    kIPKKeyZ = 6,
    kIPKKeyX = 7,
    kIPKKeyC = 8,
    kIPKKeyV = 9,
};

// Map ASCII printable characters to standard US ANSI macOS virtual keycodes (+ shift needed).
// Used whenever macOS IME (e.g. Pinyin / Japanese Romaji) OR modifiers (Cmd/Opt/Ctrl) are active!
static BOOL asciiToVirtualKey(unichar ch, CGKeyCode *outCode, BOOL *outShift) {
    struct Entry { unichar lo; unichar hi; CGKeyCode code; };
    static const struct Entry table[] = {
        {'a', 'A', 0},  {'s', 'S', 1},  {'d', 'D', 2},  {'f', 'F', 3},
        {'h', 'H', 4},  {'g', 'G', 5},  {'z', 'Z', 6},  {'x', 'X', 7},
        {'c', 'C', 8},  {'v', 'V', 9},  {'b', 'B', 11}, {'q', 'Q', 12},
        {'w', 'W', 13}, {'e', 'E', 14}, {'r', 'R', 15}, {'y', 'Y', 16},
        {'t', 'T', 17}, {'1', '!', 18}, {'2', '@', 19}, {'3', '#', 20},
        {'4', '$', 21}, {'6', '^', 22}, {'5', '%', 23}, {'=', '+', 24},
        {'9', '(', 25}, {'7', '&', 26}, {'-', '_', 27}, {'8', '*', 28},
        {'0', ')', 29}, {']', '}', 30}, {'o', 'O', 31}, {'u', 'U', 32},
        {'[', '{', 33}, {'i', 'I', 34}, {'p', 'P', 35}, {'l', 'L', 37},
        {'j', 'J', 38}, {'\'','"', 39}, {'k', 'K', 40}, {';', ':', 41},
        {'\\','|', 42}, {',', '<', 43}, {'/', '?', 44}, {'n', 'N', 45},
        {'m', 'M', 46}, {'.', '>', 47}, {'`', '~', 50},
    };
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if (ch == table[i].lo) { *outCode = table[i].code; *outShift = NO;  return YES; }
        if (ch == table[i].hi) { *outCode = table[i].code; *outShift = YES; return YES; }
    }
    return NO;
}

@implementation IPKInjector

static void postKeyPair(CGKeyCode keyCode, CGEventFlags flags) {
    // Use kCGEventSourceStatePrivate so we NEVER inherit or corrupt global HID modifier state!
    CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStatePrivate);
    CGEventRef down = CGEventCreateKeyboardEvent(src, keyCode, true);
    CGEventRef up   = CGEventCreateKeyboardEvent(src, keyCode, false);
    // Always set explicit flags on BOTH down and up (0 on up when modifiers were used so
    // WindowServer never latches Command/Option/Control in HID state!).
    CGEventSetFlags(down, flags);
    CGEventSetFlags(up, 0);
    CGEventPost(kCGHIDEventTap, down);
    CGEventPost(kCGHIDEventTap, up);
    CFRelease(down);
    CFRelease(up);
    if (src) CFRelease(src);
}

static void postUnicodeChunk(const UniChar *buf, UniCharCount len) {
    if (len == 0) return;
    CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStatePrivate);
    CGEventRef down = CGEventCreateKeyboardEvent(src, 0, true);
    CGEventRef up   = CGEventCreateKeyboardEvent(src, 0, false);
    CGEventSetFlags(down, 0);
    CGEventSetFlags(up, 0);
    CGEventKeyboardSetUnicodeString(down, len, buf);
    CGEventKeyboardSetUnicodeString(up, len, buf);
    CGEventPost(kCGHIDEventTap, down);
    CGEventPost(kCGHIDEventTap, up);
    CFRelease(down);
    CFRelease(up);
    if (src) CFRelease(src);
}

+ (void)sendVirtualKey:(CGKeyCode)keyCode flags:(CGEventFlags)flags {
    postKeyPair(keyCode, flags);
}

+ (void)sendEscapeWithModifiers:(CGEventFlags)modifiers {
    postKeyPair(kIPKKeyEscape, modifiers);
}

+ (void)deleteBackwardCount:(NSUInteger)count modifiers:(CGEventFlags)modifiers {
    for (NSUInteger i = 0; i < count; i++) {
        postKeyPair(kIPKKeyDelete, modifiers);
        if (count > 1) usleep(2500);
    }
}

+ (void)deleteBackwardCount:(NSUInteger)count {
    [self deleteBackwardCount:count modifiers:0];
}

+ (void)insertText:(NSString *)text {
    [self insertText:text modifiers:0 preferVirtualKeycodes:NO];
}

+ (void)insertText:(NSString *)text modifiers:(CGEventFlags)modifiers preferVirtualKeycodes:(BOOL)preferVK {
    if (!text.length) return;

    // Fast path for single keys: control keys, modifier shortcuts (Cmd+C, Ctrl+C, Opt+A),
    // and macOS IME typing (Pinyin / Japanese Romaji) via real ANSI virtual keycodes!
    if (text.length == 1) {
        unichar ch = [text characterAtIndex:0];
        // Normalize curly apostrophe/quotes from UIKeyboard when feeding ANSI shortcuts/IME
        if (ch == 0x2019 || ch == 0x2018) ch = '\'';
        if (ch == 0x201C || ch == 0x201D) ch = '"';

        if (ch == '\n' || ch == '\r') { postKeyPair(kIPKKeyReturn, modifiers); return; }
        if (ch == '\t')               { postKeyPair(kIPKKeyTab,    modifiers); return; }
        if (ch == ' ')                { postKeyPair(kIPKKeySpace,  modifiers); return; }
        if (ch == 0x1b)               { postKeyPair(kIPKKeyEscape, modifiers); return; }
        if (ch == 0x7f || ch == 0x08) { postKeyPair(kIPKKeyDelete, modifiers); return; }

        if (modifiers != 0 || preferVK) {
            CGKeyCode vk = 0;
            BOOL needShift = NO;
            if (asciiToVirtualKey(ch, &vk, &needShift)) {
                CGEventFlags f = modifiers;
                if (needShift) f |= kCGEventFlagMaskShift;
                postKeyPair(vk, f);
                return;
            }
        }
    }

    // Stream UTF-16 code units (Emoji, accented characters, Cyrillic, Arabic, Hangul, multi-char predictions)
    NSUInteger len = text.length;
    NSUInteger i = 0;
    while (i < len) {
        unichar ch = [text characterAtIndex:i];
        if (ch == '\n' || ch == '\r') { postKeyPair(kIPKKeyReturn, modifiers); i++; continue; }
        if (ch == '\t')               { postKeyPair(kIPKKeyTab,    modifiers); i++; continue; }
        if (ch == 0x1b)               { postKeyPair(kIPKKeyEscape, modifiers); i++; continue; }
        UniChar chunk[20];
        UniCharCount clen = 0;
        while (i < len && clen < 16) {
            unichar c = [text characterAtIndex:i];
            if (c == '\n' || c == '\r' || c == '\t' || c == 0x1b) break;
            chunk[clen++] = c;
            i++;
            if (c >= 0xD800 && c <= 0xDBFF && i < len) {
                chunk[clen++] = [text characterAtIndex:i++];
            }
        }
        postUnicodeChunk(chunk, clen);
        if (i < len) usleep(2500);
    }
}

+ (void)sendUndo  { postKeyPair(kIPKKeyZ, kCGEventFlagMaskCommand); }
+ (void)sendRedo  { postKeyPair(kIPKKeyZ, kCGEventFlagMaskCommand | kCGEventFlagMaskShift); }
+ (void)sendPaste { postKeyPair(kIPKKeyV, kCGEventFlagMaskCommand); }
+ (void)sendCopy  { postKeyPair(kIPKKeyC, kCGEventFlagMaskCommand); }
+ (void)sendCut   { postKeyPair(kIPKKeyX, kCGEventFlagMaskCommand); }

@end
