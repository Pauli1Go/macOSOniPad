#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>

NS_ASSUME_NONNULL_BEGIN

enum {
    kIPKKeyReturn     = 36,
    kIPKKeyTab        = 48,
    kIPKKeySpace      = 49,
    kIPKKeyDelete     = 51,
    kIPKKeyEscape     = 53,
    kIPKKeyLeftArrow  = 123,
    kIPKKeyRightArrow = 124,
    kIPKKeyDownArrow  = 125,
    kIPKKeyUpArrow    = 126,
};

/// Injects real macOS HID keyboard events (ANSI virtual keycodes for IME & shortcuts,
/// plus Unicode strings for international characters & Emoji) into the focused macOS app.
@interface IPKInjector : NSObject

+ (void)insertText:(NSString *)text modifiers:(CGEventFlags)modifiers preferVirtualKeycodes:(BOOL)preferVK;
+ (void)insertText:(NSString *)text;
+ (void)deleteBackwardCount:(NSUInteger)count modifiers:(CGEventFlags)modifiers;
+ (void)deleteBackwardCount:(NSUInteger)count;
+ (void)sendVirtualKey:(CGKeyCode)keyCode flags:(CGEventFlags)flags;
+ (void)sendEscapeWithModifiers:(CGEventFlags)modifiers;
+ (void)sendUndo;
+ (void)sendRedo;
+ (void)sendPaste;
+ (void)sendCopy;
+ (void)sendCut;

@end

NS_ASSUME_NONNULL_END
