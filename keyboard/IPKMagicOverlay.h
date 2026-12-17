#import <UIKit/UIKit.h>
#import <CoreGraphics/CoreGraphics.h>

NS_ASSUME_NONNULL_BEGIN

@protocol IPKMagicOverlayDelegate <NSObject>
- (void)magicOverlayDidTapEscape;
- (void)magicOverlayDidTapTilde:(BOOL)shifted;
- (void)magicOverlayDidToggleCapsLock:(BOOL)locked;
- (void)magicOverlayDidTapGlobe;
- (void)magicOverlayDidLongPressGlobe;
- (void)magicOverlayDidTapSpace;
- (void)magicOverlayDidTapArrowKeyCode:(CGKeyCode)keyCode;
@end

/// Transparent pass-through overlay that upgrades Apple's real Wildcat-LandscapeFudge
/// UIKeyboardLayoutStar into the exact Apple Magic Keyboard (MJLX4) layout:
///   - Row 1 left:  [esc] before [~ `]
///   - Row 3 left:  clean [caps lock] with LED dot
///   - Row 5 full:  [🌐] [⌃ control] [⌥ option] [⌘ command] [space] [⌘ command] [⌥ option] [◀] [▲/▼] [▶]
/// All letter/number/symbol/tab/shift/return/delete taps pass straight through to UIKeyboardLayoutStar!
@interface IPKMagicOverlay : UIView
@property (nonatomic, weak, nullable) id<IPKMagicOverlayDelegate> delegate;
@property (nonatomic, assign) BOOL capsLocked;
@property (nonatomic, assign) BOOL darkMode;
@property (nonatomic, assign) BOOL symbolsMode; // YES on Alternate symbols plane (shows Row 5 only so #+= works!)
@property (nonatomic, copy) NSString *languageBadge; // e.g. "EN", "拼", "あ"

/// Updates exact key geometry from Apple's live UIKeyboardLayoutStar UIKBTree so Row 1,
/// Row 3, and Row 5 align to the sub-pixel with Apple's rendered keycaps at any width.
- (void)applyLiveRow1Slot:(CGRect)r1 row3Slot:(CGRect)r3 row5Band:(CGRect)r5 keyGap:(CGFloat)gap;

/// Current active modifier flags (Control / Option / Command).
- (CGEventFlags)activeModifierFlags;
/// Clears one-shot (non-locked) sticky modifiers after a keystroke is dispatched.
- (void)consumeOneShotModifiers;
/// Clears all modifiers (e.g. when keyboard hides).
- (void)clearAllModifiers;
@end

NS_ASSUME_NONNULL_END
