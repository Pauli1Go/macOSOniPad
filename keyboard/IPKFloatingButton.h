#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import "IPKFocusMonitor.h"
#import "IPKInputSources.h"

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, IPKLayoutStyle) {
    IPKLayoutStyleMagicMJLX4 = 0, // Default: Apple Magic Keyboard (esc + ~ + ctrl/opt/cmd + inverted-T arrows)
    IPKLayoutStyleiPadPro5Row = 1, // Standard iPad Pro 5-row Fudge
    IPKLayoutStyleiPad4Row    = 2, // Classic iPad 4-row
};

typedef NS_ENUM(NSInteger, IPKReturnDismissMode) {
    IPKReturnDismissSmart  = 0, // Dismiss on single-line fields (AXTextField/AXSearchField); stay open in multi-line/Terminal
    IPKReturnDismissAlways = 1,
    IPKReturnDismissNever  = 2,
};

@protocol IPKFloatingButtonDelegate <NSObject>
- (void)floatingButtonDidTapToggle:(id)sender;
- (void)floatingButtonDidTapEmoji:(id)sender;
- (void)floatingButtonDidSelectInputSourceID:(NSString *)sourceID;
- (void)floatingButtonDidSelectTriggerMode:(IPKTriggerMode)mode;
- (void)floatingButtonDidSelectLayoutStyle:(IPKLayoutStyle)style;
- (void)floatingButtonDidSelectReturnDismissMode:(IPKReturnDismissMode)mode;
- (void)floatingButtonDidSelectFullWidth:(BOOL)fullWidth;
- (void)floatingButtonDidRequestQuit;
- (IPKTriggerMode)currentTriggerMode;
- (IPKLayoutStyle)currentLayoutStyle;
- (IPKReturnDismissMode)currentReturnDismissMode;
- (BOOL)currentFullWidth;
@end

/// Unobtrusive circular frosted-glass AssistiveTouch-style floating button
/// with a minimal keyboard glyph (no blue fill). Draggable & snaps to screen edges.
@interface IPKFloatingButtonController : NSObject
@property (nonatomic, weak, nullable) id<IPKFloatingButtonDelegate> delegate;
@property (nonatomic, assign) BOOL keyboardVisible;

- (void)show;
- (BOOL)containsCGPoint:(CGPoint)cgPoint;
@end

NS_ASSUME_NONNULL_END
