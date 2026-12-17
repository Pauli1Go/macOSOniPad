#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, IPKTriggerMode) {
    IPKTriggerModeMouseAndTouch = 0, // Mouse clicks + finger taps (for testing on Mac)
    IPKTriggerModeTouchOnly     = 1, // Direct touchscreen taps only (for iPad tablet mode)
};

@interface IPKFocusedFieldInfo : NSObject
@property (nonatomic, assign) BOOL isEditableTextField;
@property (nonatomic, assign) BOOL isSecure;
@property (nonatomic, copy, nullable) NSString *role;
@property (nonatomic, copy, nullable) NSString *contextText;
@end

@protocol IPKFocusMonitorDelegate <NSObject>
/// Return YES if screen point (AppKit coords, origin bottom-left) falls inside our keyboard or floating button.
- (BOOL)focusMonitorShouldIgnoreCGPoint:(CGPoint)cgPoint;
/// Called on the main queue after a click/tap when focus settles.
- (void)focusMonitorDidDetectField:(IPKFocusedFieldInfo *)info triggeredByTouch:(BOOL)isTouch;
@end

@interface IPKFocusMonitor : NSObject
@property (nonatomic, weak, nullable) id<IPKFocusMonitorDelegate> delegate;
@property (nonatomic, assign) IPKTriggerMode triggerMode;
@property (nonatomic, readonly) BOOL accessibilityTrusted;

- (BOOL)start;
- (void)stop;
- (IPKFocusedFieldInfo *)queryCurrentFocusedField;
@end

NS_ASSUME_NONNULL_END
