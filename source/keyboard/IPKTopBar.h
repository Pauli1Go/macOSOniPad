#import <UIKit/UIKit.h>
#import "IPKCandidateEngine.h"

NS_ASSUME_NONNULL_BEGIN

@protocol IPKTopBarDelegate <NSObject>
- (void)topBarDidTapUndo;
- (void)topBarDidTapRedo;
- (void)topBarDidTapPaste;
- (void)topBarDidTapSymbolsToggle;
- (void)topBarDidTapLanguage;
- (void)topBarDidTapEmoji;
- (void)topBarDidTapDismiss;
- (void)topBarDidSelectCandidateAtIndex:(NSUInteger)index;
@end

/// Crisp, perfectly Y-aligned iPadOS-style assistant & candidate bar.
/// - Left:   Undo, Redo, Paste
/// - Center: Live Chinese Pinyin composing pill + scrollable Mecabra candidates, OR
///           3 centered English predictive text pills (completely hidden when empty!).
/// - Right:  .?123 / ABC toggle, Language badge, Emoji picker, Dismiss keyboard.
@interface IPKTopBar : UIView
@property (nonatomic, weak, nullable) id<IPKTopBarDelegate> delegate;
@property (nonatomic, assign) BOOL darkMode;
@property (nonatomic, assign) BOOL symbolsActive;
@property (nonatomic, copy) NSString *languageBadge;

- (void)updateCandidates:(NSArray<IPKCandidate *> *)candidates
         composingBuffer:(nullable NSString *)composing
                isPinyin:(BOOL)isPinyin;
@end

NS_ASSUME_NONNULL_END
