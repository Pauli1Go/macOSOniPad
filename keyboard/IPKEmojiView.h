#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@protocol IPKEmojiViewDelegate <NSObject>
- (void)emojiView:(id)view didSelectEmoji:(NSString *)emoji;
- (void)emojiViewDidTapBackspace:(id)view;
- (void)emojiViewDidTapDismissToLetters:(id)view;
@end

/// Native iPadOS-style Emoji picker powered by macOS 27.3's live EmojiFoundation
/// catalog (EMFEmojiCategory: all 9 system categories + Recents + Backspace + ABC).
@interface IPKEmojiView : UIView
@property (nonatomic, weak, nullable) id<IPKEmojiViewDelegate> delegate;
@property (nonatomic, assign) BOOL darkMode;
@end

NS_ASSUME_NONNULL_END
