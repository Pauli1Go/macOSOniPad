#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface IPKCandidate : NSObject
@property (nonatomic, copy) NSString *surface;          // Displayed & inserted text (e.g. "你好" or "hello")
@property (nonatomic, assign) NSUInteger consumedChars; // Pinyin chars consumed (or partial word chars replaced)
@property (nonatomic, assign) BOOL appendSpace;         // YES for English word completions
@end

typedef NS_ENUM(NSInteger, IPKCandidateMode) {
    IPKCandidateModeEnglish = 0,
    IPKCandidateModePinyinSimplified = 1,
    IPKCandidateModePinyinTraditional = 2,
    IPKCandidateModeNone = 3,
};

/// Native Apple in-process candidate engine:
///   - Chinese Pinyin (Simplified & Traditional): Apple's real /usr/lib/libmecabra.dylib
///     (full sentence segmentation, partial prefix selection, and emoji suggestions).
///   - English / Latin: UIKit UITextChecker completions & spell guesses.
@interface IPKCandidateEngine : NSObject
@property (nonatomic, assign) IPKCandidateMode mode;
@property (nonatomic, readonly) NSString *composingBuffer; // Live Pinyin syllables (or empty in EN)
@property (nonatomic, readonly) BOOL isComposingPinyin;
@property (nonatomic, readonly) NSArray<IPKCandidate *> *candidates;

/// Feed a typed key in Chinese Pinyin mode. Returns YES if consumed by the Pinyin buffer
/// (caller should NOT inject raw ASCII yet); returns NO if caller should inject normally.
- (BOOL)handlePinyinCharacter:(NSString *)ch committedOut:(NSString * _Nullable * _Nullable)outCommitted;

/// Backspace inside Pinyin composing buffer. Returns YES if consumed (deleted a composing char);
/// returns NO if buffer was empty (caller should send normal Backspace to target app).
- (BOOL)handlePinyinBackspace;

/// Commit candidate at index. Returns text to inject into target app (updates remaining buffer!).
- (nullable NSString *)selectCandidateAtIndex:(NSUInteger)index deleteBeforeInsertOut:(nullable NSUInteger *)outDeleteCount;

/// Commit raw composing ASCII (e.g. on Return) and clear buffer.
- (nullable NSString *)commitRawComposingBuffer;

/// Cancel composing / clear all candidates.
- (void)reset;

/// Feed a typed character in English mode to update live UITextChecker predictive text.
- (void)trackEnglishCharacter:(NSString *)ch;
- (void)trackEnglishBackspace;
@end

NS_ASSUME_NONNULL_END
