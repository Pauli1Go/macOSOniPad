#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface IPKInputSource : NSObject
@property (nonatomic, copy) NSString *sourceID;
@property (nonatomic, copy) NSString *localizedName;
@property (nonatomic, copy) NSString *shortBadge;       // e.g. "EN", "拼", "あ", "한", "FR", "DE", "RU"
@property (nonatomic, copy) NSString *ipadLayoutName;   // Exact layout name in KBLayouts_iPad.dat
@property (nonatomic, assign) BOOL isInputMode;         // YES for IMEs (Pinyin, Japanese, Korean, Zhuyin, etc.)
@property (nonatomic, assign) BOOL usesVirtualKeycodes; // YES when keystrokes should feed macOS IME via ANSI keycodes
@end

/// Syncs with macOS System Settings configured keyboard input sources via HIToolbox TIS.
@interface IPKInputSources : NSObject

+ (instancetype)shared;

/// Reloads the list of enabled keyboard input sources from macOS HIToolbox.
- (NSArray<IPKInputSource *> *)enabledSources;
- (IPKInputSource *)currentSource;
- (IPKInputSource *)cycleToNextSource;
- (BOOL)selectSourceWithID:(NSString *)sourceID;

@end

NS_ASSUME_NONNULL_END
