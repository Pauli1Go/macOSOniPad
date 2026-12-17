#import "IPKEmojiView.h"
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>

@interface IPKEmojiCell : UICollectionViewCell
@property (nonatomic, strong) UIButton *button;
@property (nonatomic, copy, nullable) void (^onTap)(void);
@end

@implementation IPKEmojiCell
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.button = [UIButton buttonWithType:UIButtonTypeSystem];
        self.button.frame = self.contentView.bounds;
        self.button.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        self.button.titleLabel.font = [UIFont systemFontOfSize:34.0];
        self.button.layer.cornerRadius = 8.0;
        [self.button addTarget:self action:@selector(handleTap) forControlEvents:UIControlEventTouchUpInside];
        [self.contentView addSubview:self.button];
    }
    return self;
}
- (void)handleTap {
    self.button.backgroundColor = [[UIColor whiteColor] colorWithAlphaComponent:0.22];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(90 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
        self.button.backgroundColor = [UIColor clearColor];
    });
    if (self.onTap) self.onTap();
}
@end

@interface IPKEmojiView () <UICollectionViewDataSource, UICollectionViewDelegate>
@property (nonatomic, strong) UICollectionView *collectionView;
@property (nonatomic, strong) NSArray<NSArray<NSString *> *> *categoryEmojis;
@property (nonatomic, strong) NSArray<NSString *> *categoryIcons;
@property (nonatomic, strong) NSMutableArray<NSString *> *recents;
@property (nonatomic, strong) NSMutableArray<UIButton *> *tabButtons;
@property (nonatomic, assign) NSInteger selectedCategory;
@end

@implementation IPKEmojiView

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = [UIColor clearColor];
        _darkMode = YES;
        [self loadSystemEmojiCatalog];
        [self buildUI];
    }
    return self;
}

- (void)setDarkMode:(BOOL)darkMode {
    if (_darkMode == darkMode) return;
    _darkMode = darkMode;
    UIColor *ink = darkMode ? [UIColor whiteColor] : [UIColor colorWithWhite:0.10 alpha:1.0];
    UIColor *btnBg = darkMode
        ? [[UIColor whiteColor] colorWithAlphaComponent:0.15]
        : [[UIColor blackColor] colorWithAlphaComponent:0.09];
    UIButton *abc = (UIButton *)[self viewWithTag:9001];
    UIButton *del = (UIButton *)[self viewWithTag:9002];
    if ([abc isKindOfClass:[UIButton class]]) {
        [abc setTitleColor:ink forState:UIControlStateNormal];
        abc.backgroundColor = btnBg;
    }
    if ([del isKindOfClass:[UIButton class]]) {
        del.tintColor = ink;
        del.backgroundColor = btnBg;
    }
    [self updateTabHighlight];
}

- (void)loadSystemEmojiCatalog {
    dlopen("/System/Library/PrivateFrameworks/EmojiFoundation.framework/Versions/A/EmojiFoundation", RTLD_NOW);
    Class catCls = objc_getClass("EMFEmojiCategory");
    self.recents = [NSMutableArray arrayWithArray:@[
        @"😀", @"😂", @"❤️", @"🔥", @"👍", @"🎉", @"✨", @"😭", @"🙏", @"😍",
        @"🤔", @"👏", @"💯", @"🚀", @"😎", @"🥳", @"🥰", @"😅", @"🙌", @"💀"
    ]];
    NSArray<NSString *> *saved = [[NSUserDefaults standardUserDefaults] stringArrayForKey:@"IPKRecentEmojis"];
    if (saved.count > 0) self.recents = [saved mutableCopy];

    NSMutableArray<NSArray<NSString *> *> *cats = [NSMutableArray array];
    NSMutableArray<NSString *> *icons = [NSMutableArray array];

    [cats addObject:self.recents];
    [icons addObject:@"🕒"];

    NSArray<NSString *> *ids = @[
        @"EMFEmojiCategoryPeople",
        @"EMFEmojiCategoryNature",
        @"EMFEmojiCategoryFoodAndDrink",
        @"EMFEmojiCategoryActivity",
        @"EMFEmojiCategoryTravelAndPlaces",
        @"EMFEmojiCategoryObjects",
        @"EMFEmojiCategorySymbols",
        @"EMFEmojiCategoryFlags",
    ];
    NSArray<NSString *> *iconGlyphs = @[@"😀", @"🐻", @"🍔", @"⚽️", @"🚗", @"💡", @"❤️", @"🏳️"];

    Class locCls = objc_getClass("EMFEmojiLocaleData");
    id localeData = nil;
    if (locCls && [locCls respondsToSelector:sel_registerName("emojiLocaleDataWithLocaleIdentifier:")]) {
        localeData = ((id (*)(id, SEL, id))objc_msgSend)(locCls, sel_registerName("emojiLocaleDataWithLocaleIdentifier:"), @"en");
    }

    if (catCls) {
        NSArray<NSString *> *resolvedIDs = nil;
        if ([catCls respondsToSelector:sel_registerName("categoryIdentifierList")]) {
            NSArray *allIDs = ((id (*)(id, SEL))objc_msgSend)(catCls, sel_registerName("categoryIdentifierList"));
            NSMutableArray *filtered = [NSMutableArray array];
            for (NSString *cid in allIDs) {
                if (![cid containsString:@"Prepopulated"] && ![cid containsString:@"Recents"]) {
                    [filtered addObject:cid];
                }
            }
            if (filtered.count > 0) resolvedIDs = filtered;
        }
        if (!resolvedIDs) resolvedIDs = ids;

        for (NSUInteger i = 0; i < resolvedIDs.count; i++) {
            id cat = ((id (*)(id, SEL, id))objc_msgSend)(catCls, sel_registerName("categoryWithIdentifier:"), resolvedIDs[i]);
            NSArray *toks = cat ? ((id (*)(id, SEL, id))objc_msgSend)(cat, sel_registerName("emojiTokensForLocaleData:"), localeData) : nil;
            NSMutableArray<NSString *> *strs = [NSMutableArray arrayWithCapacity:toks.count];
            for (id tok in toks) {
                NSString *s = ((id (*)(id, SEL))objc_msgSend)(tok, sel_registerName("string"));
                if (s.length) [strs addObject:s];
            }
            if (strs.count > 0) {
                [cats addObject:strs];
                [icons addObject:(i < iconGlyphs.count ? iconGlyphs[i] : strs.firstObject)];
            }
        }
    }
    self.categoryEmojis = cats;
    self.categoryIcons = icons;
    self.selectedCategory = (cats.count > 1) ? 1 : 0; // Start on Smileys & People
}

- (void)buildUI {
    UICollectionViewFlowLayout *layout = [UICollectionViewFlowLayout new];
    layout.scrollDirection = UICollectionViewScrollDirectionHorizontal;
    layout.itemSize = CGSizeMake(56.0, 54.0);
    layout.minimumInteritemSpacing = 6.0;
    layout.minimumLineSpacing = 8.0;
    layout.sectionInset = UIEdgeInsetsMake(10, 14, 10, 14);

    self.collectionView = [[UICollectionView alloc] initWithFrame:CGRectZero collectionViewLayout:layout];
    self.collectionView.backgroundColor = [UIColor clearColor];
    self.collectionView.showsHorizontalScrollIndicator = NO;
    self.collectionView.delaysContentTouches = NO;
    self.collectionView.canCancelContentTouches = YES;
    self.collectionView.dataSource = self;
    self.collectionView.delegate = self;
    [self.collectionView registerClass:[IPKEmojiCell class] forCellWithReuseIdentifier:@"emoji"];
    [self addSubview:self.collectionView];

    self.tabButtons = [NSMutableArray array];
    for (NSUInteger i = 0; i < self.categoryIcons.count; i++) {
        UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
        b.tag = (NSInteger)i;
        [b setTitle:self.categoryIcons[i] forState:UIControlStateNormal];
        b.titleLabel.font = [UIFont systemFontOfSize:22.0];
        b.layer.cornerRadius = 8.0;
        [b addTarget:self action:@selector(onTapCategory:) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:b];
        [self.tabButtons addObject:b];
    }

    UIButton *abcBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    abcBtn.tag = 9001;
    [abcBtn setTitle:@"ABC" forState:UIControlStateNormal];
    [abcBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    abcBtn.titleLabel.font = [UIFont systemFontOfSize:17.0 weight:UIFontWeightMedium];
    abcBtn.backgroundColor = [[UIColor whiteColor] colorWithAlphaComponent:0.16];
    abcBtn.layer.cornerRadius = 8.0;
    [abcBtn addTarget:self action:@selector(onTapABC) forControlEvents:UIControlEventTouchUpInside];
    [self addSubview:abcBtn];

    UIButton *delBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    delBtn.tag = 9002;
    [delBtn setImage:[UIImage systemImageNamed:@"delete.left"] forState:UIControlStateNormal];
    delBtn.tintColor = [UIColor whiteColor];
    delBtn.backgroundColor = [[UIColor whiteColor] colorWithAlphaComponent:0.16];
    delBtn.layer.cornerRadius = 8.0;
    [delBtn addTarget:self action:@selector(onTapDelete) forControlEvents:UIControlEventTouchUpInside];
    [self addSubview:delBtn];

    [self updateTabHighlight];
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGFloat w = self.bounds.size.width;
    CGFloat h = self.bounds.size.height;
    CGFloat footerH = 58.0;
    self.collectionView.frame = CGRectMake(0, 0, w, MAX(40.0, h - footerH));

    UIView *abc = [self viewWithTag:9001];
    UIView *del = [self viewWithTag:9002];
    CGFloat pad = 12.0;
    CGFloat btnH = 44.0;
    CGFloat y = h - footerH + 7.0;
    abc.frame = CGRectMake(pad, y, 88.0, btnH);
    del.frame = CGRectMake(w - pad - 88.0, y, 88.0, btnH);

    CGFloat tabsStart = CGRectGetMaxX(abc.frame) + 18.0;
    CGFloat tabsW = CGRectGetMinX(del.frame) - 18.0 - tabsStart;
    NSUInteger count = self.tabButtons.count;
    if (count > 0 && tabsW > 0) {
        CGFloat itemW = MIN(64.0, tabsW / (CGFloat)count);
        CGFloat totalW = itemW * (CGFloat)count;
        CGFloat x0 = tabsStart + (tabsW - totalW) * 0.5;
        for (NSUInteger i = 0; i < count; i++) {
            self.tabButtons[i].frame = CGRectMake(x0 + i * itemW + 3.0, y, itemW - 6.0, btnH);
        }
    }
}

- (void)updateTabHighlight {
    UIColor *hi = self.darkMode
        ? [[UIColor whiteColor] colorWithAlphaComponent:0.24]
        : [[UIColor blackColor] colorWithAlphaComponent:0.13];
    for (NSUInteger i = 0; i < self.tabButtons.count; i++) {
        BOOL sel = ((NSInteger)i == self.selectedCategory);
        self.tabButtons[i].backgroundColor = sel ? hi : [UIColor clearColor];
    }
}

- (void)onTapCategory:(UIButton *)sender {
    self.selectedCategory = sender.tag;
    [self updateTabHighlight];
    [self.collectionView reloadData];
    [self.collectionView setContentOffset:CGPointZero animated:NO];
}

- (void)onTapABC    { [self.delegate emojiViewDidTapDismissToLetters:self]; }
- (void)onTapDelete { [self.delegate emojiViewDidTapBackspace:self]; }

- (NSInteger)collectionView:(UICollectionView *)collectionView numberOfItemsInSection:(NSInteger)section {
    if (self.selectedCategory < 0 || self.selectedCategory >= (NSInteger)self.categoryEmojis.count) return 0;
    return (NSInteger)self.categoryEmojis[(NSUInteger)self.selectedCategory].count;
}

- (__kindof UICollectionViewCell *)collectionView:(UICollectionView *)collectionView cellForItemAtIndexPath:(NSIndexPath *)indexPath {
    IPKEmojiCell *cell = [collectionView dequeueReusableCellWithReuseIdentifier:@"emoji" forIndexPath:indexPath];
    NSString *emoji = self.categoryEmojis[(NSUInteger)self.selectedCategory][(NSUInteger)indexPath.item];
    [cell.button setTitle:emoji forState:UIControlStateNormal];
    __weak typeof(self) ws = self;
    cell.onTap = ^{
        [ws selectEmojiString:emoji];
    };
    return cell;
}

- (void)selectEmojiString:(NSString *)emoji {
    if (!emoji.length) return;
    [self.recents removeObject:emoji];
    [self.recents insertObject:emoji atIndex:0];
    if (self.recents.count > 40) [self.recents removeLastObject];
    [[NSUserDefaults standardUserDefaults] setObject:self.recents forKey:@"IPKRecentEmojis"];
    [self.delegate emojiView:self didSelectEmoji:emoji];
}

- (void)collectionView:(UICollectionView *)collectionView didSelectItemAtIndexPath:(NSIndexPath *)indexPath {
    NSString *emoji = self.categoryEmojis[(NSUInteger)self.selectedCategory][(NSUInteger)indexPath.item];
    [self selectEmojiString:emoji];
}

@end
