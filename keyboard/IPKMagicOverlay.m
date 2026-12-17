#import "IPKMagicOverlay.h"
#import "IPKInjector.h"

typedef NS_ENUM(NSInteger, IPKModState) {
    IPKModOff    = 0,
    IPKModSticky = 1, // One-shot for next key
    IPKModLocked = 2, // Double-tapped locked
};

@interface IPKKeycapButton : UIControl
@property (nonatomic, strong) UILabel *primaryLabel;
@property (nonatomic, strong) UILabel *secondaryLabel;
@property (nonatomic, strong, nullable) UIImageView *iconView;
@property (nonatomic, strong, nullable) UIView *ledDot;
@property (nonatomic, assign) BOOL isModifierStyle;
@property (nonatomic, assign) BOOL darkMode;
@property (nonatomic, assign) IPKModState modState;
@property (nonatomic, copy, nullable) void (^onTap)(void);
@property (nonatomic, copy, nullable) void (^onLongPress)(void);
@property (nonatomic, assign) BOOL autoRepeat;
@property (nonatomic, strong, nullable) NSTimer *repeatTimer;
- (void)updateAppearance;
@end

@implementation IPKKeycapButton

- (instancetype)initWithModifierStyle:(BOOL)modStyle {
    self = [super initWithFrame:CGRectZero];
    if (self) {
        _isModifierStyle = modStyle;
        _darkMode = YES;
        self.layer.cornerRadius = 7.5;
        self.layer.masksToBounds = NO;
        // Crisp 1px Apple iPadOS bottom bevel (no muddy blur halo!)
        self.layer.shadowColor = [UIColor blackColor].CGColor;
        self.layer.shadowOffset = CGSizeMake(0, 1.0);
        self.layer.shadowRadius = 0.25;

        self.primaryLabel = [UILabel new];
        self.primaryLabel.userInteractionEnabled = NO;
        [self addSubview:self.primaryLabel];

        self.secondaryLabel = [UILabel new];
        self.secondaryLabel.userInteractionEnabled = NO;
        [self addSubview:self.secondaryLabel];

        [self updateAppearance];
    }
    return self;
}

- (void)setModState:(IPKModState)modState {
    _modState = modState;
    [self updateAppearance];
}

- (void)setDarkMode:(BOOL)darkMode {
    if (_darkMode == darkMode) return;
    _darkMode = darkMode;
    [self updateAppearance];
}

- (void)setHighlighted:(BOOL)highlighted {
    [super setHighlighted:highlighted];
    [self updateAppearance];
}

- (void)updateAppearance {
    BOOL active = (self.modState != IPKModOff);
    UIColor *inkColor = nil;
    UIColor *subInkColor = nil;

    if (self.darkMode) {
        self.layer.shadowOpacity = 0.32;
        if (self.highlighted) {
            self.backgroundColor = [UIColor colorWithWhite:0.50 alpha:0.92];
            inkColor = [UIColor whiteColor];
            subInkColor = [UIColor whiteColor];
        } else if (active) {
            self.backgroundColor = [UIColor colorWithWhite:0.90 alpha:0.96];
            inkColor = [UIColor colorWithWhite:0.08 alpha:1.0];
            subInkColor = [UIColor colorWithWhite:0.12 alpha:1.0];
        } else if (self.isModifierStyle) {
            // Exact match to Apple UIKeyboardLayoutStar dark modifier keys (Tab / Shift / Delete / Return)
            self.backgroundColor = [UIColor colorWithRed:0.245 green:0.250 blue:0.265 alpha:0.86];
            inkColor = [[UIColor whiteColor] colorWithAlphaComponent:0.94];
            subInkColor = [[UIColor whiteColor] colorWithAlphaComponent:0.84];
        } else {
            // Exact match to Apple UIKeyboardLayoutStar dark character keys (1..0, Q..P, A..L)
            self.backgroundColor = [UIColor colorWithRed:0.305 green:0.310 blue:0.325 alpha:0.88];
            inkColor = [[UIColor whiteColor] colorWithAlphaComponent:0.96];
            subInkColor = [[UIColor whiteColor] colorWithAlphaComponent:0.84];
        }
    } else {
        // Native iPadOS 27 Light Mode keycaps (matches Apple's crisp light glass Tab/Shift/Return!)
        self.layer.shadowOpacity = 0.16;
        if (self.highlighted) {
            self.backgroundColor = [UIColor colorWithRed:0.82 green:0.84 blue:0.88 alpha:0.96];
            inkColor = [UIColor blackColor];
            subInkColor = [UIColor blackColor];
        } else if (active) {
            self.backgroundColor = [UIColor whiteColor];
            inkColor = [UIColor blackColor];
            subInkColor = [UIColor blackColor];
        } else if (self.isModifierStyle) {
            // Soft pearl light-gray matching Apple iPadOS 27 Light Mode keycaps (Tab / Shift / Delete / Return)
            self.backgroundColor = [UIColor colorWithRed:0.91 green:0.92 blue:0.94 alpha:0.94];
            inkColor = [UIColor colorWithWhite:0.08 alpha:1.0];
            subInkColor = [UIColor colorWithWhite:0.18 alpha:1.0];
        } else {
            // Crisp iPadOS Light white character keycap
            self.backgroundColor = [UIColor colorWithWhite:0.975 alpha:0.96];
            inkColor = [UIColor colorWithWhite:0.06 alpha:1.0];
            subInkColor = [UIColor colorWithWhite:0.22 alpha:1.0];
        }
    }

    self.primaryLabel.textColor = inkColor;
    self.secondaryLabel.textColor = subInkColor;
    if (self.iconView) self.iconView.tintColor = inkColor;

    if (self.ledDot) {
        self.ledDot.backgroundColor = active
            ? [UIColor colorWithRed:0.18 green:0.84 blue:0.38 alpha:1.0]
            : (self.darkMode ? [[UIColor whiteColor] colorWithAlphaComponent:0.30]
                             : [[UIColor blackColor] colorWithAlphaComponent:0.24]);
    }
}

- (BOOL)beginTrackingWithTouch:(UITouch *)touch withEvent:(UIEvent *)event {
    [super beginTrackingWithTouch:touch withEvent:event];
    self.highlighted = YES;
    if (self.autoRepeat) {
        if (self.onTap) self.onTap();
        [self.repeatTimer invalidate];
        __weak typeof(self) ws = self;
        self.repeatTimer = [NSTimer scheduledTimerWithTimeInterval:0.32 repeats:NO block:^(NSTimer * _Nonnull t) {
            IPKKeycapButton *ss = ws;
            if (!ss || !ss.highlighted) return;
            ss.repeatTimer = [NSTimer scheduledTimerWithTimeInterval:0.065 repeats:YES block:^(NSTimer * _Nonnull t2) {
                IPKKeycapButton *s2 = ws;
                if (!s2 || !s2.highlighted) { [t2 invalidate]; return; }
                if (s2.onTap) s2.onTap();
            }];
        }];
    } else if (self.onLongPress) {
        [self.repeatTimer invalidate];
        __weak typeof(self) ws = self;
        self.repeatTimer = [NSTimer scheduledTimerWithTimeInterval:0.45 repeats:NO block:^(NSTimer * _Nonnull t) {
            IPKKeycapButton *ss = ws;
            if (!ss || !ss.highlighted) return;
            ss.highlighted = NO;
            if (ss.onLongPress) ss.onLongPress();
        }];
    }
    return YES;
}

- (void)endTrackingWithTouch:(UITouch *)touch withEvent:(UIEvent *)event {
    BOOL wasHighlighted = self.highlighted;
    [self.repeatTimer invalidate];
    self.repeatTimer = nil;
    self.highlighted = NO;
    [super endTrackingWithTouch:touch withEvent:event];
    if (!self.autoRepeat && wasHighlighted && CGRectContainsPoint(CGRectInset(self.bounds, -12, -12), [touch locationInView:self])) {
        if (self.onTap) self.onTap();
    }
}

- (void)cancelTrackingWithEvent:(UIEvent *)event {
    [self.repeatTimer invalidate];
    self.repeatTimer = nil;
    self.highlighted = NO;
    [super cancelTrackingWithEvent:event];
}

@end

@interface IPKMagicOverlay ()
@property (nonatomic, assign) CGRect liveRow1Slot;
@property (nonatomic, assign) CGRect liveRow3Slot;
@property (nonatomic, assign) CGRect liveRow5Band;
@property (nonatomic, assign) CGFloat liveKeyGap;
@property (nonatomic, assign) BOOL hasLiveGeometry;

@property (nonatomic, strong) IPKKeycapButton *escKey;
@property (nonatomic, strong) IPKKeycapButton *tildeKey;
@property (nonatomic, strong) IPKKeycapButton *capsKey;

@property (nonatomic, strong) IPKKeycapButton *globeKey;
@property (nonatomic, strong) IPKKeycapButton *ctrlKey;
@property (nonatomic, strong) IPKKeycapButton *optLeftKey;
@property (nonatomic, strong) IPKKeycapButton *cmdLeftKey;
@property (nonatomic, strong) IPKKeycapButton *spaceKey;
@property (nonatomic, strong) IPKKeycapButton *cmdRightKey;
@property (nonatomic, strong) IPKKeycapButton *optRightKey;
@property (nonatomic, strong) IPKKeycapButton *leftKey;
@property (nonatomic, strong) IPKKeycapButton *upKey;
@property (nonatomic, strong) IPKKeycapButton *downKey;
@property (nonatomic, strong) IPKKeycapButton *rightKey;

@property (nonatomic, assign) IPKModState ctrlState;
@property (nonatomic, assign) IPKModState optState;
@property (nonatomic, assign) IPKModState cmdState;
@property (nonatomic, assign) NSTimeInterval lastCtrlTap;
@property (nonatomic, assign) NSTimeInterval lastOptTap;
@property (nonatomic, assign) NSTimeInterval lastCmdTap;
@end

@implementation IPKMagicOverlay

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = [UIColor clearColor];
        _languageBadge = @"EN";
        _darkMode = YES;
        [self buildKeys];
    }
    return self;
}

- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    if (hit == self) return nil;
    return hit;
}

- (NSArray<IPKKeycapButton *> *)allKeyButtons {
    return @[self.escKey, self.tildeKey, self.capsKey,
             self.globeKey, self.ctrlKey, self.optLeftKey, self.cmdLeftKey,
             self.spaceKey, self.cmdRightKey, self.optRightKey,
             self.leftKey, self.upKey, self.downKey, self.rightKey];
}

- (void)setDarkMode:(BOOL)darkMode {
    if (_darkMode == darkMode) return;
    _darkMode = darkMode;
    for (IPKKeycapButton *b in [self allKeyButtons]) {
        b.darkMode = darkMode;
    }
}

- (void)setSymbolsMode:(BOOL)symbolsMode {
    _symbolsMode = symbolsMode;
    // On Apple's Alternate (Numbers & Symbols) keyplane, let Apple's real Row 1 & Row 3 (#+=) keys show!
    self.escKey.hidden   = symbolsMode;
    self.tildeKey.hidden = symbolsMode;
    self.capsKey.hidden  = symbolsMode;
}

- (void)buildKeys {
    __weak typeof(self) ws = self;

    // 1. Row 1 left: [esc] + [~ `] (clean balanced proportions, uniform keycap tint)
    self.escKey = [[IPKKeycapButton alloc] initWithModifierStyle:YES];
    self.escKey.primaryLabel.text = @"esc";
    self.escKey.primaryLabel.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightRegular];
    self.escKey.primaryLabel.textAlignment = NSTextAlignmentCenter;
    self.escKey.onTap = ^{ [ws.delegate magicOverlayDidTapEscape]; };
    [self addSubview:self.escKey];

    self.tildeKey = [[IPKKeycapButton alloc] initWithModifierStyle:NO];
    self.tildeKey.secondaryLabel.text = @"~";
    self.tildeKey.secondaryLabel.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightRegular];
    self.tildeKey.secondaryLabel.textAlignment = NSTextAlignmentCenter;
    self.tildeKey.primaryLabel.text = @"`";
    self.tildeKey.primaryLabel.font = [UIFont systemFontOfSize:18.0 weight:UIFontWeightRegular];
    self.tildeKey.primaryLabel.textAlignment = NSTextAlignmentCenter;
    self.tildeKey.onTap = ^{ [ws.delegate magicOverlayDidTapTilde:NO]; };
    self.tildeKey.onLongPress = ^{ [ws.delegate magicOverlayDidTapTilde:YES]; };
    [self addSubview:self.tildeKey];

    // 2. Row 3 left: exact MJLX4 Magic Keyboard caps lock (• LED top-left + ⇪ bottom-left!)
    self.capsKey = [[IPKKeycapButton alloc] initWithModifierStyle:YES];
    self.capsKey.primaryLabel.text = @"";
    UIImageSymbolConfiguration *capCfg = [UIImageSymbolConfiguration configurationWithPointSize:18.0 weight:UIImageSymbolWeightLight];
    self.capsKey.iconView = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"capslock" withConfiguration:capCfg]];
    self.capsKey.iconView.contentMode = UIViewContentModeScaleAspectFit;
    self.capsKey.iconView.userInteractionEnabled = NO;
    [self.capsKey addSubview:self.capsKey.iconView];

    self.capsKey.ledDot = [[UIView alloc] initWithFrame:CGRectMake(12, 10, 6, 6)];
    self.capsKey.ledDot.layer.cornerRadius = 3.0;
    [self.capsKey addSubview:self.capsKey.ledDot];
    self.capsKey.onTap = ^{
        IPKMagicOverlay *ss = ws;
        if (!ss) return;
        ss.capsLocked = !ss.capsLocked;
        [ss.delegate magicOverlayDidToggleCapsLock:ss.capsLocked];
    };
    [self.capsKey updateAppearance];
    [self addSubview:self.capsKey];

    // 3. Row 5 full width: exact MJLX4 bottom row
    self.globeKey = [[IPKKeycapButton alloc] initWithModifierStyle:YES];
    self.globeKey.primaryLabel.text = @"";
    UIImageSymbolConfiguration *symCfg = [UIImageSymbolConfiguration configurationWithPointSize:18.0 weight:UIImageSymbolWeightLight];
    self.globeKey.iconView = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"globe" withConfiguration:symCfg]];
    self.globeKey.iconView.contentMode = UIViewContentModeScaleAspectFit;
    self.globeKey.iconView.userInteractionEnabled = NO;
    [self.globeKey addSubview:self.globeKey.iconView];
    self.globeKey.secondaryLabel.text = _languageBadge;
    self.globeKey.secondaryLabel.font = [UIFont systemFontOfSize:12.0 weight:UIFontWeightMedium];
    self.globeKey.secondaryLabel.textAlignment = NSTextAlignmentRight;
    self.globeKey.onTap = ^{ [ws.delegate magicOverlayDidTapGlobe]; };
    self.globeKey.onLongPress = ^{ [ws.delegate magicOverlayDidLongPressGlobe]; };
    [self.globeKey updateAppearance];
    [self addSubview:self.globeKey];

    self.ctrlKey = [self makeModifierKeyWithSymbol:@"⌃" title:@"control" rightAligned:NO action:^{
        __strong typeof(ws) ss = ws; if (!ss) return;
        [ss toggleModifier:&ss->_ctrlState lastTap:&ss->_lastCtrlTap];
    }];
    self.optLeftKey = [self makeModifierKeyWithSymbol:@"⌥" title:@"option" rightAligned:NO action:^{
        __strong typeof(ws) ss = ws; if (!ss) return;
        [ss toggleModifier:&ss->_optState lastTap:&ss->_lastOptTap];
    }];
    self.cmdLeftKey = [self makeModifierKeyWithSymbol:@"⌘" title:@"command" rightAligned:NO action:^{
        __strong typeof(ws) ss = ws; if (!ss) return;
        [ss toggleModifier:&ss->_cmdState lastTap:&ss->_lastCmdTap];
    }];

    self.spaceKey = [[IPKKeycapButton alloc] initWithModifierStyle:NO];
    self.spaceKey.primaryLabel.text = @"";
    self.spaceKey.onTap = ^{ [ws.delegate magicOverlayDidTapSpace]; };
    [self addSubview:self.spaceKey];

    self.cmdRightKey = [self makeModifierKeyWithSymbol:@"⌘" title:@"command" rightAligned:YES action:^{
        __strong typeof(ws) ss = ws; if (!ss) return;
        [ss toggleModifier:&ss->_cmdState lastTap:&ss->_lastCmdTap];
    }];
    self.optRightKey = [self makeModifierKeyWithSymbol:@"⌥" title:@"option" rightAligned:YES action:^{
        __strong typeof(ws) ss = ws; if (!ss) return;
        [ss toggleModifier:&ss->_optState lastTap:&ss->_lastOptTap];
    }];

    self.leftKey  = [self makeArrowKey:@"◀" code:kIPKKeyLeftArrow];
    self.upKey    = [self makeArrowKey:@"▲" code:kIPKKeyUpArrow];
    self.downKey  = [self makeArrowKey:@"▼" code:kIPKKeyDownArrow];
    self.rightKey = [self makeArrowKey:@"▶" code:kIPKKeyRightArrow];
}

- (IPKKeycapButton *)makeModifierKeyWithSymbol:(NSString *)sym title:(NSString *)title rightAligned:(BOOL)right action:(void (^)(void))action {
    IPKKeycapButton *b = [[IPKKeycapButton alloc] initWithModifierStyle:YES];
    b.secondaryLabel.text = sym;
    b.secondaryLabel.font = [UIFont systemFontOfSize:14.5 weight:UIFontWeightRegular];
    b.secondaryLabel.textAlignment = right ? NSTextAlignmentLeft : NSTextAlignmentRight;
    b.primaryLabel.text = title;
    b.primaryLabel.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightRegular];
    b.primaryLabel.textAlignment = right ? NSTextAlignmentRight : NSTextAlignmentLeft;
    b.onTap = action;
    [self addSubview:b];
    return b;
}

- (IPKKeycapButton *)makeArrowKey:(NSString *)glyph code:(CGKeyCode)code {
    __weak typeof(self) ws = self;
    IPKKeycapButton *b = [[IPKKeycapButton alloc] initWithModifierStyle:YES];
    b.primaryLabel.text = glyph;
    b.primaryLabel.font = [UIFont systemFontOfSize:12.0 weight:UIFontWeightMedium];
    b.primaryLabel.textAlignment = NSTextAlignmentCenter;
    b.autoRepeat = YES;
    b.onTap = ^{ [ws.delegate magicOverlayDidTapArrowKeyCode:code]; };
    [self addSubview:b];
    return b;
}

- (void)toggleModifier:(IPKModState *)state lastTap:(NSTimeInterval *)lastTap {
    NSTimeInterval now = CFAbsoluteTimeGetCurrent();
    if (*state == IPKModOff) {
        *state = IPKModSticky;
    } else if (*state == IPKModSticky && (now - *lastTap) < 0.45) {
        *state = IPKModLocked;
    } else {
        *state = IPKModOff;
    }
    *lastTap = now;
    [self syncModifierVisuals];
}

- (void)syncModifierVisuals {
    self.ctrlKey.modState     = self.ctrlState;
    self.optLeftKey.modState  = self.optState;
    self.optRightKey.modState = self.optState;
    self.cmdLeftKey.modState  = self.cmdState;
    self.cmdRightKey.modState = self.cmdState;
}

- (void)setCapsLocked:(BOOL)capsLocked {
    _capsLocked = capsLocked;
    self.capsKey.modState = capsLocked ? IPKModLocked : IPKModOff;
}

- (void)setLanguageBadge:(NSString *)languageBadge {
    _languageBadge = [languageBadge copy] ?: @"EN";
    self.globeKey.secondaryLabel.text = _languageBadge;
}

- (CGEventFlags)activeModifierFlags {
    CGEventFlags f = 0;
    if (self.ctrlState != IPKModOff) f |= kCGEventFlagMaskControl;
    if (self.optState  != IPKModOff) f |= kCGEventFlagMaskAlternate;
    if (self.cmdState  != IPKModOff) f |= kCGEventFlagMaskCommand;
    return f;
}

- (void)consumeOneShotModifiers {
    BOOL changed = NO;
    if (self.ctrlState == IPKModSticky) { self.ctrlState = IPKModOff; changed = YES; }
    if (self.optState  == IPKModSticky) { self.optState  = IPKModOff; changed = YES; }
    if (self.cmdState  == IPKModSticky) { self.cmdState  = IPKModOff; changed = YES; }
    if (changed) [self syncModifierVisuals];
}

- (void)clearAllModifiers {
    self.ctrlState = IPKModOff;
    self.optState  = IPKModOff;
    self.cmdState  = IPKModOff;
    [self syncModifierVisuals];
}

- (void)applyLiveRow1Slot:(CGRect)r1 row3Slot:(CGRect)r3 row5Band:(CGRect)r5 keyGap:(CGFloat)gap {
    self.liveRow1Slot = r1;
    self.liveRow3Slot = r3;
    self.liveRow5Band = r5;
    self.liveKeyGap = gap;
    self.hasLiveGeometry = (r1.size.width > 20 && r3.size.width > 40 && r5.size.width > 200);
    [self setNeedsLayout];
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGFloat W = self.bounds.size.width;
    CGFloat H = self.bounds.size.height;
    if (W < 100 || H < 100) return;

    CGFloat sx = W / 1366.0;
    CGFloat sy = H / 416.0;

    CGRect r1Slot = self.hasLiveGeometry ? self.liveRow1Slot : CGRectMake(9 * sx, 4 * sy, 86 * sx, 56 * sy);
    CGRect r3Slot = self.hasLiveGeometry ? self.liveRow3Slot : CGRectMake(9 * sx, 160 * sy, 152 * sx, 72 * sy);
    CGRect r5Band = self.hasLiveGeometry ? self.liveRow5Band : CGRectMake(9 * sx, 336 * sy, W - 18 * sx, 72 * sy);
    CGFloat gap   = self.hasLiveGeometry ? MAX(6.0, self.liveKeyGap) : 9.5 * sx;

    // 1. Row 1 left slot: balanced [esc] + [~ `] with clean internal gap
    CGFloat gap1   = MAX(4.0, floor(gap * 0.52));
    CGFloat escW   = floor((r1Slot.size.width - gap1) * 0.54);
    CGFloat tildeW = r1Slot.size.width - escW - gap1;
    self.escKey.frame = CGRectMake(r1Slot.origin.x, r1Slot.origin.y, escW, r1Slot.size.height);
    self.escKey.primaryLabel.frame = self.escKey.bounds;

    self.tildeKey.frame = CGRectMake(CGRectGetMaxX(self.escKey.frame) + gap1, r1Slot.origin.y, tildeW, r1Slot.size.height);
    self.tildeKey.secondaryLabel.frame = CGRectMake(0, r1Slot.size.height * 0.12, tildeW, r1Slot.size.height * 0.34);
    self.tildeKey.primaryLabel.frame   = CGRectMake(0, r1Slot.size.height * 0.46, tildeW, r1Slot.size.height * 0.46);

    // 2. Row 3 left slot: exact MJLX4 [caps lock] (• LED top-left + ⇪ icon bottom-left)
    self.capsKey.frame = r3Slot;
    CGFloat led = MAX(5.0, 5.5 * sx);
    self.capsKey.ledDot.frame = CGRectMake(12 * sx, 10 * sy, led, led);
    self.capsKey.ledDot.layer.cornerRadius = led * 0.5;
    self.capsKey.iconView.frame = CGRectMake(11 * sx, r3Slot.size.height - 30 * sy, 22 * sx, 22 * sy);

    // 3. Row 5 full width: exact MJLX4 Magic Keyboard bottom row
    CGFloat keyY = r5Band.origin.y;
    CGFloat keyH = r5Band.size.height;
    CGFloat rowW = r5Band.size.width;

    // Exact MJLX4 proportions matching Apple's physical keycap ratios
    CGFloat unit = (rowW - 9 * gap) / 14.80;
    CGFloat wGlobe  = floor(1.00 * unit);
    CGFloat wCtrl   = floor(1.08 * unit);
    CGFloat wOpt    = floor(1.08 * unit);
    CGFloat wCmd    = floor(1.36 * unit);
    CGFloat wArr    = floor(1.00 * unit);
    CGFloat wArrMid = floor(1.02 * unit);
    CGFloat fixedSum = wGlobe + wCtrl + wOpt + wCmd + wCmd + wOpt + wArr + wArrMid + wArr + 9 * gap;
    CGFloat wSpace  = MAX(120.0, rowW - fixedSum);

    CGFloat x = r5Band.origin.x;
    self.globeKey.frame = CGRectMake(x, keyY, wGlobe, keyH);
    self.globeKey.iconView.frame       = CGRectMake(10 * sx, keyH - 29 * sy, 21 * sx, 21 * sy);
    self.globeKey.secondaryLabel.frame = CGRectMake(wGlobe - 38 * sx, 7 * sy, 29 * sx, 17 * sy);
    x += wGlobe + gap;

    CGFloat insetX = 9.0 * sx;
    void (^layoutMod)(IPKKeycapButton *, CGFloat, CGFloat) = ^(IPKKeycapButton *b, CGFloat bx, CGFloat w) {
        b.frame = CGRectMake(bx, keyY, w, keyH);
        b.secondaryLabel.frame = CGRectMake(insetX, 6 * sy, w - 2 * insetX, 20 * sy);
        b.primaryLabel.frame   = CGRectMake(insetX, keyH - 24 * sy, w - 2 * insetX, 18 * sy);
    };

    layoutMod(self.ctrlKey, x, wCtrl);      x += wCtrl + gap;
    layoutMod(self.optLeftKey, x, wOpt);    x += wOpt  + gap;
    layoutMod(self.cmdLeftKey, x, wCmd);    x += wCmd  + gap;

    self.spaceKey.frame = CGRectMake(x, keyY, wSpace, keyH);
    x += wSpace + gap;

    layoutMod(self.cmdRightKey, x, wCmd);   x += wCmd  + gap;
    layoutMod(self.optRightKey, x, wOpt);   x += wOpt  + gap;

    // Inverted-T arrows (exact MJLX4: full-height Left/Right flanking stacked half-height Up/Down)
    self.leftKey.frame = CGRectMake(x, keyY, wArr, keyH);
    self.leftKey.primaryLabel.frame = self.leftKey.bounds;
    x += wArr + gap;

    CGFloat halfGap = MAX(3.5, 4.5 * sy);
    CGFloat halfH   = floor((keyH - halfGap) * 0.5);
    self.upKey.frame = CGRectMake(x, keyY, wArrMid, halfH);
    self.upKey.primaryLabel.frame = self.upKey.bounds;
    self.downKey.frame = CGRectMake(x, keyY + halfH + halfGap, wArrMid, keyH - halfH - halfGap);
    self.downKey.primaryLabel.frame = self.downKey.bounds;
    x += wArrMid + gap;

    self.rightKey.frame = CGRectMake(x, keyY, MAX(wArr, CGRectGetMaxX(r5Band) - x), keyH);
    self.rightKey.primaryLabel.frame = self.rightKey.bounds;
}

@end
