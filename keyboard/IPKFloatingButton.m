#import "IPKFloatingButton.h"
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <math.h>
#import <stdio.h>

static const CGFloat kButtonSize = 44.0;
static const CGFloat kEdgeMargin = 10.0;
static const CGFloat kDragThresh = 5.0;

static BOOL ret_NO(id self, SEL _cmd) { return NO; }
static BOOL ret_YES_1(id self, SEL _cmd, id a) { return YES; }

@interface IPKFloatingButtonController () {
    id _panel;
    id _buttonView;
    NSTimer *_idleTimer;
    BOOL _isDragging;
    CGPoint _dragStartMouse;
    CGPoint _dragStartOrigin;
    BOOL _movedBeyondThresh;
}
- (void)handleMouseDown:(id)nsEvent;
- (void)handleMouseDragged:(id)nsEvent;
- (void)handleMouseUp:(id)nsEvent;
- (void)handleRightMouseDown:(id)nsEvent;
- (void)drawIconInRect:(CGRect)dirtyRect;
@end

static IPKFloatingButtonController *g_btnCtrl = nil;

static void btn_mouseDown(id self, SEL _cmd, id ev)      { [g_btnCtrl handleMouseDown:ev]; }
static void btn_mouseDragged(id self, SEL _cmd, id ev)   { [g_btnCtrl handleMouseDragged:ev]; }
static void btn_mouseUp(id self, SEL _cmd, id ev)        { [g_btnCtrl handleMouseUp:ev]; }
static void btn_rightMouseDown(id self, SEL _cmd, id ev) { [g_btnCtrl handleRightMouseDown:ev]; }
static void btn_drawRect(id self, SEL _cmd, CGRect r)    { [g_btnCtrl drawIconInRect:r]; }

static Class get_or_register_button_panel_class(void) {
    Class existing = objc_getClass("IPKFloatingButtonPanel");
    if (existing) return existing;
    Class nsPanel = objc_getClass("NSPanel");
    Class sub = objc_allocateClassPair(nsPanel, "IPKFloatingButtonPanel", 0);
    class_addMethod(sub, sel_registerName("canBecomeKeyWindow"), (IMP)ret_NO, "B16@0:8");
    class_addMethod(sub, sel_registerName("canBecomeMainWindow"), (IMP)ret_NO, "B16@0:8");
    objc_registerClassPair(sub);
    return sub;
}

static Class get_or_register_button_view_class(void) {
    Class existing = objc_getClass("IPKFloatingButtonView");
    if (existing) return existing;
    Class nsView = objc_getClass("NSView");
    Class sub = objc_allocateClassPair(nsView, "IPKFloatingButtonView", 0);
    class_addMethod(sub, sel_registerName("acceptsFirstMouse:"), (IMP)ret_YES_1, "B24@0:8@16");
    class_addMethod(sub, sel_registerName("mouseDown:"), (IMP)btn_mouseDown, "v24@0:8@16");
    class_addMethod(sub, sel_registerName("mouseDragged:"), (IMP)btn_mouseDragged, "v24@0:8@16");
    class_addMethod(sub, sel_registerName("mouseUp:"), (IMP)btn_mouseUp, "v24@0:8@16");
    class_addMethod(sub, sel_registerName("rightMouseDown:"), (IMP)btn_rightMouseDown, "v24@0:8@16");
    class_addMethod(sub, sel_registerName("drawRect:"), (IMP)btn_drawRect, "v48@0:8{CGRect={CGPoint=dd}{CGSize=dd}}16");
    objc_registerClassPair(sub);
    return sub;
}

static CGRect main_screen_frame(void) {
    id scr = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("mainScreen"));
    return ((CGRect (*)(id, SEL))objc_msgSend)(scr, sel_registerName("frame"));
}

static CGRect screen_visible_frame_for_point(CGPoint appKitPt) {
    NSArray *screens = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("screens"));
    for (id scr in screens) {
        CGRect f = ((CGRect (*)(id, SEL))objc_msgSend)(scr, sel_registerName("frame"));
        if (CGRectContainsPoint(f, appKitPt)) {
            return ((CGRect (*)(id, SEL))objc_msgSend)(scr, sel_registerName("visibleFrame"));
        }
    }
    id mainScr = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSScreen"), sel_registerName("mainScreen"));
    return ((CGRect (*)(id, SEL))objc_msgSend)(mainScr, sel_registerName("visibleFrame"));
}

@implementation IPKFloatingButtonController

- (void)show {
    g_btnCtrl = self;
    if (_panel) {
        ((void (*)(id, SEL, id))objc_msgSend)(_panel, sel_registerName("orderFrontRegardless"), nil);
        return;
    }

    CGRect vf = screen_visible_frame_for_point(CGPointZero);
    CGRect initFrame = CGRectMake(
        CGRectGetMaxX(vf) - kButtonSize - kEdgeMargin,
        vf.origin.y + vf.size.height * 0.35,
        kButtonSize,
        kButtonSize
    );

    Class panelCls = get_or_register_button_panel_class();
    _panel = ((id (*)(id, SEL, CGRect, NSUInteger, NSUInteger, BOOL))objc_msgSend)(
        [panelCls alloc], sel_registerName("initWithContentRect:styleMask:backing:defer:"),
        initFrame, (1 << 7), 2, NO);
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(_panel, sel_registerName("setLevel:"), 102);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(_panel, sel_registerName("setFloatingPanel:"), YES);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(_panel, sel_registerName("setHidesOnDeactivate:"), NO);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(_panel, sel_registerName("setOpaque:"), NO);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(_panel, sel_registerName("setHasShadow:"), YES);
    id clearColor = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSColor"), sel_registerName("clearColor"));
    ((void (*)(id, SEL, id))objc_msgSend)(_panel, sel_registerName("setBackgroundColor:"), clearColor);
    ((void (*)(id, SEL, NSUInteger))objc_msgSend)(_panel, sel_registerName("setCollectionBehavior:"), (1 | 16 | 64 | 256));

    // Subtle circular dark frosted glass dot (no blue fill!)
    Class vfxCls = objc_getClass("NSVisualEffectView");
    id vfx = ((id (*)(id, SEL, CGRect))objc_msgSend)([vfxCls alloc], sel_registerName("initWithFrame:"),
                                                     CGRectMake(0, 0, kButtonSize, kButtonSize));
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(vfx, sel_registerName("setMaterial:"), 13 /* HUDWindow */);
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(vfx, sel_registerName("setBlendingMode:"), 0 /* BehindWindow */);
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(vfx, sel_registerName("setState:"), 1 /* Active */);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(vfx, sel_registerName("setWantsLayer:"), YES);
    CALayer *vfxLayer = ((id (*)(id, SEL))objc_msgSend)(vfx, sel_registerName("layer"));
    vfxLayer.cornerRadius = kButtonSize * 0.5;
    vfxLayer.masksToBounds = YES;
    vfxLayer.borderWidth = 0.85;
    CGColorRef borderCol = CGColorCreateGenericRGB(1.0, 1.0, 1.0, 0.24);
    vfxLayer.borderColor = borderCol;
    CGColorRelease(borderCol);

    Class viewCls = get_or_register_button_view_class();
    _buttonView = ((id (*)(id, SEL, CGRect))objc_msgSend)([viewCls alloc], sel_registerName("initWithFrame:"),
                                                          CGRectMake(0, 0, kButtonSize, kButtonSize));
    ((void (*)(id, SEL, id))objc_msgSend)(vfx, sel_registerName("addSubview:"), _buttonView);
    ((void (*)(id, SEL, id))objc_msgSend)(_panel, sel_registerName("setContentView:"), vfx);
    ((void (*)(id, SEL, id))objc_msgSend)(_panel, sel_registerName("orderFrontRegardless"), nil);

    [self bumpActiveAlpha];
    fprintf(stderr, "[IPKFloatingButton] Shown circular dot (%.0fx%.0f) @ (%.0f, %.0f)\n",
            kButtonSize, kButtonSize, initFrame.origin.x, initFrame.origin.y);
}

- (void)setKeyboardVisible:(BOOL)keyboardVisible {
    _keyboardVisible = keyboardVisible;
    if (_buttonView) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(_buttonView, sel_registerName("setNeedsDisplay:"), YES);
    }
    [self bumpActiveAlpha];
}

- (void)bumpActiveAlpha {
    [_idleTimer invalidate];
    if (_panel) {
        ((void (*)(id, SEL, CGFloat))objc_msgSend)(_panel, sel_registerName("setAlphaValue:"), 0.86);
    }
    __weak typeof(self) weakSelf = self;
    _idleTimer = [NSTimer scheduledTimerWithTimeInterval:2.6 repeats:NO block:^(NSTimer * _Nonnull timer) {
        IPKFloatingButtonController *strong = weakSelf;
        if (!strong || !strong->_panel || strong->_isDragging) return;
        CGFloat idleAlpha = strong->_keyboardVisible ? 0.62 : 0.38;
        id animator = ((id (*)(id, SEL))objc_msgSend)(strong->_panel, sel_registerName("animator"));
        ((void (*)(id, SEL, CGFloat))objc_msgSend)(animator, sel_registerName("setAlphaValue:"), idleAlpha);
    }];
}

- (BOOL)containsCGPoint:(CGPoint)cgPoint {
    if (!_panel) return NO;
    CGRect sf = main_screen_frame();
    CGPoint akPt = CGPointMake(cgPoint.x, sf.size.height - cgPoint.y);
    CGRect pf = ((CGRect (*)(id, SEL))objc_msgSend)(_panel, sel_registerName("frame"));
    return CGRectContainsPoint(CGRectInset(pf, -4, -4), akPt);
}

- (void)drawIconInRect:(CGRect)dirtyRect {
    id curCtx = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("NSGraphicsContext"), sel_registerName("currentContext"));
    CGContextRef ctx = ((CGContextRef (*)(id, SEL))objc_msgSend)(curCtx, sel_registerName("CGContext"));
    if (!ctx) return;

    CGContextSaveGState(ctx);
    CGContextSetAllowsAntialiasing(ctx, true);

    // Subtle neutral inner circle (no blue fill!)
    CGRect ring = CGRectInset(CGRectMake(0, 0, kButtonSize, kButtonSize), 4.0, 4.0);
    CGContextSetRGBFillColor(ctx, 1.0, 1.0, 1.0, _keyboardVisible ? 0.16 : 0.08);
    CGContextSetRGBStrokeColor(ctx, 1.0, 1.0, 1.0, _keyboardVisible ? 0.55 : 0.28);
    CGContextSetLineWidth(ctx, 1.0);
    CGContextAddEllipseInRect(ctx, ring);
    CGContextDrawPath(ctx, kCGPathFillStroke);

    // Crisp minimal vector keyboard glyph centered inside the 44x44 circle
    CGRect kbBody = CGRectMake(11.0, 14.5, 22.0, 15.0);
    CGPathRef kbPath = CGPathCreateWithRoundedRect(kbBody, 2.8, 2.8, NULL);
    CGContextSetRGBStrokeColor(ctx, 1.0, 1.0, 1.0, 0.92);
    CGContextSetLineWidth(ctx, 1.35);
    CGContextAddPath(ctx, kbPath);
    CGContextStrokePath(ctx);
    CGPathRelease(kbPath);

    CGContextSetRGBFillColor(ctx, 1.0, 1.0, 1.0, 0.92);
    for (int col = 0; col < 5; col++) {
        CGContextFillRect(ctx, CGRectMake(13.6 + col * 3.55, 24.4, 2.2, 2.1));
        CGContextFillRect(ctx, CGRectMake(13.6 + col * 3.55, 20.9, 2.2, 2.1));
    }
    CGContextFillRect(ctx, CGRectMake(16.2, 17.2, 11.6, 2.0));

    CGContextRestoreGState(ctx);
}

static CGPoint current_mouse_location_appkit(void) {
    return ((CGPoint (*)(id, SEL))objc_msgSend)(objc_getClass("NSEvent"), sel_registerName("mouseLocation"));
}

- (void)handleMouseDown:(id)nsEvent {
    [self bumpActiveAlpha];
    _isDragging = YES;
    _movedBeyondThresh = NO;
    _dragStartMouse = current_mouse_location_appkit();
    CGRect pf = ((CGRect (*)(id, SEL))objc_msgSend)(_panel, sel_registerName("frame"));
    _dragStartOrigin = pf.origin;
}

- (void)handleMouseDragged:(id)nsEvent {
    if (!_isDragging) return;
    CGPoint cur = current_mouse_location_appkit();
    CGFloat dx = cur.x - _dragStartMouse.x;
    CGFloat dy = cur.y - _dragStartMouse.y;
    if (hypot(dx, dy) > kDragThresh) _movedBeyondThresh = YES;
    if (_movedBeyondThresh) {
        CGPoint newOrigin = CGPointMake(_dragStartOrigin.x + dx, _dragStartOrigin.y + dy);
        ((void (*)(id, SEL, CGPoint))objc_msgSend)(_panel, sel_registerName("setFrameOrigin:"), newOrigin);
    }
}

- (void)handleMouseUp:(id)nsEvent {
    if (!_isDragging) return;
    _isDragging = NO;
    if (!_movedBeyondThresh) {
        [self.delegate floatingButtonDidTapToggle:self];
    } else {
        [self snapToNearestEdge];
    }
    [self bumpActiveAlpha];
}

- (void)snapToNearestEdge {
    CGRect pf = ((CGRect (*)(id, SEL))objc_msgSend)(_panel, sel_registerName("frame"));
    CGPoint center = CGPointMake(CGRectGetMidX(pf), CGRectGetMidY(pf));
    CGRect vf = screen_visible_frame_for_point(center);

    CGFloat minX = vf.origin.x + kEdgeMargin;
    CGFloat maxX = CGRectGetMaxX(vf) - kButtonSize - kEdgeMargin;
    CGFloat minY = vf.origin.y + kEdgeMargin;
    CGFloat maxY = CGRectGetMaxY(vf) - kButtonSize - kEdgeMargin;

    CGFloat clampedX = fmin(fmax(pf.origin.x, minX), maxX);
    CGFloat clampedY = fmin(fmax(pf.origin.y, minY), maxY);

    CGFloat dLeft   = fabs(clampedX - minX);
    CGFloat dRight  = fabs(maxX - clampedX);
    CGFloat dBottom = fabs(clampedY - minY);
    CGFloat dTop    = fabs(maxY - clampedY);

    CGPoint target = CGPointMake(clampedX, clampedY);
    CGFloat minDist = fmin(fmin(dLeft, dRight), fmin(dBottom, dTop));
    if (minDist == dLeft)        target.x = minX;
    else if (minDist == dRight)  target.x = maxX;
    else if (minDist == dBottom) target.y = minY;
    else                         target.y = maxY;

    CGRect targetFrame = CGRectMake(target.x, target.y, kButtonSize, kButtonSize);
    Class ctxCls = objc_getClass("NSAnimationContext");
    ((void (*)(id, SEL))objc_msgSend)(ctxCls, sel_registerName("beginGrouping"));
    id curCtx = ((id (*)(id, SEL))objc_msgSend)(ctxCls, sel_registerName("currentContext"));
    ((void (*)(id, SEL, double))objc_msgSend)(curCtx, sel_registerName("setDuration:"), 0.24);
    id animator = ((id (*)(id, SEL))objc_msgSend)(_panel, sel_registerName("animator"));
    ((void (*)(id, SEL, CGRect, BOOL))objc_msgSend)(animator, sel_registerName("setFrame:display:"), targetFrame, YES);
    ((void (*)(id, SEL))objc_msgSend)(ctxCls, sel_registerName("endGrouping"));
}

// Context menu actions
- (void)menuToggleKeyboard:(id)sender { [self.delegate floatingButtonDidTapToggle:self]; }
- (void)menuOpenEmoji:(id)sender      { [self.delegate floatingButtonDidTapEmoji:self]; }
- (void)menuSelectLang:(id)sender {
    NSString *sid = ((id (*)(id, SEL))objc_msgSend)(sender, sel_registerName("representedObject"));
    if (sid.length) [self.delegate floatingButtonDidSelectInputSourceID:sid];
}
- (void)menuModeMouse:(id)sender      { [self.delegate floatingButtonDidSelectTriggerMode:IPKTriggerModeMouseAndTouch]; }
- (void)menuModeTouch:(id)sender      { [self.delegate floatingButtonDidSelectTriggerMode:IPKTriggerModeTouchOnly]; }
- (void)menuLayoutMagic:(id)sender    { [self.delegate floatingButtonDidSelectLayoutStyle:IPKLayoutStyleMagicMJLX4]; }
- (void)menuLayoutPro5:(id)sender     { [self.delegate floatingButtonDidSelectLayoutStyle:IPKLayoutStyleiPadPro5Row]; }
- (void)menuLayout4Row:(id)sender     { [self.delegate floatingButtonDidSelectLayoutStyle:IPKLayoutStyleiPad4Row]; }
- (void)menuRetSmart:(id)sender       { [self.delegate floatingButtonDidSelectReturnDismissMode:IPKReturnDismissSmart]; }
- (void)menuRetAlways:(id)sender      { [self.delegate floatingButtonDidSelectReturnDismissMode:IPKReturnDismissAlways]; }
- (void)menuRetNever:(id)sender       { [self.delegate floatingButtonDidSelectReturnDismissMode:IPKReturnDismissNever]; }
- (void)menuWidthCentered:(id)sender  { [self.delegate floatingButtonDidSelectFullWidth:NO]; }
- (void)menuWidthFull:(id)sender      { [self.delegate floatingButtonDidSelectFullWidth:YES]; }
- (void)menuQuit:(id)sender           { [self.delegate floatingButtonDidRequestQuit]; }

static id make_menu_item(NSString *title, SEL action, id target, BOOL checked, id repObj) {
    Class miCls = objc_getClass("NSMenuItem");
    id item = ((id (*)(id, SEL, id, SEL, id))objc_msgSend)(
        [miCls alloc], sel_registerName("initWithTitle:action:keyEquivalent:"), title, action, @"");
    ((void (*)(id, SEL, id))objc_msgSend)(item, sel_registerName("setTarget:"), target);
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(item, sel_registerName("setState:"), checked ? 1 : 0);
    if (repObj) ((void (*)(id, SEL, id))objc_msgSend)(item, sel_registerName("setRepresentedObject:"), repObj);
    return item;
}

- (void)handleRightMouseDown:(id)nsEvent {
    [self bumpActiveAlpha];
    Class menuCls = objc_getClass("NSMenu");
    Class miCls   = objc_getClass("NSMenuItem");
    id menu = ((id (*)(id, SEL, id))objc_msgSend)([menuCls alloc], sel_registerName("initWithTitle:"), @"iPadKeyboard");

    IPKTriggerMode mode = [self.delegate currentTriggerMode];
    IPKLayoutStyle style = [self.delegate currentLayoutStyle];
    IPKReturnDismissMode retMode = [self.delegate currentReturnDismissMode];
    BOOL fullW = [self.delegate currentFullWidth];

    void (^add)(id) = ^(id it) { ((void (*)(id, SEL, id))objc_msgSend)(menu, sel_registerName("addItem:"), it); };
    id (^sep)(void) = ^{ return ((id (*)(id, SEL))objc_msgSend)(miCls, sel_registerName("separatorItem")); };

    add(make_menu_item(_keyboardVisible ? @"Hide Keyboard" : @"Show Keyboard", @selector(menuToggleKeyboard:), self, NO, nil));
    add(make_menu_item(@"Emoji Picker 😀", @selector(menuOpenEmoji:), self, NO, nil));
    add(sep());

    // Configured macOS input languages (live from HIToolbox TIS!)
    NSArray<IPKInputSource *> *sources = [[IPKInputSources shared] enabledSources];
    IPKInputSource *curSrc = [[IPKInputSources shared] currentSource];
    for (IPKInputSource *src in sources) {
        NSString *lbl = [NSString stringWithFormat:@"Language: %@ (%@)", src.localizedName, src.shortBadge];
        add(make_menu_item(lbl, @selector(menuSelectLang:), self, [src.sourceID isEqualToString:curSrc.sourceID], src.sourceID));
    }
    add(sep());

    add(make_menu_item(@"Layout: Magic Keyboard (MJLX4)", @selector(menuLayoutMagic:), self, style == IPKLayoutStyleMagicMJLX4, nil));
    add(make_menu_item(@"Layout: iPad Pro 5-Row", @selector(menuLayoutPro5:), self, style == IPKLayoutStyleiPadPro5Row, nil));
    add(make_menu_item(@"Layout: iPad 4-Row", @selector(menuLayout4Row:), self, style == IPKLayoutStyleiPad4Row, nil));
    add(sep());

    add(make_menu_item(@"Return Dismisses: Single-Line Fields (Smart)", @selector(menuRetSmart:), self, retMode == IPKReturnDismissSmart, nil));
    add(make_menu_item(@"Return Dismisses: Always", @selector(menuRetAlways:), self, retMode == IPKReturnDismissAlways, nil));
    add(make_menu_item(@"Return Dismisses: Never", @selector(menuRetNever:), self, retMode == IPKReturnDismissNever, nil));
    add(sep());

    add(make_menu_item(@"Auto-Show: Mouse + Touch (Mac Test)", @selector(menuModeMouse:), self, mode == IPKTriggerModeMouseAndTouch, nil));
    add(make_menu_item(@"Auto-Show: Touch Only (iPad Mode)", @selector(menuModeTouch:), self, mode == IPKTriggerModeTouchOnly, nil));
    add(sep());

    add(make_menu_item(@"Size: Tablet Centered", @selector(menuWidthCentered:), self, !fullW, nil));
    add(make_menu_item(@"Size: Full Screen Width", @selector(menuWidthFull:), self, fullW, nil));
    add(sep());

    add(make_menu_item(@"Quit iPadKeyboard", @selector(menuQuit:), self, NO, nil));

    ((void (*)(id, SEL, id, id, id))objc_msgSend)(
        menuCls, sel_registerName("popUpContextMenu:withEvent:forView:"), menu, nsEvent, _buttonView);
}

@end
