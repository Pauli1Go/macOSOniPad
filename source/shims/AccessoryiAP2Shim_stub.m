// Minimal stub for iPadOS AccessoryiAP2Shim.framework, providing only
// the ACCiAP2ShimAccessory and ACCiAP2ShimServer interfaces referenced by the
// transplanted OOBBTPairing-iOS.feature CoreAccessories plugin without pulling
// in iOS-only BackBoardServices / SpringBoardServices.
#import <Foundation/Foundation.h>

@interface ACCiAP2ShimAccessory : NSObject
@property (nonatomic, copy) NSString *accessoryUID;
@property (nonatomic, copy) NSString *keyTag;
@property (nonatomic, copy) NSString *name;
@property (nonatomic, copy) NSString *model;
@property (nonatomic, copy) NSString *manufacturer;
@property (nonatomic, copy) NSString *serialNumber;
@property (nonatomic, copy) NSString *firmwareVersion;
@property (nonatomic, copy) NSString *hardwareVersion;
@property (nonatomic, assign) uint32_t connectionID;
@property (nonatomic, assign) BOOL dontPublish;
@property (nonatomic, strong) id context;
@property (nonatomic, assign) uint32_t features;
@end

@implementation ACCiAP2ShimAccessory
- (instancetype)initWithUID:(NSString *)uid keyTag:(NSString *)keyTag features:(uint32_t)features {
    self = [super init];
    if (self) {
        _accessoryUID = [uid copy];
        _keyTag = [keyTag copy];
        _features = features;
    }
    return self;
}
- (NSNumber *)connectionIDObj { return @(_connectionID); }
- (void)addFeature:(uint32_t)f { _features |= f; }
@end

@interface ACCiAP2ShimServer : NSObject
@property (nonatomic, assign) BOOL isRunning;
@property (nonatomic, strong) NSMutableDictionary<NSString *, ACCiAP2ShimAccessory *> *accessories;
@property (nonatomic, strong) NSMutableSet *delegates;
@end

@implementation ACCiAP2ShimServer
+ (instancetype)sharedInstance {
    static ACCiAP2ShimServer *s = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ s = [[self alloc] init]; });
    return s;
}
+ (instancetype)sharedServer { return [self sharedInstance]; }
+ (void)resetServerState { [[self sharedInstance] resetServerState]; }
+ (void)resetServerStateForProcess:(int)pid { (void)pid; }
+ (NSMethodSignature *)methodSignatureForSelector:(SEL)aSelector {
    NSMethodSignature *sig = [super methodSignatureForSelector:aSelector];
    if (!sig) {
        NSLog(@"AccessoryiAP2Shim_stub: unhandled class selector +%@", NSStringFromSelector(aSelector));
        sig = [NSMethodSignature signatureWithObjCTypes:"@@:@"];
    }
    return sig;
}
+ (void)forwardInvocation:(NSInvocation *)anInvocation { (void)anInvocation; }
- (NSMethodSignature *)methodSignatureForSelector:(SEL)aSelector {
    NSMethodSignature *sig = [super methodSignatureForSelector:aSelector];
    if (!sig) {
        NSLog(@"AccessoryiAP2Shim_stub: unhandled instance selector -%@", NSStringFromSelector(aSelector));
        sig = [NSMethodSignature signatureWithObjCTypes:"@@:@"];
    }
    return sig;
}
- (void)forwardInvocation:(NSInvocation *)anInvocation { (void)anInvocation; }
- (instancetype)init {
    self = [super init];
    if (self) {
        _accessories = [NSMutableDictionary dictionary];
        _delegates = [NSMutableSet set];
    }
    return self;
}
- (void)startServer { _isRunning = YES; }
- (void)stopServer { _isRunning = NO; }
- (void)resetServerState {
    @synchronized (self) { [_accessories removeAllObjects]; }
}
- (void)addDelegate:(id)d {
    if (!d) return;
    @synchronized (self) { [_delegates addObject:d]; }
}
- (void)removeDelegate:(id)d {
    if (!d) return;
    @synchronized (self) { [_delegates removeObject:d]; }
}
- (void)addAccessory:(ACCiAP2ShimAccessory *)a {
    if (!a.accessoryUID) return;
    @synchronized (self) { _accessories[a.accessoryUID] = a; }
}
- (void)removeAccessory:(ACCiAP2ShimAccessory *)a {
    if (!a.accessoryUID) return;
    @synchronized (self) { [_accessories removeObjectForKey:a.accessoryUID]; }
}
- (ACCiAP2ShimAccessory *)findAccessoryForAccessoryUID:(NSString *)uid andKeyTag:(NSString *)keyTag {
    (void)keyTag;
    if (!uid) return nil;
    @synchronized (self) { return _accessories[uid]; }
}
@end
