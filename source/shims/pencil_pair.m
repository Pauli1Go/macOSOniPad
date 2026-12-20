// Apple Pencil 2 OOB BLE pairing bridge (AccessoryBLEPairing + CoreBluetooth)
#import <Foundation/Foundation.h>
#import <CoreBluetooth/CoreBluetooth.h>
#import <IOKit/IOKitLib.h>
#include <dlfcn.h>
#include <objc/runtime.h>
#include <objc/message.h>

static void *g_ioacc = NULL;

static void enable_awc(void) {
    if (!g_ioacc) g_ioacc = dlopen("/usr/lib/libIOAccessoryManager.dylib", RTLD_LAZY);
    if (!g_ioacc) { NSLog(@"[pencil_pair] dlopen libIOAccessoryManager failed"); return; }
    typedef io_service_t (*get_svc_fn)(int);
    typedef IOReturn (*allow_fn)(io_connect_t, uint32_t);
    typedef IOReturn (*pwr_fn)(io_connect_t, uint32_t);
    get_svc_fn get_svc = (get_svc_fn)dlsym(g_ioacc, "IOAccessoryManagerGetServiceWithPrimaryPort");
    allow_fn fn_allow = (allow_fn)dlsym(g_ioacc, "IOAccessoryManagerAllowFeatures");
    pwr_fn fn_pwr = (pwr_fn)dlsym(g_ioacc, "IOAccessoryManagerConfigurePower");
    if (!get_svc || !fn_allow || !fn_pwr) return;
    io_service_t svc = get_svc(257);
    if (!svc) return;
    io_connect_t conn = IO_OBJECT_NULL;
    if (IOServiceOpen(svc, mach_task_self(), 0, &conn) == KERN_SUCCESS) {
        IOReturn r1 = fn_allow(conn, 0xF0000u);
        IOReturn r2 = fn_pwr(conn, 3u);
        NSLog(@"[pencil_pair] awc_enable: allow=0x%x power=0x%x", r1, r2);
        IOServiceClose(conn);
    }
    IOObjectRelease(svc);
}

static NSString *hex_str(NSData *d) {
    if (!d) return @"(nil)";
    const uint8_t *b = d.bytes;
    NSMutableString *s = [NSMutableString stringWithCapacity:d.length * 3];
    for (NSUInteger i = 0; i < d.length; i++) {
        [s appendFormat:@"%02X%s", b[i], (i + 1 < d.length) ? ":" : ""];
    }
    return s;
}

static NSString * __nullable sym_nsstring(const char *name) {
    void **p = (void **)dlsym(RTLD_DEFAULT, name);
    return p ? (__bridge NSString *)(*p) : nil;
}

static NSData *get_local_bt_mac(NSString *overrideMac) {
    if (overrideMac) {
        NSArray *parts = [overrideMac componentsSeparatedByString:@":"];
        if (parts.count == 6) {
            uint8_t buf[6];
            for (int i = 0; i < 6; i++) buf[i] = (uint8_t)strtoul([parts[i] UTF8String], NULL, 16);
            return [NSData dataWithBytes:buf length:6];
        }
    }
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleConvergedIPCRTIDevice"));
    if (svc) {
        CFTypeRef ref = IORegistryEntrySearchCFProperty(svc, kIOServicePlane, CFSTR("local-mac-address"), kCFAllocatorDefault, kIORegistryIterateRecursively | kIORegistryIterateParents);
        IOObjectRelease(svc);
        if (ref && CFGetTypeID(ref) == CFDataGetTypeID() && CFDataGetLength(ref) == 6) {
            return (__bridge_transfer NSData *)ref;
        }
        if (ref) CFRelease(ref);
    }
    // Fallback to device-tree /arm-io/.../bluetooth
    io_registry_entry_t entry = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/arm-io/apcie/pci-bridge1/wlan");
    (void)entry;
    return nil;
}

@protocol ACCBLEPairingProviderProtocol <NSObject>
- (void)blePairing:(id)provider accessoryAttached:(NSString *)acc blePairingUUID:(NSData *)uuid accInfoDict:(NSDictionary *)info supportedPairTypes:(NSData *)types;
- (void)blePairing:(id)provider accessoryDetached:(NSString *)acc blePairingUUID:(NSData *)uuid;
- (void)blePairingStateUpdate:(id)provider validMask:(uint32_t)mask btRadioOn:(BOOL)radio pairingState:(int)state pairingModeOn:(BOOL)mode accessory:(NSString *)acc blePairingUUID:(NSData *)uuid;
- (void)blePairingInfoUpdate:(id)provider pairType:(int)type pairInfoList:(NSArray *)list accessory:(NSString *)acc blePairingUUID:(NSData *)uuid;
- (void)blePairingDataUpdate:(id)provider pairType:(int)type pairData:(NSData *)data accessory:(NSString *)acc blePairingUUID:(NSData *)uuid;
@end

@interface PencilPairer : NSObject <ACCBLEPairingProviderProtocol, CBCentralManagerDelegate, CBPeripheralDelegate>
@property (nonatomic, strong) CBCentralManager *central;
@property (nonatomic, strong) id provider;
@property (nonatomic, strong) NSData *localMac;
@property (nonatomic, strong) NSString *accUID;
@property (nonatomic, strong) NSData *bleUUID;
@property (nonatomic, strong) NSData *pencilMac;
@property (nonatomic, strong) NSData *oobData;
@property (nonatomic, strong) CBPeripheral *target;
@property (nonatomic, assign) BOOL updatesStarted;
@property (nonatomic, assign) BOOL pairingStarted;
@property (nonatomic, assign) BOOL scanning;
@property (nonatomic, assign) BOOL paired;
@property (nonatomic, assign) BOOL daemonMode;
@property (nonatomic, strong) NSMutableSet *seenPeripherals;
@end

@implementation PencilPairer

- (instancetype)initWithLocalMac:(NSData *)mac {
    if (!(self = [super init])) return nil;
    _localMac = mac;
    _seenPeripherals = [NSMutableSet set];
    NSMutableDictionary *opts = [NSMutableDictionary dictionary];
    NSString *privKey = sym_nsstring("CBManagerIsPrivilegedDaemonKey");
    if (privKey) opts[privKey] = @YES;
    NSLog(@"[pencil_pair] init CBCentralManager opts=%@ localMac=%@", opts, hex_str(mac));
    _central = [[CBCentralManager alloc] initWithDelegate:self queue:dispatch_get_main_queue() options:opts];
    SEL spaSel = NSSelectorFromString(@"sharedPairingAgent");
    if ([_central respondsToSelector:spaSel]) {
        id agent = ((id (*)(id, SEL))objc_msgSend)(_central, spaSel);
        NSLog(@"[pencil_pair] sharedPairingAgent=%@", agent);
        [agent performSelector:NSSelectorFromString(@"setDelegate:") withObject:self];
    }

    void *h = dlopen("/System/Library/PrivateFrameworks/AccessoryBLEPairing.framework/AccessoryBLEPairing", RTLD_NOW);
    if (!h) {
        NSLog(@"[pencil_pair] dlopen AccessoryBLEPairing FAILED: %s", dlerror());
        return self;
    }
    Class cls = NSClassFromString(@"ACCBLEPairingProvider");
    NSLog(@"[pencil_pair] ACCBLEPairingProvider=%@", cls);
    _provider = ((id (*)(id, SEL, id))objc_msgSend)([cls alloc], NSSelectorFromString(@"initWithDelegate:"), self);
    NSLog(@"[pencil_pair] provider=%@", _provider);
    return self;
}

- (void)maybeStartUpdates {
    if (_updatesStarted || !_accUID || !_bleUUID) return;
    if (_central.state != CBManagerStatePoweredOn) {
        NSLog(@"[pencil_pair] waiting for BT poweredOn (state=%ld)", (long)_central.state);
        return;
    }
    _updatesStarted = YES;
    NSLog(@"[pencil_pair] starting BLE updates for acc=%@ uuid=%@", _accUID, hex_str(_bleUUID));
    ((void (*)(id, SEL, id, id, int, BOOL, BOOL))objc_msgSend)(
        _provider,
        NSSelectorFromString(@"startBLEUpdates:blePairingUUID:pairType:bRadioUpdatesOn:bPairInfoUpdatesOn:"),
        _accUID, _bleUUID, 1, YES, YES);
    if (_localMac) {
        NSLog(@"[pencil_pair] sending local BT MAC %@", hex_str(_localMac));
        ((void (*)(id, SEL, id, id, int, id))objc_msgSend)(
            _provider,
            NSSelectorFromString(@"deviceUpdatePairingInfo:blePairingUUID:pairType:pairInfo:"),
            _accUID, _bleUUID, 1, _localMac);
    }
}

- (void)maybeConnectAndPair {
    if (_paired || _pairingStarted || !_target || !_oobData) return;
    _pairingStarted = YES;
    id agent = ((id (*)(id, SEL))objc_msgSend)(_central, NSSelectorFromString(@"sharedPairingAgent"));
    BOOL already = NO;
    if ([agent respondsToSelector:NSSelectorFromString(@"isPeerPaired:")]) {
        already = ((BOOL (*)(id, SEL, id))objc_msgSend)(agent, NSSelectorFromString(@"isPeerPaired:"), _target);
    }
    NSLog(@"[pencil_pair] maybeConnectAndPair target=%@ state=%ld alreadyPaired=%d oobLen=%lu",
          _target, (long)_target.state, already, (unsigned long)_oobData.length);
    if ([agent respondsToSelector:NSSelectorFromString(@"setOOBPairingEnabled:forPeer:")]) {
        ((void (*)(id, SEL, BOOL, id))objc_msgSend)(agent, NSSelectorFromString(@"setOOBPairingEnabled:forPeer:"), YES, _target);
        NSLog(@"[pencil_pair] setOOBPairingEnabled:YES forPeer:%@", _target.identifier.UUIDString);
    }
    if (_target.state != CBPeripheralStateConnected) {
        NSLog(@"[pencil_pair] connecting to %@", _target.identifier.UUIDString);
        [_central connectPeripheral:_target options:nil];
    } else {
        NSLog(@"[pencil_pair] calling pairPeer:%@", _target.identifier.UUIDString);
        ((void (*)(id, SEL, id))objc_msgSend)(agent, NSSelectorFromString(@"pairPeer:"), _target);
    }
}

- (void)startScanIfNeeded {
    if (_scanning || _central.state != CBManagerStatePoweredOn) return;
    _scanning = YES;
    NSMutableDictionary *opts = [NSMutableDictionary dictionary];
    opts[CBCentralManagerScanOptionAllowDuplicatesKey] = @YES;
    NSString *kAct = sym_nsstring("CBCentralManagerScanOptionActive");
    NSString *kPriv = sym_nsstring("CBManagerIsPrivilegedDaemonKey");
    NSString *kInt = sym_nsstring("CBCentralManagerScanOptionScanInterval");
    NSString *kWin = sym_nsstring("CBCentralManagerScanOptionScanWindow");
    if (kAct) opts[kAct] = @YES;
    if (kPriv) opts[kPriv] = @YES;
    if (kInt) opts[kInt] = @40;
    if (kWin) opts[kWin] = @30;
    NSLog(@"[pencil_pair] scanForPeripheralsWithServices:nil options:%@", opts);
    [_central scanForPeripheralsWithServices:nil options:opts];
}

- (void)centralManagerDidUpdateState:(CBCentralManager *)central {
    NSLog(@"[pencil_pair] central state=%ld", (long)central.state);
    if (central.state == CBManagerStatePoweredOn) {
        [self maybeStartUpdates];
    }
}

- (void)blePairing:(id)provider accessoryAttached:(NSString *)acc blePairingUUID:(NSData *)uuid accInfoDict:(NSDictionary *)info supportedPairTypes:(NSData *)types {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSLog(@"[pencil_pair] ATTACHED acc=%@ uuid=%@ types=%@", acc, hex_str(uuid), hex_str(types));
        [self cleanup];
        self.accUID = acc;
        self.bleUUID = uuid;
        self.paired = NO;
        self.updatesStarted = NO;
        self.pairingStarted = NO;
        self.oobData = nil;
        self.pencilMac = nil;
        self.target = nil;
        [self maybeStartUpdates];
    });
}

- (void)blePairing:(id)provider accessoryDetached:(NSString *)acc blePairingUUID:(NSData *)uuid {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSLog(@"[pencil_pair] DETACHED acc=%@ uuid=%@", acc, hex_str(uuid));
        [self cleanup];
        self.paired = NO;
        self.pairingStarted = NO;
        self.target = nil;
        self.oobData = nil;
        self.pencilMac = nil;
    });
}

- (void)blePairingStateUpdate:(id)provider validMask:(uint32_t)mask btRadioOn:(BOOL)radio pairingState:(int)state pairingModeOn:(BOOL)mode accessory:(NSString *)acc blePairingUUID:(NSData *)uuid {
    NSLog(@"[pencil_pair] STATE mask=0x%x radio=%d state=%d mode=%d acc=%@", mask, radio, state, mode, acc);
}

- (void)blePairingInfoUpdate:(id)provider pairType:(int)type pairInfoList:(NSArray *)list accessory:(NSString *)acc blePairingUUID:(NSData *)uuid {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSLog(@"[pencil_pair] INFO type=%d count=%lu", type, (unsigned long)list.count);
        for (id item in list) {
            if ([item isKindOfClass:[NSData class]]) {
                NSData *d = item;
                NSLog(@"[pencil_pair]   item data (%lu): %@", (unsigned long)d.length, hex_str(d));
                if (d.length == 6 && !self.pencilMac) {
                    self.pencilMac = d;
                    [self startScanIfNeeded];
                }
            }
        }
    });
}

- (void)blePairingDataUpdate:(id)provider pairType:(int)type pairData:(NSData *)data accessory:(NSString *)acc blePairingUUID:(NSData *)uuid {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSLog(@"[pencil_pair] DATA type=%d len=%lu hex=%@", type, (unsigned long)data.length, hex_str(data));
        self.oobData = data;
        [self maybeConnectAndPair];
    });
}

- (void)centralManager:(CBCentralManager *)central didDiscoverPeripheral:(CBPeripheral *)peripheral advertisementData:(NSDictionary<NSString *,id> *)adv RSSI:(NSNumber *)RSSI {
    if (self.target) return;
    NSData *addr = adv[@"kCBAdvDataDeviceAddress"];
    if (self.pencilMac && [addr isKindOfClass:[NSData class]] && [addr isEqualToData:self.pencilMac]) {
        NSLog(@"[pencil_pair] MATCHED PENCIL %@ addr=%@ rssi=%@ adv=%@", peripheral.identifier.UUIDString, hex_str(addr), RSSI, adv);
        self.target = peripheral;
        [self maybeConnectAndPair];
    }
}

- (void)centralManager:(CBCentralManager *)central didConnectPeripheral:(CBPeripheral *)peripheral {
    NSLog(@"[pencil_pair] CONNECTED %@", peripheral);
    id agent = ((id (*)(id, SEL))objc_msgSend)(_central, NSSelectorFromString(@"sharedPairingAgent"));
    NSLog(@"[pencil_pair] calling pairPeer:%@", peripheral.identifier.UUIDString);
    ((void (*)(id, SEL, id))objc_msgSend)(agent, NSSelectorFromString(@"pairPeer:"), peripheral);
}

- (void)centralManager:(CBCentralManager *)central didFailToConnectPeripheral:(CBPeripheral *)peripheral error:(NSError *)error {
    NSLog(@"[pencil_pair] FAIL_CONNECT %@ err=%@", peripheral, error);
}

- (void)centralManager:(CBCentralManager *)central didDisconnectPeripheral:(CBPeripheral *)peripheral error:(NSError *)error {
    NSLog(@"[pencil_pair] DISCONNECT %@ err=%@", peripheral, error);
}

- (void)pairingAgent:(id)agent peerDidRequestPairing:(id)peer type:(NSInteger)type passkey:(NSNumber *)passkey {
    NSLog(@"[pencil_pair] PAIR_REQUEST peer=%@ type=%ld passkey=%@ oobLen=%lu",
          peer, (long)type, passkey, (unsigned long)_oobData.length);
    NSString *oobKey = sym_nsstring("CBPairingAgentPairingDataOOBTKKey");
    NSData *payload = _oobData;
    if (_oobData.length == 32) {
        const uint8_t *b = _oobData.bytes;
        uint8_t buf[34];
        buf[0] = 'r';
        memcpy(buf + 1, b, 16);
        buf[17] = 'c';
        memcpy(buf + 18, b + 16, 16);
        payload = [NSData dataWithBytes:buf length:34];
    }
    NSDictionary *dict = (oobKey && payload) ? @{ oobKey: payload } : @{};
    NSLog(@"[pencil_pair] respondToPairingRequest type=%ld accept=YES key=%@ len=%lu", (long)type, oobKey, (unsigned long)payload.length);
    ((void (*)(id, SEL, id, NSInteger, BOOL, id))objc_msgSend)(
        agent,
        NSSelectorFromString(@"respondToPairingRequest:type:accept:data:"),
        peer, type, YES, dict);
}

- (void)pairingAgent:(id)agent peerDidCompletePairing:(id)peer {
    NSLog(@"[pencil_pair] *** PAIR_COMPLETE peer=%@ ***", peer);
    _paired = YES;
    if ([agent respondsToSelector:NSSelectorFromString(@"setOOBPairingEnabled:forPeer:")]) {
        ((void (*)(id, SEL, BOOL, id))objc_msgSend)(agent, NSSelectorFromString(@"setOOBPairingEnabled:forPeer:"), NO, peer);
    }
    if (_scanning) { [_central stopScan]; _scanning = NO; }
    if (_provider && _accUID && _bleUUID) {
        ((void (*)(id, SEL, id, id))objc_msgSend)(_provider, NSSelectorFromString(@"stopBLEUpdates:blePairingUUID:"), _accUID, _bleUUID);
        _updatesStarted = NO;
    }
    if (!_daemonMode) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            exit(0);
        });
    }
}

- (void)cleanup {
    if (_scanning) { [_central stopScan]; _scanning = NO; }
    if (_provider && _accUID && _bleUUID && _updatesStarted) {
        ((void (*)(id, SEL, id, id))objc_msgSend)(_provider, NSSelectorFromString(@"stopBLEUpdates:blePairingUUID:"), _accUID, _bleUUID);
        _updatesStarted = NO;
    }
}

- (void)pairingAgent:(id)agent peerDidFailToCompletePairing:(id)peer error:(NSError *)error {
    NSLog(@"[pencil_pair] PAIR_FAIL peer=%@ err=%@", peer, error);
    _pairingStarted = NO;
}

- (void)pairingAgent:(id)agent peerDidUnpair:(id)peer {
    NSLog(@"[pencil_pair] PAIR_UNPAIR peer=%@", peer);
    _paired = NO;
    _pairingStarted = NO;
}

@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSString *overrideMac = nil;
        BOOL doAwc = NO;
        BOOL daemonMode = NO;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--mac") == 0 && i + 1 < argc) overrideMac = @(argv[++i]);
            if (strcmp(argv[i], "--enable-awc") == 0) doAwc = YES;
            if (strcmp(argv[i], "--daemon") == 0) daemonMode = YES;
        }
        NSData *mac = get_local_bt_mac(overrideMac);
        PencilPairer *p = [[PencilPairer alloc] initWithLocalMac:mac];
        p.daemonMode = daemonMode;
        if (doAwc) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                enable_awc();
            });
        }
        if (!daemonMode) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(25 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                NSLog(@"[pencil_pair] timeout exiting");
                [p cleanup];
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(200 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
                    exit(0);
                });
            });
        }
        [[NSRunLoop mainRunLoop] run];
    }
    return 0;
}
