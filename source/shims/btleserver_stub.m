/*
 * btleserver_stub.m — Minimal stubs for iOS-only private frameworks linked by
 * retagged iPadOS BTLEServer (BulletinBoard, MediaExperience, SignpostMetrics,
 * VisualVoicemail). Unused on macOS Apple Pencil 2 BLE HID/Force paths.
 */
#import <Foundation/Foundation.h>

NSString *const BBBulletinContentTypeCallOther = @"callOther";
NSString *const BBBulletinContentTypeIncomingCall = @"incomingCall";
NSString *const BBBulletinContentTypeMessagingDirect = @"msgDirect";
NSString *const BBBulletinContentTypeMessagingGroup = @"msgGroup";
NSString *const BBBulletinContentTypeMissedCall = @"missedCall";
NSString *const BBBulletinContentTypeVoicemail = @"voicemail";

NSString *const AVSystemController_EffectiveVolumeDidChangeNotification = @"avVolChange";
NSString *const AVSystemController_EffectiveVolumeNotificationParameter_Category = @"avVolCat";
NSString *const AVSystemController_ServerConnectionDiedNotification = @"avDied";
NSString *const AVSystemController_SubscribeToNotificationsAttribute = @"avSub";

NSString *const VMVoicemailVoicemailsChangedNotification = @"vmChanged";

@interface BBObserver : NSObject
@end
@implementation BBObserver
@end

@interface AVSystemController : NSObject
+ (id)sharedAVSystemController;
@end
@implementation AVSystemController
+ (id)sharedAVSystemController { return nil; }
@end

@interface SLGLog : NSObject
+ (id)sharedInstance;
@end
@implementation SLGLog
+ (id)sharedInstance { return nil; }
@end

@interface VMVoicemailManager : NSObject
@end
@implementation VMVoicemailManager
@end
