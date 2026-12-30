#import <AppKit/AppKit.h>
#import "native_text.h"
#import <ServiceManagement/ServiceManagement.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

#ifdef BARIUM_NETWORK
#import <CoreServices/CoreServices.h>

// An NSDockTile view covers the running app only. Refresh this installation's
// system registration as well, including a same-version reinstall at a new inode.
void radium_refresh_installed_icon(void) {
    NSBundle *bundle = NSBundle.mainBundle;
    NSURL *url = bundle.bundleURL;
    if (![url.path isEqualToString:@"/Applications/Radium.app"]) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSDictionary *attrs = [NSFileManager.defaultManager attributesOfItemAtPath:url.path error:NULL];
        NSString *build = [bundle objectForInfoDictionaryKey:@"CFBundleVersion"];
        NSString *name = [bundle objectForInfoDictionaryKey:@"CFBundleIconFile"];
        if (!attrs || !build.length || !name.length) return;
        NSArray *stamp = @[build, name, @(attrs.fileSystemNumber), @(attrs.fileSystemFileNumber)];
        NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
        NSString *key = @"RadiumRegisteredAppIcon";
        if ([[defaults arrayForKey:key] isEqualToArray:stamp]) return;
        if (LSRegisterURL((__bridge CFURLRef)url, true) != noErr) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            [NSWorkspace.sharedWorkspace noteFileSystemChanged:url.path];
            [defaults setObject:stamp forKey:key];
        });
    });
}

// Paint both states from this bundle. After an in-place upgrade the Dock
// may keep the old square artwork even though Finder shows the new ICNS.
@interface RadiumDockTile : NSView
@property (nonatomic, strong) NSImage *artwork;
@property (nonatomic) BOOL connected;
@end

@implementation RadiumDockTile
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    NSRect bounds = self.bounds;
    [self.artwork drawInRect:bounds fromRect:NSZeroRect
                  operation:NSCompositingOperationCopy fraction:1];
    if (!self.connected) return;
    CGFloat side = MIN(NSWidth(bounds), NSHeight(bounds));
    CGFloat diameter = side * 0.235;
    NSRect ring = NSMakeRect(NSMaxX(bounds) - side * 0.292, NSMinY(bounds) + side * 0.057,
                             diameter, diameter);
    [NSGraphicsContext saveGraphicsState];
    NSShadow *shadow = [NSShadow new];
    shadow.shadowColor = [NSColor colorWithWhite:0 alpha:0.32];
    shadow.shadowBlurRadius = side * 0.035;
    shadow.shadowOffset = NSMakeSize(0, -side * 0.012);
    [shadow set];
    [NSColor.whiteColor setFill];
    [[NSBezierPath bezierPathWithOvalInRect:ring] fill];
    [NSGraphicsContext restoreGraphicsState];
    [[NSColor colorWithSRGBRed:0.07 green:0.77 blue:0.32 alpha:1] setFill];
    [[NSBezierPath bezierPathWithOvalInRect:NSInsetRect(ring, side * 0.026, side * 0.026)] fill];
}
@end

// Initial setup and subsequent core transitions share the main queue.
void radium_dock_connected(bool connected) {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSDockTile *tile = NSApp.dockTile;
        RadiumDockTile *view = (RadiumDockTile *)tile.contentView;
        if (![view isKindOfClass:RadiumDockTile.class]) {
            NSBundle *bundle = NSBundle.mainBundle;
            NSString *name = [bundle objectForInfoDictionaryKey:@"CFBundleIconFile"];
            NSURL *url = name.length ? [bundle URLForResource:name withExtension:nil] : nil;
            NSImage *icon = url ? [[NSImage alloc] initWithContentsOfURL:url] : nil;
            if (icon.isValid) NSApp.applicationIconImage = icon;
            view = [[RadiumDockTile alloc] initWithFrame:(NSRect){NSZeroPoint, tile.size}];
            view.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
            view.artwork = icon.isValid ? icon : NSApp.applicationIconImage;
            tile.contentView = view;
        }
        view.connected = connected;
        [tile display];
    });
}

// Hand the tile back to AppKit only after shutdown succeeds. In particular,
// never leave the last connected rendering as our final application icon.
void radium_restore_dock_icon(void) {
    if (!NSThread.isMainThread) return;
    NSDockTile *tile = NSApp.dockTile;
    if (![tile.contentView isKindOfClass:RadiumDockTile.class]) return;
    tile.contentView = nil;
    NSApp.applicationIconImage = nil;
    [tile display];
}

bool confirm_update(const char *version) {
    @autoreleasepool {
        NSAlert *dialog = [NSAlert new];
        NSString *locale = NSLocale.preferredLanguages.firstObject.lowercaseString;
        BOOL zh = [locale hasPrefix:@"zh"];
        BOOL trad = [locale hasPrefix:@"zh-hant"] || [locale hasPrefix:@"zh-tw"] || [locale hasPrefix:@"zh-hk"];
        NSString *format = trad ? @"更新至 Radium %s 並重新啟動？" :
            zh ? @"更新到 Radium %s 并重启？" : @"Update to Radium %s and restart?";
        dialog.messageText = [NSString stringWithFormat:format, version];
        dialog.informativeText = trad ?
          @"請先儲存未完成的操作。驗證通過後，Radium 會自動中斷所有代理連線並復原系統網路設定。網路未復原時不會安裝。新版啟動失敗時會嘗試還原舊版。" :
          zh ? @"请先保存未完成的操作。校验通过后，Radium 会自动断开所有代理连接并恢复系统网络设置。网络未恢复时不会安装。新版启动失败时会尝试还原旧版。" :
          @"Save your work first. After verification, Radium will close all proxy connections and restore network settings before installing. If startup fails, it will try to restore the previous version.";
        [dialog addButtonWithTitle:zh ? @"取消" : @"Cancel"];
        [dialog addButtonWithTitle:trad ? @"更新並重新啟動" : zh ? @"更新并重启" : @"Update and Restart"];
        return [dialog runModal] == NSAlertSecondButtonReturn;
    }
}
#endif

// Only called on the application thread. A null return means cancel/no data.
// Rust frees successful results with libc::free after copying them.
char *lab_choose(int action) {
    @autoreleasepool {
        NSSavePanel *panel;
        if (action == 4 || action == 5) {
            panel = [NSSavePanel savePanel];
            panel.nameFieldStringValue = action == 4 ? @"radium-qr.png" : @"radium-links.txt";
            panel.allowedContentTypes = action == 4 ? @[UTTypePNG] : @[UTTypePlainText];
            panel.canCreateDirectories = YES;
        } else if (action == 0) {
            panel = [NSSavePanel savePanel];
#ifdef BARIUM_NETWORK
            panel.nameFieldStringValue = @"radium-backup.json";
#else
            panel.nameFieldStringValue = @"barium-backup.json";
#endif
            panel.canCreateDirectories = YES;
        } else {
            NSOpenPanel *open = [NSOpenPanel openPanel];
            open.allowsMultipleSelection = NO;
            open.canChooseDirectories = action == 3;
            open.canChooseFiles = action != 3;
            open.resolvesAliases = NO;
            panel = open;
        }
        if (action <= 1) panel.allowedContentTypes = @[UTTypeJSON];
        if ([panel runModal] != NSModalResponseOK || !panel.URL.fileURL) return NULL;
        return radium_copy_utf8(panel.URL.path, PATH_MAX);
    }
}

#ifdef BARIUM_NETWORK
static NSString *const RadiumMCPSecret = @"io.github.radium.mcp-secret";
static NSInteger privateRevision = -1;

void radium_clear_private_pasteboard(void) {
    if (privateRevision < 0) return;
    NSPasteboard *board = NSPasteboard.generalPasteboard;
    if (board.changeCount == privateRevision) [board clearContents];
    privateRevision = -1;
}
#endif

// Called on AppKit's main queue. Do not pass the pasteboard or the source
// NSImage to another thread. The destination has its own bounded pixel buffer.
static NSBitmapImageRep *clipboardBitmap(void) {
    @autoreleasepool {
        NSPasteboard *board = NSPasteboard.generalPasteboard;
#ifdef BARIUM_NETWORK
        if ([board.types containsObject:RadiumMCPSecret]) return nil;
#endif
        NSImage *src = [[NSImage alloc] initWithPasteboard:board];
        if (!src || src.size.width <= 0 || src.size.height <= 0) return NULL;
        CGFloat scale = MIN(1, 1800.0 / MAX(src.size.width, src.size.height));
        NSRect rect = NSMakeRect(0, 0, MAX(1, round(src.size.width * scale)), MAX(1, round(src.size.height * scale)));
        NSBitmapImageRep *dst = [[NSBitmapImageRep alloc] initWithBitmapDataPlanes:NULL
            pixelsWide:rect.size.width pixelsHigh:rect.size.height bitsPerSample:8 samplesPerPixel:4
            hasAlpha:YES isPlanar:NO colorSpaceName:NSDeviceRGBColorSpace bytesPerRow:0 bitsPerPixel:0];
        if (!dst) return NULL;
        NSGraphicsContext *context = [NSGraphicsContext graphicsContextWithBitmapImageRep:dst];
        if (!context) return NULL;
        [NSGraphicsContext saveGraphicsState];
        NSGraphicsContext.currentContext = context;
        [src drawInRect:rect];
        [NSGraphicsContext restoreGraphicsState];
        return dst;
    }
}

char *lab_clipboard(int image) {
    @autoreleasepool {
        if (!image) {
            NSPasteboard *board = NSPasteboard.generalPasteboard;
#ifdef BARIUM_NETWORK
            if ([board.types containsObject:RadiumMCPSecret]) return NULL;
#endif
            return radium_copy_utf8([board stringForType:NSPasteboardTypeString], 8 << 20);
        }
        // Encoding and conversion to a data URL run on the native worker.
        __block NSBitmapImageRep *dst;
        dispatch_sync(dispatch_get_main_queue(), ^{ dst = clipboardBitmap(); });
        if (!dst) return NULL;
        NSData *png = [dst representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
        if (!png) return NULL;
        NSString *encoded = [png base64EncodedStringWithOptions:0];
        return encoded ? radium_copy_utf8([@"data:image/png;base64," stringByAppendingString:encoded], 24 << 20) : NULL;
    }
}

// A read (-1) never registers the application. An existing registration may
// still need the user's approval, including after a revocation in Settings.
int lab_login(int desired) {
    @autoreleasepool {
        SMAppService *service = SMAppService.mainAppService;
        if (!service) return -1;
        SMAppServiceStatus current = service.status;
        NSError *error = nil;
        // A missing service is not proof of either approval or registration.
        // Only an explicit Enable action can request a fresh registration.
        if (desired == 1 && (current == SMAppServiceStatusNotRegistered ||
                             current == SMAppServiceStatusNotFound)) {
            [service registerAndReturnError:&error];
        } else if (desired == 0 && (current == SMAppServiceStatusEnabled ||
                                   current == SMAppServiceStatusRequiresApproval)) {
            [service unregisterAndReturnError:nil];
        }
        // The OS is authoritative. A failed operation can leave the service
        // enabled or awaiting approval, so the renderer must see this state.
        SMAppServiceStatus result = service.status;
        if (result != SMAppServiceStatusEnabled && result != SMAppServiceStatusRequiresApproval &&
            error && error.code == kSMErrorInvalidSignature) return -2;
        switch (result) {
        case SMAppServiceStatusNotRegistered: return 0;
        case SMAppServiceStatusEnabled: return 1;
        case SMAppServiceStatusRequiresApproval: return 2;
        case SMAppServiceStatusNotFound: return 3;
        default: return -1;
        }
    }
}

int lab_action(int action, const char *value) {
    @autoreleasepool {
        NSString *text = [NSString stringWithUTF8String:value];
        switch (action) {
        case 0:
            [NSPasteboard.generalPasteboard clearContents];
            return [NSPasteboard.generalPasteboard setString:text forType:NSPasteboardTypeString];
        case 1:
            return [NSWorkspace.sharedWorkspace openURL:[NSURL fileURLWithPath:text isDirectory:YES]];
        case 2: {
            NSURL *url = [NSURL URLWithString:text];
            if (!url.host.length || ![@[@"http", @"https"] containsObject:url.scheme.lowercaseString]) return 0;
            return [NSWorkspace.sharedWorkspace openURL:url];
        }
#ifdef BARIUM_NETWORK
        case 3: // MCP credential
        case 4: { // Sensitive exports remain pasteable into Radium.
            NSPasteboard *board = NSPasteboard.generalPasteboard;
            [board prepareForNewContentsWithOptions:NSPasteboardContentsCurrentHostOnly];
            if ((action == 3 && ![board setData:[NSData data] forType:RadiumMCPSecret]) ||
                ![board setData:[NSData data] forType:@"org.nspasteboard.ConcealedType"]) return 0;
            if (![board setString:text forType:NSPasteboardTypeString]) return 0;
            NSInteger revision = board.changeCount;
            privateRevision = revision;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 60 * NSEC_PER_SEC),
                           dispatch_get_main_queue(), ^{
                if (privateRevision == revision) radium_clear_private_pasteboard();
            });
            return 1;
        }
#endif
        default: return 0;
        }
    }
}

#ifdef BARIUM_NETWORK
void radium_install_location_notice(void) {
    @autoreleasepool {
        NSString *locale = NSLocale.preferredLanguages.firstObject.lowercaseString;
        BOOL zh = [locale hasPrefix:@"zh"];
        BOOL trad = [locale hasPrefix:@"zh-hant"] || [locale hasPrefix:@"zh-tw"] || [locale hasPrefix:@"zh-hk"];
        NSAlert *alert = [NSAlert new];
        alert.messageText = trad ? @"請先安裝 Radium" : zh ? @"请先安装 Radium" : @"Install Radium first";
        alert.informativeText = trad ?
            @"請將 Radium 拖到系統的「應用程式」資料夾，再從 /Applications/Radium.app 開啟。" : zh ?
            @"请将 Radium 拖到系统的“应用程序”文件夹，再从 /Applications/Radium.app 打开。" :
            @"Drag Radium to the system Applications folder, then open /Applications/Radium.app.";
        [alert addButtonWithTitle:zh ? @"退出" : @"Quit"];
        [NSApp activateIgnoringOtherApps:YES];
        [alert runModal];
    }
}

static NSDictionary *networkMessages(void) {
    NSURL *file = [NSBundle.mainBundle URLForResource:@"network-notice" withExtension:@"json"];
    NSData *data = file ? [NSData dataWithContentsOfURL:file] : nil;
    NSDictionary *all = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    if (![all isKindOfClass:NSDictionary.class]) return nil;
    NSString *lang = NSLocale.preferredLanguages.firstObject.lowercaseString;
    BOOL trad = [lang hasPrefix:@"zh-hant"] || [lang hasPrefix:@"zh-tw"] || [lang hasPrefix:@"zh-hk"];
    NSDictionary *text = all[trad ? @"tw" : [lang hasPrefix:@"zh"] ? @"zh" : @"en"];
    return [text isKindOfClass:NSDictionary.class] ? text : nil;
}

bool network_notice(void) {
    @autoreleasepool {
        NSDictionary *text = networkMessages();
        if (![text[@"paragraphs"] isKindOfClass:NSArray.class] || ![text[@"paragraphs"] count]) return false;
        NSAlert *ask = [NSAlert new];
        ask.messageText = [@"Radium · " stringByAppendingString:text[@"title"]];
        ask.informativeText = [text[@"paragraphs"] componentsJoinedByString:@"\n\n"];
        [ask addButtonWithTitle:text[@"exit"]];
        [ask addButtonWithTitle:text[@"agree"]];
        [NSApp activateIgnoringOtherApps:YES];
        return ask.runModal == NSAlertSecondButtonReturn;
    }
}
void network_exit_failed(void) {
    @autoreleasepool {
        NSAlert *alert = [NSAlert new];
        NSDictionary *text = networkMessages();
        alert.messageText = text[@"exitFailed"] ?: @"Network recovery is not confirmed";
        alert.informativeText = text[@"exitHint"] ?: @"Disconnect in Radium and try quitting again.";
        [alert runModal];
    }
}
void network_observe_power(void (*notify)(bool)) {
    NSNotificationCenter *events = NSWorkspace.sharedWorkspace.notificationCenter;
    [events addObserverForName:NSWorkspaceWillSleepNotification object:nil queue:nil usingBlock:^(NSNotification *note){(void)note; notify(false);}];
    [events addObserverForName:NSWorkspaceDidWakeNotification object:nil queue:nil usingBlock:^(NSNotification *note){(void)note; notify(true);}];
}
#endif

#ifdef BARIUM_NETWORK
// Visibility is independent of keyboard focus. Opening another application
// must not discard the main window. AppKit posts these on its main thread.
void observe_idle(void (*notify)(int)) {
    NSNotificationCenter *events = NSNotificationCenter.defaultCenter;
    [events addObserverForName:NSWindowDidMiniaturizeNotification object:nil queue:nil usingBlock:^(NSNotification *note){
        if ([note.object isKindOfClass:NSWindow.class] && ![note.object isKindOfClass:NSPanel.class]) notify(1);
    }];
    [events addObserverForName:NSWindowDidDeminiaturizeNotification object:nil queue:nil usingBlock:^(NSNotification *note){
        if ([note.object isKindOfClass:NSWindow.class] && ![note.object isKindOfClass:NSPanel.class]) notify(0);
    }];
    [events addObserverForName:NSApplicationDidHideNotification object:nil queue:nil usingBlock:^(NSNotification *note){(void)note; notify(1);}];
    [events addObserverForName:NSApplicationDidUnhideNotification object:nil queue:nil usingBlock:^(NSNotification *note){(void)note; notify(0);}];
    [events addObserverForName:NSMenuDidBeginTrackingNotification object:nil queue:nil usingBlock:^(NSNotification *note){(void)note; notify(2);}];
    [events addObserverForName:NSMenuDidEndTrackingNotification object:nil queue:nil usingBlock:^(NSNotification *note){(void)note; notify(3);}];
}
#endif

#ifdef BARIUM_NETWORK
#import <objc/runtime.h>
// Tauri's macOS delegate implements applicationWillTerminate: but the pinned
// version has no should-terminate handler. AppKit quit does not deliver the
// cancellable Tauri ExitRequested event. Add the optional delegate method to
// our own process only. Never replace an existing implementation.
static uint8_t (*beginNetworkQuit)(void);
static NSApplicationTerminateReply radiumShouldTerminate(id delegate, SEL command, NSApplication *sender) {
    (void)delegate; (void)command; (void)sender;
    switch (beginNetworkQuit ? beginNetworkQuit() : 0) {
        case 1: return NSTerminateNow;
        case 2: return NSTerminateLater;
        default: return NSTerminateCancel;
    }
}
bool network_quit_handler(uint8_t (*begin)(void)) {
    id delegate = NSApp.delegate;
    SEL selector = @selector(applicationShouldTerminate:);
    if (!delegate || ![delegate respondsToSelector:@selector(applicationWillTerminate:)] ||
        [delegate respondsToSelector:selector]) return false;
    struct objc_method_description method =
        protocol_getMethodDescription(@protocol(NSApplicationDelegate),selector,NO,YES);
    if (!method.types) return false;
    beginNetworkQuit = begin;
    return class_addMethod(object_getClass(delegate),selector,(IMP)radiumShouldTerminate,method.types);
}
void network_quit_reply(bool success) {
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSApp replyToApplicationShouldTerminate:success];
        if (!success) network_exit_failed();
    });
}
#endif
