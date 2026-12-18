#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static void LogBacktrace(NSString *tag) {
    NSArray<NSString *> *symbols = [NSThread callStackSymbols];
    NSString *entry = [NSString stringWithFormat:@"\n=== %@ @ %@ ===\n%@\n",
                        tag, [NSDate date], [symbols componentsJoinedByString:@"\n"]];

    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *logPath = [paths.firstObject stringByAppendingPathComponent:@"hook_log.txt"];

    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:logPath];
    if (!fh) {
        [[NSFileManager defaultManager] createFileAtPath:logPath contents:nil attributes:nil];
        fh = [NSFileHandle fileHandleForWritingAtPath:logPath];
    }
    [fh seekToEndOfFile];
    [fh writeData:[entry dataUsingEncoding:NSUTF8StringEncoding]];
    [fh closeFile];

    NSLog(@"[HOOK] %@", entry);
}

@interface NSProcessInfo (Hook)
@end

@implementation NSProcessInfo (Hook)

- (NSOperatingSystemVersion)hooked_operatingSystemVersion {
    LogBacktrace(@"operatingSystemVersion");
    return [self hooked_operatingSystemVersion];
}

@end

__attribute__((constructor))
static void HookInit(void) {
    Class cls = [NSProcessInfo class];
    SEL orig = @selector(operatingSystemVersion);
    SEL swizzled = @selector(hooked_operatingSystemVersion);
    Method origM = class_getInstanceMethod(cls, orig);
    Method swizM = class_getInstanceMethod(cls, swizzled);
    method_exchangeImplementations(origM, swizM);

    LogBacktrace(@"HOOK_LOADED");
}
