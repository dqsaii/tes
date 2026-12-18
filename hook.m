#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <stdarg.h>
#include <fcntl.h>
#include <string.h>

static void WriteLog(NSString *entry) {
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

static void LogBacktrace(NSString *tag) {
    NSArray<NSString *> *symbols = [NSThread callStackSymbols];
    NSString *entry = [NSString stringWithFormat:@"\n=== %@ @ %@ ===\n%@\n",
                        tag, [NSDate date], [symbols componentsJoinedByString:@"\n"]];
    WriteLog(entry);
}

#pragma mark - Low-level file open interposing (catches ANY way of reading SystemVersion.plist)

#define DYLD_INTERPOSE(_replacement,_replacee) \
  __attribute__((used)) static struct{ const void* replacement; const void* replacee; } \
  _interpose_##_replacee __attribute__ ((section ("__DATA,__interpose"))) = \
  { (const void*)(unsigned long)&_replacement, (const void*)(unsigned long)&_replacee };

static int my_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode = (mode_t)va_arg(args, int);
        va_end(args);
    }
    if (path && strstr(path, "SystemVersion") != NULL) {
        LogBacktrace([NSString stringWithFormat:@"open(%s)", path]);
    }
    return open(path, flags, mode);
}
DYLD_INTERPOSE(my_open, open)

static int my_openat(int fd, const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode = (mode_t)va_arg(args, int);
        va_end(args);
    }
    if (path && strstr(path, "SystemVersion") != NULL) {
        LogBacktrace([NSString stringWithFormat:@"openat(%s)", path]);
    }
    return openat(fd, path, flags, mode);
}
DYLD_INTERPOSE(my_openat, openat)

#pragma mark - High-level ObjC swizzles (belt & suspenders)

@interface NSProcessInfo (Hook)
@end

@implementation NSProcessInfo (Hook)
- (NSOperatingSystemVersion)hooked_operatingSystemVersion {
    LogBacktrace(@"operatingSystemVersion");
    return [self hooked_operatingSystemVersion];
}
- (BOOL)hooked_isOperatingSystemAtLeastVersion:(NSOperatingSystemVersion)version {
    LogBacktrace([NSString stringWithFormat:@"isOperatingSystemAtLeastVersion %ld.%ld.%ld",
                  (long)version.majorVersion, (long)version.minorVersion, (long)version.patchVersion]);
    return [self hooked_isOperatingSystemAtLeastVersion:version];
}
@end

@interface NSDictionary (Hook)
@end

@implementation NSDictionary (Hook)
+ (NSDictionary *)hooked_dictionaryWithContentsOfFile:(NSString *)path {
    if (path && [path containsString:@"SystemVersion"]) {
        LogBacktrace([NSString stringWithFormat:@"dictionaryWithContentsOfFile: %@", path]);
    }
    return [self hooked_dictionaryWithContentsOfFile:path];
}
@end

static void Swizzle(Class cls, SEL orig, SEL swizzled) {
    Method origM = class_getInstanceMethod(cls, orig);
    Method swizM = class_getInstanceMethod(cls, swizzled);
    if (origM && swizM) {
        method_exchangeImplementations(origM, swizM);
    }
}

static void SwizzleClassMethod(Class cls, SEL orig, SEL swizzled) {
    Method origM = class_getClassMethod(cls, orig);
    Method swizM = class_getClassMethod(cls, swizzled);
    if (origM && swizM) {
        method_exchangeImplementations(origM, swizM);
    }
}

__attribute__((constructor))
static void HookInit(void) {
    Swizzle([NSProcessInfo class], @selector(operatingSystemVersion), @selector(hooked_operatingSystemVersion));
    Swizzle([NSProcessInfo class], @selector(isOperatingSystemAtLeastVersion:), @selector(hooked_isOperatingSystemAtLeastVersion:));
    SwizzleClassMethod(object_getClass([NSDictionary class]), @selector(dictionaryWithContentsOfFile:), @selector(hooked_dictionaryWithContentsOfFile:));

    LogBacktrace(@"HOOK_LOADED_V2");
}
