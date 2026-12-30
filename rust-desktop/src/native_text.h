#pragma once
#import <Foundation/Foundation.h>
#include <string.h>

// Rust takes ownership of a NUL-terminated UTF-8 buffer. Never truncate at an
// embedded NUL or count UTF-16 code units as the transfer budget.
static inline char *radium_copy_utf8(NSString *text, NSUInteger limit) {
    if (!text || text.length > limit) return NULL;
    NSUInteger count = [text lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
    if (count > limit) return NULL;
    const char *bytes = text.UTF8String;
    return bytes && strlen(bytes) == count ? strdup(bytes) : NULL;
}
