#import <AppKit/AppKit.h>
#import "native_text.h"
#import <CoreImage/CoreImage.h>

// No network, clipboard or persistent cache. Return a PNG with integer modules
// and a quiet zone. Never silently shorten the payload to fit a symbol.
char *radium_qr(const uint8_t *bytes, size_t length) {
    @autoreleasepool {
        if (!bytes || !length || length > 2000) return NULL;
        NSData *data = [NSData dataWithBytes:bytes length:length];
        CIImage *im = [CIFilter filterWithName:@"CIQRCodeGenerator"
            withInputParameters:@{@"inputMessage": data, @"inputCorrectionLevel": @"M"}].outputImage;
        if (!im || im.extent.size.width < 21 || im.extent.size.width > 185 ||
            im.extent.size.width != im.extent.size.height) return NULL;
        int n = (int)im.extent.size.width;
        CIContext *ctx = [CIContext contextWithOptions:@{ kCIContextUseSoftwareRenderer: @YES }];
        if (!ctx) return NULL;
        NSMutableData *grid = [NSMutableData dataWithLength:n*n*4];
        CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
        [ctx render:im toBitmap:grid.mutableBytes rowBytes:n*4 bounds:im.extent
            format:kCIFormatRGBA8 colorSpace:space];
        CGColorSpaceRelease(space);
        int scale = MIN(16, 1500 / (n + 8)), w = (n + 8) * scale;
        NSBitmapImageRep *dst = [[NSBitmapImageRep alloc] initWithBitmapDataPlanes:NULL
            pixelsWide:w pixelsHigh:w bitsPerSample:8 samplesPerPixel:1 hasAlpha:NO isPlanar:NO
            colorSpaceName:NSDeviceWhiteColorSpace bytesPerRow:w bitsPerPixel:8];
        if (!dst.bitmapData) return NULL;
        memset(dst.bitmapData, 255, w*w);
        const uint8_t *src = grid.bytes;
        for (int y=0; y<n; y++) {
            uint8_t *row = dst.bitmapData + (y+4)*scale*w;
            for (int x=0; x<n; x++) {
                if (src[((n-1-y)*n+x)*4] < 128) memset(row+(x+4)*scale, 0, scale);
            }
            for (int k=1; k<scale; k++) memcpy(row+k*w, row, w);
        }
        NSData *png = [dst representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
        return png.length ? radium_copy_utf8([png base64EncodedStringWithOptions:0], 1 << 20) : NULL;
    }
}
