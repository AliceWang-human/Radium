#import <AppKit/AppKit.h>
extern char *radium_qr(const uint8_t *,size_t);
#import "../src/native_text.h"
int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc!=2) return 1;
        if (radium_copy_utf8(nil, 3) || radium_copy_utf8(@"中", 2) ||
            radium_copy_utf8(@"a\0b", 3)) return 4;
        char *test = radium_copy_utf8(@"中", 3);
        if (!test || strcmp(test, "中")) return 5;
        free(test);
        char *encoded = radium_qr((uint8_t *)argv[1],strlen(argv[1]));
        if (!encoded) return 2;
        NSData *file = [[NSData alloc] initWithBase64EncodedString:@(encoded) options:0];
        free(encoded);
        NSBitmapImageRep *image = [NSBitmapImageRep imageRepWithData:file];
        if (!image || image.samplesPerPixel != 1 || image.bitsPerSample != 8 ||
            image.pixelsWide != image.pixelsHigh) return 3;
        for (int y=0;y<image.pixelsHigh;y++)
            fwrite(image.bitmapData+y*image.bytesPerRow,1,image.pixelsWide,stdout);
    }
}
