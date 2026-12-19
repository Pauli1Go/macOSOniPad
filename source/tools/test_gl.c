#include <stdio.h>
#include <OpenGL/OpenGL.h>
#include <OpenGL/gl.h>
int main(void) {
    CGLPixelFormatAttribute attrs[] = {
        kCGLPFAAllRenderers,
        kCGLPFAAccelerated,
        kCGLPFANoRecovery,
        0
    };
    CGLPixelFormatObj pix = NULL;
    GLint npix = 0;
    CGLError err = CGLChoosePixelFormat(attrs, &pix, &npix);
    printf("HW CGLChoosePixelFormat: err=%d (%s) npix=%d\n", err, CGLErrorString(err), npix);
    if (err == kCGLNoError && pix) {
        CGLContextObj ctx = NULL;
        err = CGLCreateContext(pix, NULL, &ctx);
        printf("CGLCreateContext: err=%d\n", err);
        if (err == kCGLNoError && ctx) {
            CGLSetCurrentContext(ctx);
            printf("GL_VENDOR:   %s\n", (const char *)glGetString(GL_VENDOR));
            printf("GL_RENDERER: %s\n", (const char *)glGetString(GL_RENDERER));
            printf("GL_VERSION:  %s\n", (const char *)glGetString(GL_VERSION));
            CGLDestroyContext(ctx);
        }
        CGLDestroyPixelFormat(pix);
    }
    CGLRendererInfoObj info = NULL;
    GLint nrend = 0;
    err = CGLQueryRendererInfo(0xFFFFFFFF, &info, &nrend);
    printf("CGLQueryRendererInfo: err=%d nrend=%d\n", err, nrend);
    for (GLint i = 0; i < nrend; i++) {
        GLint id=0, acc=0, on=0;
        CGLDescribeRenderer(info, i, kCGLRPRendererID, &id);
        CGLDescribeRenderer(info, i, kCGLRPAccelerated, &acc);
        CGLDescribeRenderer(info, i, kCGLRPOnline, &on);
        printf("  rend[%d]: id=0x%x accel=%d online=%d\n", i, id, acc, on);
    }
    if (info) CGLDestroyRendererInfo(info);
    return 0;
}
