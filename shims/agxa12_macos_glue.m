/*
 * agxa12_macos_glue.m - Scoped Objective-C compatibility category loaded ONLY by
 * transplanted iPadOS 27.3 (24C69) AGXMetalA12.bundle / AGXMetalA13.bundle via
 * LC_LOAD_DYLIB (@loader_path/../Frameworks/libagxa12_macos_glue.dylib).
 *
 * Bridges missing macOS 27.3 (26C62) MTLDeviceSPI selectors, blit encoder sync
 * no-ops, and framebuffer fetch capability.
 * Zero global DYLD_INSERT_LIBRARIES.
 */

#include <mach-o/dyld.h>
#include <objc/runtime.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static bool agx_a12_ret_no(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return false;
}

static bool agx_a12_ret_yes(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return true;
}

static id agx_a12_ret_nil(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return nil;
}

static uint64_t agx_a12_ret_u64_zero(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return 0;
}

static uint32_t agx_a12_ret_u32_one(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return 1;
}

static void agx_a12_sync_nop(id self, SEL _cmd, id res) {
    (void)self;
    (void)_cmd;
    (void)res;
}

static void agx_a12_sync_tex_nop(id self, SEL _cmd, id tex, uint64_t slice, uint64_t level) {
    (void)self;
    (void)_cmd;
    (void)tex;
    (void)slice;
    (void)level;
}

static bool agx_a12_calc_tensor_no(id self, SEL _cmd, id desc, void *strides) {
    (void)self;
    (void)_cmd;
    (void)desc;
    (void)strides;
    return false;
}

/* Note: Do NOT downgrade MTLStorageModePrivate -> Shared in allocBufferSubDataWithLength:
 * on modern IOGPU (A12Z / macOS 27.3): IOGPUMetalSuballocatorAllocate asserts on the storage
 * mode mismatch (causes RenderBox / ControlCenter SIGABRT). That downgrade is A8X/IOAccel only. */

static void agx_patch_blit_class(const char *name) {
    Class blit = objc_getClass(name);
    if (!blit) return;
    /* CoreImage calls synchronizeResource: on managed textures; unified memory needs no sync. */
    class_addMethod(blit, sel_registerName("synchronizeResource:"),
                    (IMP)agx_a12_sync_nop, "v24@0:8@16");
    class_addMethod(blit, sel_registerName("synchronizeTexture:slice:level:"),
                    (IMP)agx_a12_sync_tex_nop, "v40@0:8@16Q24Q32");
}

static void agx_patch_family_class(const char *name) {
    Class cls = objc_getClass(name);
    if (!cls) return;

    class_addMethod(cls, sel_registerName("isDepth24Stencil8PixelFormatSupported"),
                    (IMP)agx_a12_ret_no, "B16@0:8");
    class_addMethod(cls, sel_registerName("accelerationStructureBuilder"),
                    (IMP)agx_a12_ret_nil, "@16@0:8");
    class_addMethod(cls, sel_registerName("calculateTensorDataPlaneFieldsFromDescriptor:strides:"),
                    (IMP)agx_a12_calc_tensor_no, "B32@0:8@16^v24");
    class_addMethod(cls, sel_registerName("fake_name"),
                    (IMP)agx_a12_ret_nil, "@16@0:8");
    class_addMethod(cls, sel_registerName("fake_vendor"),
                    (IMP)agx_a12_ret_nil, "@16@0:8");

    /* Standard macOS MTLDevice metadata properties if not already answered by superclass */
    static const struct { const char *sel; IMP imp; const char *types; } meta[] = {
        { "isLowPower",  (IMP)agx_a12_ret_no,       "B16@0:8" },
        { "isHeadless",  (IMP)agx_a12_ret_no,       "B16@0:8" },
        { "isRemovable", (IMP)agx_a12_ret_no,       "B16@0:8" },
        { "location",    (IMP)agx_a12_ret_u64_zero, "Q16@0:8" },
        { "locationNumber", (IMP)agx_a12_ret_u64_zero, "Q16@0:8" },
        { "maxTransferRate", (IMP)agx_a12_ret_u64_zero, "Q16@0:8" },
        { "peerGroupID", (IMP)agx_a12_ret_u64_zero, "Q16@0:8" },
        { "peerIndex",   (IMP)agx_a12_ret_u64_zero, "I16@0:8" },
        { "peerCount",   (IMP)agx_a12_ret_u32_one,  "I16@0:8" },
    };
    for (size_t i = 0; i < sizeof(meta) / sizeof(meta[0]); i++) {
        SEL s = sel_registerName(meta[i].sel);
        if (!class_respondsToSelector(cls, s)) {
            class_addMethod(cls, s, meta[i].imp, meta[i].types);
        }
    }

    /*
     * _MTLDevice can return NO for isFramebufferReadSupported on iOS AGX classes,
     * forcing QuartzCore off fc_framebuffer_fetch onto fc_framebuffer_sample (which
     * reads stale/zero memory on the active render target and corrupts rounded corners
     * and backdrop masks). Apple A12/A13 natively supports framebuffer fetch.
     */
    class_replaceMethod(cls, sel_registerName("isFramebufferReadSupported"),
                        (IMP)agx_a12_ret_yes, "B16@0:8");
}

static void agx_apply_all(void) {
    agx_patch_blit_class("AGXA12FamilyBlitContext");
    agx_patch_blit_class("AGXA13FamilyBlitContext");
    agx_patch_family_class("AGXA12FamilyDevice");
    agx_patch_family_class("AGXA13FamilyDevice");
}

static void agx_on_add_image(const struct mach_header *mh, intptr_t slide) {
    (void)mh;
    (void)slide;
    agx_apply_all();
}

__attribute__((constructor))
static void agxa12_macos_glue_init(void) {
    agx_apply_all();
    _dyld_register_func_for_add_image(agx_on_add_image);
}
