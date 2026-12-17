/*
 * agxa12_macos_glue.m - Scoped Objective-C compatibility category loaded ONLY by
 * transplanted iPadOS 27.3 (24C69) AGXMetalA12.bundle / AGXMetalA13.bundle via
 * LC_LOAD_DYLIB (@loader_path/../Frameworks/libagxa12_macos_glue.dylib).
 *
 * Adds the 5 macOS 27.3 (26C62) MTLDeviceSPI selectors present on AGXMetal13_3
 * that are absent from iPadOS 27.3 AGXA12FamilyDevice / AGXA13FamilyDevice
 * (verified via tools/check_metal_abi.py). Zero global DYLD_INSERT_LIBRARIES.
 */

#include <mach-o/dyld.h>
#include <objc/runtime.h>
#include <stdbool.h>
#include <stddef.h>

static bool agx_a12_ret_no(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return false;
}

static id agx_a12_ret_nil(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return nil;
}

static bool agx_a12_calc_tensor_no(id self, SEL _cmd, id desc, void *strides) {
    (void)self;
    (void)_cmd;
    (void)desc;
    (void)strides;
    return false;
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
}

static void agx_on_add_image(const struct mach_header *mh, intptr_t slide) {
    (void)mh;
    (void)slide;
    agx_patch_family_class("AGXA12FamilyDevice");
    agx_patch_family_class("AGXA13FamilyDevice");
}

__attribute__((constructor))
static void agxa12_macos_glue_init(void) {
    agx_patch_family_class("AGXA12FamilyDevice");
    agx_patch_family_class("AGXA13FamilyDevice");
    _dyld_register_func_for_add_image(agx_on_add_image);
}
