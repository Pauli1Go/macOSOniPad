# Build minimal arm64e macOS 27.3 helper binaries (ZERO global DYLD_INSERT_LIBRARIES!)
#   - libagxa12_macos_glue.dylib: scoped LC_LOAD_DYLIB inside AGXMetalA12.bundle only
#   - apfs_boot_util:             single-volume APFS bring-up stub
#   - absentd:                    stub for absent hardware daemons (mobileactivationd, cryptexd)
CC       := clang
ARCH     := -arch arm64e
MINVER   := -mmacosx-version-min=15.0
CFLAGS   := $(ARCH) $(MINVER) -O2 -Wall -Wextra
IOS_SDK  := $(shell xcrun --sdk iphoneos --show-sdk-path 2>/dev/null)
IOS_CC   := xcrun --sdk iphoneos clang
OUTDIR   := ../out/shims
TOOLSDIR := ../out/tools

.PHONY: all clean

all: $(OUTDIR)/libagxa12_macos_glue.dylib $(OUTDIR)/apfs_boot_util $(OUTDIR)/absentd $(OUTDIR)/set_default_audio $(OUTDIR)/mt_probe $(OUTDIR)/ipad_ramdiskd $(TOOLSDIR)/da_block_mount

$(OUTDIR) $(TOOLSDIR):
	mkdir -p $@

$(OUTDIR)/libagxa12_macos_glue.dylib: agxa12_macos_glue.m agxa12_libcpp_glue.cpp | $(OUTDIR)
	clang++ $(CFLAGS) -dynamiclib -fobjc-arc \
		-install_name @loader_path/../Frameworks/libagxa12_macos_glue.dylib \
		-lobjc -Wl,-reexport-lc++ \
		-o $@ agxa12_macos_glue.m agxa12_libcpp_glue.cpp
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/apfs_boot_util: apfs_boot_util.c | $(OUTDIR)
	$(CC) $(CFLAGS) -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/absentd: absentd.c | $(OUTDIR)
	$(CC) $(CFLAGS) -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/set_default_audio: set_default_audio.c | $(OUTDIR)
	$(CC) $(CFLAGS) -framework CoreAudio -framework CoreFoundation -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/mt_probe: mt_probe.m mt_probe.entitlements | $(OUTDIR)
	$(CC) $(CFLAGS) -framework CoreFoundation -framework IOKit -o $@ $<
	codesign -f -s - --timestamp=none --entitlements mt_probe.entitlements $@

$(OUTDIR)/ipad_ramdiskd: ipad_ramdiskd.c ipad_ramdiskd.entitlements | $(OUTDIR)
	$(IOS_CC) -arch arm64e -isysroot $(IOS_SDK) -miphoneos-version-min=17.0 -O2 -Wall -Wextra \
		-o $@ $<
	codesign -f -s - --timestamp=none --entitlements ipad_ramdiskd.entitlements $@

$(TOOLSDIR)/da_block_mount: ../tools/da_block_mount.c | $(TOOLSDIR)
	$(CC) -O2 -Wall -Wextra -framework DiskArbitration -framework CoreFoundation \
		-o $@ $<
	codesign -f -s - --timestamp=none $@

clean:
	rm -rf $(OUTDIR) $(TOOLSDIR)/da_block_mount
