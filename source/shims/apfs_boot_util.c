/*
 * apfs_boot_util.c - Minimal single-volume APFS boot mount helper for macOS on iPad.
 *
 * macOS 27.3 launchd invokes:
 *   /System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_boot_util 1
 *   /System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_boot_util 2
 *
 * On a single-volume internal dual-boot APFS layout (where iPadOS apfs.kext lacks
 * macOS volume-group firmlink stitching and /System/Volumes/Data -> /), stock
 * apfs_boot_util would fail trying to locate a macOS volume group or try to mount
 * iPadOS's encrypted Data volume. This helper ensures `/` is read-write and `/dev`
 * is mounted, then exits 0 cleanly.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/stat.h>

int main(int argc, char **argv) {
    int phase = (argc > 1) ? atoi(argv[1]) : 1;

    if (phase == 1) {
        struct statfs sfs;
        if (statfs("/", &sfs) == 0 && (sfs.f_flags & MNT_RDONLY)) {
            /* Upgrade root mount to read-write */
            char dev_copy[MNAMELEN];
            strlcpy(dev_copy, sfs.f_mntfromname, sizeof(dev_copy));
            void *mnt_data = dev_copy;
            (void)mount("apfs", "/", MNT_UPDATE, &mnt_data);
        }

        /* Ensure /dev is a live devfs mount */
        struct statfs devfs;
        if (statfs("/dev", &devfs) != 0 || strcmp(devfs.f_fstypename, "devfs") != 0) {
            (void)mkdir("/dev", 0755);
            (void)mount("devfs", "/dev", MNT_DONTBROWSE, NULL);
        }
    }

    return 0;
}
