/*
 * nvram_filter.S - Block macOS-only userspace daemon writes to iPad NVRAM.
 *
 * iPad NVRAM common partition is small and holds com.apple.System.sep.art.
 * If macOS daemons (bluetoothd, airportd, coreaudiod, FindMy, installer) fill
 * it with Mac-only firmware variables that iBoot never reads, sleep ART
 * capture can fail. Hooked in IODTNVRAM::verifyPermission right after the
 * gOFVariablesPerm loop:
 *   x20 = matched or default-sentinel table entry
 *   x22 = variable name C string
 *   w19 = operation (1 = read, 2 = write, 3..5 = delete)
 *   x24 = output permission bitmask (0x40 = default, 0x4 = KernelOnly)
 * Clobbers only x8-x11 (dead across the hook site).
 */
.text
.p2align 2
.globl nvram_perm_filter
nvram_perm_filter:
    ldr     x24, [x20, #8]
    cmp     w19, #1
    b.eq    .Lnv_done
    cmp     x24, #0x40
    b.ne    .Lnv_done
    cbz     x22, .Lnv_done
    adr     x8, .Lnv_blocked_vars
.Lnv_next:
    ldrb    w9, [x8]
    cbz     w9, .Lnv_done
    mov     x11, x22
.Lnv_cmp:
    ldrb    w9, [x8], #1
    ldrb    w10, [x11], #1
    cmp     w9, w10
    b.ne    .Lnv_skip
    cbnz    w9, .Lnv_cmp
    mov     x24, #4
    b       .Lnv_done
.Lnv_skip:
    cbz     w9, .Lnv_next
.Lnv_skip_loop:
    ldrb    w9, [x8], #1
    cbnz    w9, .Lnv_skip_loop
    b       .Lnv_next
.Lnv_done:
    b       nvram_perm_resume

.Lnv_blocked_vars:
    .asciz "BluetoothInfo"
    .asciz "BluetoothUHEDevices"
    .asciz "bluetoothInternalControllerInfo"
    .asciz "bluetoothActiveControllerInfo"
    .asciz "bluetoothExternalDongleFailed"
    .asciz "preferred-networks"
    .asciz "current-network"
    .asciz "preferred-count"
    .asciz "fmm-computer-name"
    .asciz "LocationServicesEnabled"
    .asciz "prev-lang:kbd"
    .asciz "prev-lang-diags:kbd"
    .asciz "lca_has_keyboard"
    .asciz "IASInstallPhaseList"
    .asciz "IASCurrentInstallPhase"
    .asciz "SystemAudioVolume"
    .asciz "SystemAudioVolumeDB"
    .asciz "SystemAudioVolumeSaved"
    .asciz "StartupMute"
    .byte   0
.p2align 2
