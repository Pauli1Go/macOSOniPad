#!/usr/bin/env python3
"""patch_media_configs.py - Generate and stage J417 audio DSP, camera, and
magnetic connector configs onto a staged macOS 27.3 rootfs from an iPadOS 27.3
System volume (zero Apple binaries stored in repo).

Usage:
    python3 tools/patch_media_configs.py \\
        --target <macos_rootfs> \\
        --ipad-root <ipados_system_mount> \\
        [--transplanted-dir <scratch_transplanted_dir>]
"""

from __future__ import annotations

import argparse
import os
import plistlib
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path


def _replace_exact(text: str, old: str, new: str, label: str) -> str:
    if old not in text:
        raise RuntimeError(f"[{label}] expected anchor not found:\n{old!r}")
    return text.replace(old, new, 1)


def _generate_speaker_dspg(src_text: str) -> str:
    """Adapt iPadOS J417 speaker DSPGraph for macOS MacAudio.driver."""
    out = src_text
    out = _replace_exact(out, "in inTelemetry\nout out\n", "in telemetry\nout out\nout ref\n", "speaker:io")
    out = _replace_exact(
        out,
        "box InputNonFiniteProtection nfnp 1 1\n",
        "box InputNonFiniteProtection nfnp 1 1\nbox Gain dbgn 1 1\n",
        "speaker:gain",
    )
    out = _replace_exact(
        out,
        "box AURotationShading ( aufx rosh appl ) 1 1\n",
        "box stereoSplit split 1 2\nbox quadJoin join 4 1\n",
        "speaker:rosh",
    )
    out = _replace_exact(
        out,
        "wire ( AUTonemeister_2 0 ) ( AURotationShading 0 ) inputFormatFixedChannelCount2\n"
        "wire ( AURotationShading 0 ) ( AUToneMeisterHF 0 ) outputFormatFixedChannelCount4\n"
        "wire ( AURotationShading 0 ) ( AUToneMeisterLF 0 ) outputFormatFixedChannelCount4\n",
        "wire ( AUTonemeister_2 0 ) ( ref 0 ) inputFormatFixedChannelCount2\n"
        "wire ( AUTonemeister_2 0 ) ( Gain 0 ) inputFormatFixedChannelCount2\n"
        "wire ( Gain 0 ) ( stereoSplit 0 ) inputFormatFixedChannelCount2\n"
        "wire ( stereoSplit 1 ) ( quadJoin [BL_SPEAKER] ) outputFormatFixedChannelCount1\n"
        "wire ( stereoSplit 1 ) ( quadJoin [BR_SPEAKER] ) outputFormatFixedChannelCount1\n"
        "wire ( stereoSplit 0 ) ( quadJoin [TL_SPEAKER] ) outputFormatFixedChannelCount1\n"
        "wire ( stereoSplit 0 ) ( quadJoin [TR_SPEAKER] ) outputFormatFixedChannelCount1\n"
        "wire ( quadJoin 0 ) ( AUToneMeisterHF 0 ) outputFormatFixedChannelCount4\n"
        "wire ( quadJoin 0 ) ( AUToneMeisterLF 0 ) outputFormatFixedChannelCount4\n",
        "speaker:wire_rosh",
    )
    out = _replace_exact(
        out,
        "wire ( inTelemetry 0 ) ( AUSpeakerProtectionV3 1 ) inputTelemetryFormatFixedChannelCount16Interleaved\n",
        "wire ( telemetry 0 ) ( AUSpeakerProtectionV3 1 ) inputTelemetryFormatFixedChannelCount16Interleaved\n",
        "speaker:telemetry",
    )
    out = _replace_exact(
        out,
        "param oren 0\nwireGraphParam oren (AURotationShading 0 0 0)\n",
        "param oren 3\n",
        "speaker:oren",
    )
    # Note: intentionally do NOT wire mvsc -> AUVariableEQV2 5 (causes double
    # attenuation alongside mvol -> Gain so 90% sounds far too quiet).
    out = _replace_exact(
        out,
        "wireGraphProperty byvl (AULoudnessNormalizer 21 0 0)\n",
        "wireGraphProperty byvl (AULoudnessNormalizer 21 0 0)\n\n"
        "; MacAudio standard graph-level volume/mute/balance parameters\n"
        "param mvol 0\n"
        "wireGraphParam mvol (Gain 0 0 0)\n"
        "param mmut 0\n"
        "wireGraphParam mmut (Gain 1 0 0)\n"
        "param mvsc 1\n"
        "param lbal 0\n"
        "param rbal 0\n"
        "param rpss 0\n",
        "speaker:params",
    )
    return out


def _generate_mic_dspg(src_text: str) -> str:
    """Adapt iPadOS J417 beam-mic DSPGraph for macOS MacAudio.driver (channels [3, 4])."""
    out = src_text
    out = _replace_exact(
        out,
        "box AUChannelSelector (aufx clsl appl) 1 1\n",
        "box micSplit split 1 5\n"
        "box micJoin join 2 1\n"
        "box dead0 dead 1 0\n"
        "box dead1 dead 1 0\n"
        "box dead2 dead 1 0\n",
        "mic:split",
    )
    out = _replace_exact(
        out,
        "box AUAGCV2 (aufx agc2 appl) 1 1\n",
        "",
        "mic:drop_agc2_box",
    )
    out = _replace_exact(
        out,
        "box AUControlFreak (aufx cfrk appl) 1 1\n",
        "box AUControlFreak (aufx cfrk appl) 1 1\nbox Gain dbgn 1 1\n",
        "mic:gain",
    )
    out = _replace_exact(
        out,
        "format inputFormatFixedChannelCount5 (44100 5)\n"
        "format outputFormatFixedChannelCount2 (44100 2)\n"
        "format outputFormatFixedChannelCount1 (44100 1)\n",
        "format inputFormatFixedChannelCount5 ([fs] 5)\n"
        "format outputFormatFixedChannelCount2 ([fs] 2)\n"
        "format outputFormatFixedChannelCount1 ([fs] 1)\n",
        "mic:formats",
    )
    # Unused split outputs MUST be wired to dead boxes, or DSPGraph throws
    # 'unc!'/'cfg!' and coreaudiod segfaults in ASDDSPStreamHelper::readInput.
    out = _replace_exact(
        out,
        "wire (in 0) (AUChannelSelector 0) inputFormatFixedChannelCount5\n"
        "wire (AUChannelSelector 0) (AUMicSense 0) outputFormatFixedChannelCount2\n",
        "wire (in 0) (micSplit 0) inputFormatFixedChannelCount5\n"
        "wire (micSplit 0) (dead0 0) outputFormatFixedChannelCount1\n"
        "wire (micSplit 1) (dead1 0) outputFormatFixedChannelCount1\n"
        "wire (micSplit 2) (dead2 0) outputFormatFixedChannelCount1\n"
        "wire (micSplit 3) (micJoin 0) outputFormatFixedChannelCount1\n"
        "wire (micSplit 4) (micJoin 1) outputFormatFixedChannelCount1\n"
        "wire (micJoin 0) (AUMicSense 0) outputFormatFixedChannelCount2\n",
        "mic:wires",
    )
    out = _replace_exact(
        out,
        "wire (AUVariableEQV2 0) (AUAGCV2 0) outputFormatFixedChannelCount1\n"
        "wire (AUAGCV2 0) (AUToneMeister 0) outputFormatFixedChannelCount1\n",
        "wire (AUVariableEQV2 0) (AUToneMeister 0) outputFormatFixedChannelCount1\n",
        "mic:drop_agc2_wire",
    )
    out = _replace_exact(
        out,
        "wire (AUControlFreak 0) (out 0) outputFormatFixedChannelCount1\n",
        "wire (AUControlFreak 0) (Gain 0) outputFormatFixedChannelCount1\n"
        "wire (Gain 0) (out 0) outputFormatFixedChannelCount1\n",
        "mic:out",
    )
    out = _replace_exact(
        out,
        "property chsl in\nwireGraphProperty chsl ( AUChannelSelector slcm 0 0 )\n",
        "",
        "mic:chsl",
    )
    out = _replace_exact(
        out,
        "param bidx 0\nwireGraphParam bidx (AUBeam2 0 0 0)\n",
        "param bidx 1\n"
        "wireGraphParam bidx (AUBeam2 0 0 0)\n\n"
        "; MacAudio standard mic volume/mute parameters\n"
        "param mvol 0\n"
        "wireGraphParam mvol (Gain 0 0 0)\n"
        "param mmut 0\n"
        "wireGraphParam mmut (Gain 1 0 0)\n"
        "param gmco 0\n",
        "mic:params",
    )
    return out


def stage_audio(target: Path, ipad_root: Path) -> None:
    ipad_vad = ipad_root / "Library/Audio/Tunings/J417/VAD"
    dst_j417 = target / "System/Library/Audio/Tunings/J417"
    dst_vad = dst_j417 / "VAD"
    if not ipad_vad.is_dir():
        print(f"[audio] WARN: {ipad_vad} not found, skipping J417 DSP tuning stage")
        return

    dst_j417.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["rsync", "-aH", str(ipad_root / "Library/Audio/Tunings/J417") + "/", str(dst_j417) + "/"],
        check=True,
    )

    ir_src = ipad_root / "System/Library/Audio/Tunings/IRs/J417/j417_XTCIR_default.ir"
    if ir_src.is_file():
        ir_dst = target / "System/Library/Audio/Tunings/IRs/J417/j417_XTCIR_default.ir"
        ir_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ir_src, ir_dst)

    spk_src = (ipad_vad / "j417_speaker_general.dspg").read_text(encoding="utf-8")
    (dst_vad / "j417_speaker_general_mac.dspg").write_text(
        _generate_speaker_dspg(spk_src), encoding="utf-8"
    )

    mic_src = (ipad_vad / "j417_beam_mic_general.dspg").read_text(encoding="utf-8")
    (dst_vad / "j417_beam_mic_general_mac.dspg").write_text(
        _generate_mic_dspg(mic_src), encoding="utf-8"
    )

    gdb_path = target / "System/Library/Audio/Tunings/GenericDSPDatabase.plist"
    if gdb_path.is_file():
        orig = gdb_path.with_suffix(".plist.orig")
        if not orig.exists():
            shutil.copy2(gdb_path, orig)
        with orig.open("rb") as f:
            db = plistlib.load(f)

        generic = db.setdefault("Generic", {})
        mics = generic.setdefault("Built-in Microphone", {})
        for name in (
            "48k - Dictation",
            "48k - General",
            "48k - Measurement",
            "48k - Movie",
            "48k - Telephony",
            "48k - Voice",
        ):
            entry = mics.get(name)
            if not entry:
                continue
            hw = entry["Input"][0]["Hardware"]
            hw[0]["Path"] = "J417/VAD/j417_beam_mic_general_mac.dspg"
            hw[1:] = [
                {"Path": "J417/VAD/j417_beam_mic_general.austrip", "Type": "AUStrip"},
                {"Path": "J417/VAD/j417_beam_mic_general.propstrip", "Type": "PropertyStrip"},
            ]

        speakers = generic.setdefault("Built-in Speaker", {})
        speakers["48k - General - 8Ch"] = {
            "DSPDeviceProperties": [
                {"Selector": "cdes", "Value": {"kind": 0}},
                {"Selector": "hwch", "Value": 8},
            ],
            "Output": [
                {
                    "Hardware": [
                        {"Path": "J417/VAD/j417_speaker_general_mac.dspg", "Type": "DSPGraph"},
                        {"Path": "J417/VAD/j417_speaker_general.austrip", "Type": "AUStrip"},
                        {"Path": "J417/VAD/j417_speaker_general.propstrip", "Type": "PropertyStrip"},
                    ]
                }
            ],
            "UnderlyingDeviceProperties": [{"Selector": "nsrt", "Value": 48000}],
        }

        with gdb_path.open("wb") as f:
            plistlib.dump(db, f, fmt=plistlib.FMT_BINARY)
    print("[audio] OK: staged J417 speaker/mic DSP graphs + GenericDSPDatabase.plist")


def stage_camera(target: Path, ipad_root: Path, transplanted_dir: Path | None) -> None:
    ipad_j417 = ipad_root / "System/Library/PrivateFrameworks/CMCapture.framework/J417"
    res_dir = target / "System/Library/PrivateFrameworks/CMCapture.framework/Versions/A/Resources"
    dst_j417 = res_dir / "J417"
    if ipad_j417.is_dir():
        dst_j417.mkdir(parents=True, exist_ok=True)
        for fn in ("AVCaptureSession.plist", "CameraSetup.plist"):
            src = ipad_j417 / fn
            if src.is_file():
                shutil.copy2(src, dst_j417 / fn)
        ap_link = res_dir / "J417AP"
        if ap_link.is_symlink() or ap_link.exists():
            ap_link.unlink()
        ap_link.symlink_to("J417")

        # 4:3-only formats (1920x1440 default) so apps like Photo Booth do not
        # pick 1920x1080 and crop the 4:3 iPad Pro sensors.
        cmio_plist = {
            "StreamFormats": [
                {
                    "width": w,
                    "height": h,
                    "minFrameRate": 15,
                    "maxFrameRate": 30,
                    "pixelFormat": 875704438,  # '420v'
                    "skipForModelTypes": [],
                    "supportedDeviceTypes": [0],
                    "supportsCenterStage": False,
                    **({"defaultActiveFormat": True} if is_def else {}),
                }
                for w, h, is_def in (
                    (640, 480, False),
                    (1280, 960, False),
                    (1440, 1080, False),
                    (1920, 1440, True),
                )
            ],
            "SupportedDeviceTypes": [
                {
                    "deviceType": 0,
                    "skipForModelTypes": [],
                    "SupportedStreamTypes": [{"streamType": 0}],
                }
            ],
        }
        with (dst_j417 / "CMIOCaptureSession.plist").open("wb") as f:
            plistlib.dump(cmio_plist, f, fmt=plistlib.FMT_XML)
    else:
        print(f"[camera] WARN: {ipad_j417} not found, skipping CMCapture J417 plists")

    afpp_src = ipad_root / "System/Library/Isp/afpp/j417/ispane.afpp"
    if afpp_src.is_file():
        afpp_dst = target / "System/Library/Isp/afpp/j417/ispane.afpp"
        afpp_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(afpp_src, afpp_dst)

    # Patch com.apple.cmio.registerassistantservice (arm64e slice):
    # -[RegisterAssistantServer _launchdJobForCameraCaptureDShouldBeDisabled]
    # checks FigCapturePlatformIdentifier() > 9 (A12Z returns 5).
    reg_path = (
        target
        / "System/Library/Frameworks/CoreMediaIO.framework/Versions/A/Resources/com.apple.cmio.registerassistantservice"
    )
    if reg_path.is_file():
        orig = reg_path.with_name(reg_path.name + ".orig")
        if not orig.exists():
            shutil.copy2(reg_path, orig)
        with tempfile.TemporaryDirectory(prefix="cmio_reg_") as td:
            td_p = Path(td)
            thin = td_p / "reg_arm64e"
            ent = td_p / "ent.plist"
            info = subprocess.check_output(["lipo", "-info", str(orig)], text=True)
            if "Non-fat" in info:
                shutil.copy2(orig, thin)
            else:
                subprocess.run(["lipo", "-thin", "arm64e", str(orig), "-output", str(thin)], check=True)
            buf = bytearray(thin.read_bytes())
            off = 0x11FDC
            insn = struct.unpack_from("<I", buf, off)[0]
            if insn == 0x540005AC:  # b.gt +0xb4
                struct.pack_into("<I", buf, off, 0x1400002D)  # b +0xb4
            elif insn != 0x1400002D:
                raise RuntimeError(
                    f"[camera] unexpected instruction at {hex(off)} in {reg_path.name}: {hex(insn)} "
                    "(expected 0x540005ac or 0x1400002d)"
                )
            thin.write_bytes(buf)
            res = subprocess.run(
                ["codesign", "-d", "--entitlements", ":-", str(orig)],
                capture_output=True,
            )
            cs_cmd = ["codesign", "-f", "-s", "-", "--timestamp=none"]
            if res.returncode == 0 and res.stdout.strip():
                ent.write_bytes(res.stdout)
                cs_cmd += ["--entitlements", str(ent)]
            cs_cmd.append(str(thin))
            subprocess.run(cs_cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            shutil.copy2(thin, reg_path)
            os.chmod(reg_path, 0o755)
            if transplanted_dir is not None:
                transplanted_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(thin, transplanted_dir / reg_path.name)
    print("[camera] OK: staged CMCapture J417 plists, ispane.afpp, and patched registerassistantservice")


def stage_mconnector(target: Path, ipad_root: Path) -> None:
    afu_src = ipad_root / "usr/standalone/firmware/mconnector/mconnector_rev41.afu"
    if afu_src.is_file():
        afu_dst = target / "usr/standalone/firmware/mconnector/mconnector_rev41.afu"
        afu_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(afu_src, afu_dst)

    ipad_plist = (
        ipad_root
        / "System/Library/PrivateFrameworks/MobileAccessoryUpdater.framework/XPCServices/StandaloneHIDAudService.xpc/Info.plist"
    )
    mac_plist = (
        target
        / "System/Library/PrivateFrameworks/MobileAccessoryUpdater.framework/XPCServices/StandaloneHIDAudService.xpc/Contents/Info.plist"
    )
    if ipad_plist.is_file() and mac_plist.is_file():
        orig = mac_plist.with_suffix(".plist.orig")
        if not orig.exists():
            shutil.copy2(mac_plist, orig)
        with ipad_plist.open("rb") as f:
            ipl = plistlib.load(f)
        with orig.open("rb") as f:
            mpl = plistlib.load(f)
        dev_cls = "com.apple.mau.plugin.standalonehiddevice.magnetic.connector"
        entry = next(
            (
                d
                for d in ipl.get("MobileAccessoryUpdaterProperties", {}).get("MatchingDevices", [])
                if d.get("DeviceClass") == dev_cls
            ),
            None,
        )
        if entry is not None:
            mdevs = mpl.setdefault("MobileAccessoryUpdaterProperties", {}).setdefault("MatchingDevices", [])
            if not any(d.get("DeviceClass") == dev_cls for d in mdevs):
                mdevs.append(entry)
            with mac_plist.open("wb") as f:
                plistlib.dump(mpl, f, fmt=plistlib.FMT_BINARY)
    print("[mconnector] OK: staged mconnector_rev41.afu and StandaloneHIDAudService matching entry")


def main() -> None:
    ap = argparse.ArgumentParser(description="Stage J417 audio/camera/mconnector configs onto macOS rootfs")
    ap.add_argument("--target", required=True, type=Path, help="Staged macOS rootfs mountpoint/directory")
    ap.add_argument("--ipad-root", required=True, type=Path, help="iPadOS System volume mountpoint/directory")
    ap.add_argument("--transplanted-dir", type=Path, default=None, help="Optional dir for TrustCache binaries")
    args = ap.parse_args()

    stage_audio(args.target, args.ipad_root)
    stage_camera(args.target, args.ipad_root, args.transplanted_dir)
    stage_mconnector(args.target, args.ipad_root)


if __name__ == "__main__":
    main()
