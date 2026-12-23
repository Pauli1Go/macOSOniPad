#!/usr/bin/env python3
"""Stage a native macOS local admin user, auto-login, SetupAssistant skip, and SSH config.

Operates on a target macOS rootfs directory that has already been populated with
`/System/Library/Templates/Data/` (so `private/var/db/dslocal/nodes/Default` and
`Library/User Template` exist).

Zero third-party dependencies (Python stdlib only).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import plistlib
import secrets
import shutil
import stat
import subprocess
from pathlib import Path
from uuid import uuid4

# Standard Apple /private/etc/kcpassword XOR key (11-byte repeating pattern)
LOGIN_KEY = bytes.fromhex("7d895223d2bcddeaa3b91f")


def _load_plist(path: Path) -> dict:
    with path.open("rb") as f:
        return plistlib.load(f)


def _write_plist(path: Path, data: dict, mode: int, uid: int = 0, gid: int = 0, fmt=plistlib.FMT_BINARY) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        plistlib.dump(data, f, fmt=fmt)
    os.chmod(path, mode)
    if os.geteuid() == 0:
        os.chown(path, uid, gid)


def _chown_tree(root: Path, uid: int, gid: int) -> None:
    if os.geteuid() != 0:
        return
    for dirpath, dirnames, filenames in os.walk(root):
        os.lchown(dirpath, uid, gid)
        for name in filenames:
            os.lchown(os.path.join(dirpath, name), uid, gid)
        for name in dirnames:
            p = os.path.join(dirpath, name)
            if os.path.islink(p):
                os.lchown(p, uid, gid)


def encode_kcpassword(password: bytes) -> bytes:
    plain = password + b"\x00"
    padded_len = ((len(plain) + 11) // 12) * 12
    padded = plain + secrets.token_bytes(padded_len - len(plain))
    return bytes(b ^ LOGIN_KEY[i % len(LOGIN_KEY)] for i, b in enumerate(padded))


def stage_account(
    target: Path,
    username: str = "admin",
    full_name: str = "iPad Admin",
    password: str = "ipad",
    autologin: bool = True,
    product_version: str | None = None,
    product_build: str | None = None,
) -> None:
    is_root = os.geteuid() == 0

    # Read SystemVersion.plist if present on target (unless explicitly supplied)
    sysver_path = target / "System/Library/CoreServices/SystemVersion.plist"
    if (product_version is None or product_build is None) and sysver_path.is_file():
        sv = _load_plist(sysver_path)
        product_version = product_version or sv.get("ProductVersion", "27.3")
        product_build = product_build or sv.get("ProductBuildVersion", "26C62")
    product_version = product_version or "27.3"
    product_build = product_build or "26C62"

    # Ensure critical early-boot writable directories exist with stock macOS modes
    for rel, mode, uid, gid in [
        ("private/var/run", 0o775, 0, 1),
        ("private/var/boot", 0o755, 0, 1),
        ("private/var/log/com.apple.xpc.launchd", 0o755, 0, 0),
        ("private/var/folders", 0o755, 0, 0),
        ("private/var/vm", 0o755, 0, 0),
        ("private/var/db/com.apple.xpc.launchd", 0o755, 0, 0),
        ("private/tmp", 0o1777, 0, 0),
        ("Library/Preferences/FeatureFlags/Domain", 0o755, 0, 0),
        ("private/etc/ssh/sshd_config.d", 0o755, 0, 0),
    ]:
        p = target / rel
        p.mkdir(parents=True, exist_ok=True)
        os.chmod(p, mode)
        if is_root:
            os.chown(p, uid, gid)

    # 1. Stage local dslocal user & admin group membership
    node = target / "private/var/db/dslocal/nodes/Default"
    users_dir = node / "users"
    groups_dir = node / "groups"
    node_orig_mode: int | None = None
    if node.exists():
        st = node.lstat()
        node_orig_mode = stat.S_IMODE(st.st_mode)
        if not is_root and not (node_orig_mode & stat.S_IXUSR):
            os.chmod(node, node_orig_mode | stat.S_IXUSR)
    else:
        users_dir.mkdir(parents=True, exist_ok=True)
        groups_dir.mkdir(parents=True, exist_ok=True)
        node_orig_mode = 0o600

    try:
        user_plist_path = users_dir / f"{username}.plist"
        if user_plist_path.is_file():
            existing = _load_plist(user_plist_path)
            uid = int(existing["uid"][0])
            guid = existing["generateduid"][0]
        else:
            used_uids: set[int] = set()
            for up in users_dir.glob("*.plist"):
                try:
                    rec = _load_plist(up)
                    for u in rec.get("uid", ()):
                        used_uids.add(int(u))
                except Exception:
                    pass
            uid = next(c for c in range(501, 65534) if c not in used_uids)
            guid = str(uuid4()).upper()

        pw_bytes = password.encode("utf-8")
        salt = secrets.token_bytes(32)
        iterations = 35000
        entropy = hashlib.pbkdf2_hmac("sha512", pw_bytes, salt, iterations, 128)
        shadow_hash = plistlib.dumps(
            {
                "SALTED-SHA512-PBKDF2": {
                    "salt": salt,
                    "iterations": iterations,
                    "entropy": entropy,
                }
            },
            fmt=plistlib.FMT_BINARY,
        )
        user_record = {
            "name": [username],
            "realname": [full_name],
            "uid": [str(uid)],
            "gid": ["20"],
            "home": [f"/Users/{username}"],
            "shell": ["/bin/zsh"],
            "passwd": ["********"],
            "generateduid": [guid],
            "ShadowHashData": [shadow_hash],
            # Without SEP there are no Secure Tokens, and trying to add one on a password change
            # crashes opendirectoryd (NULL list of unlock records)
            "authentication_authority": [
                ";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>",
                ";DisabledTags;SecureToken",
            ],
        }
        _write_plist(user_plist_path, user_record, 0o600, 0, 0, fmt=plistlib.FMT_BINARY)

        # Add user to admin group (gid 80)
        admin_group_path = groups_dir / "admin.plist"
        if admin_group_path.is_file():
            admin_group = _load_plist(admin_group_path)
        else:
            admin_group = {
                "generateduid": ["ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000050"],
                "gid": ["80"],
                "groupmembers": ["FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000"],
                "name": ["admin", "BUILTIN\\Administrators"],
                "passwd": ["*"],
                "realname": ["Administrators"],
                "smb_sid": ["S-1-5-32-544"],
                "users": ["root"],
            }
        if username not in admin_group.setdefault("users", []):
            admin_group["users"].append(username)
        if guid not in admin_group.setdefault("groupmembers", []):
            admin_group["groupmembers"].append(guid)
        _write_plist(admin_group_path, admin_group, 0o600, 0, 0, fmt=plistlib.FMT_BINARY)
    finally:
        if node_orig_mode is not None and node.exists():
            os.chmod(node, node_orig_mode)
            if is_root:
                os.chown(node, 0, 0)

    # 2. System-wide & user locale, timezone, computer name, and screensaver defaults
    # (Without .GlobalPreferences.plist, ICU falls back to root locale; without
    # SystemConfiguration/preferences.plist, configd/mDNS/loginwindow lack identity.)
    locale_prefs = {
        "AppleLanguages": ["en-US"],
        "AppleLocale": "en_US",
    }
    sys_global_path = target / "Library/Preferences/.GlobalPreferences.plist"
    sys_global = _load_plist(sys_global_path) if sys_global_path.is_file() else {}
    sys_global.update(locale_prefs)
    sys_global["MultipleSessionEnabled"] = False
    _write_plist(sys_global_path, sys_global, 0o644, 0, 0, fmt=plistlib.FMT_BINARY)

    sc_path = target / "Library/Preferences/SystemConfiguration/preferences.plist"
    sc = _load_plist(sc_path) if sc_path.is_file() else {}
    sc_sys = dict(sc.get("System", {}))
    sc_id = dict(sc_sys.get("System", {}))
    sc_id.setdefault("ComputerName", "iPad Mac")
    sc_id.setdefault("ComputerNameEncoding", 0x08000100)  # kCFStringEncodingUTF8
    sc_net = dict(sc_sys.get("Network", {}))
    sc_hosts = dict(sc_net.get("HostNames", {}))
    sc_hosts.setdefault("LocalHostName", "iPad-Mac")
    sc_net["HostNames"] = sc_hosts
    sc_sys["System"] = sc_id
    sc_sys["Network"] = sc_net
    sc["System"] = sc_sys
    _write_plist(sc_path, sc, 0o644, 0, 0, fmt=plistlib.FMT_XML)

    # Set /private/etc/localtime symlink (matching host timezone if available, else America/Los_Angeles)
    tz_target = "/var/db/timezone/zoneinfo/America/Los_Angeles"
    try:
        host_lt = os.readlink("/private/etc/localtime")
        if host_lt.startswith("/var/db/timezone/zoneinfo/"):
            tz_target = host_lt
    except OSError:
        pass
    lt_path = target / "private/etc/localtime"
    if lt_path.exists() or lt_path.is_symlink():
        lt_path.unlink()
    os.symlink(tz_target, lt_path)
    if is_root:
        os.lchown(lt_path, 0, 0)

    # Applications/Utilities/System Information.app alias (matches stock macOS installer)
    util_dir = target / "Applications/Utilities"
    util_dir.mkdir(parents=True, exist_ok=True)
    sysinfo_link = util_dir / "System Information.app"
    if not sysinfo_link.exists() and not sysinfo_link.is_symlink():
        os.symlink("../../System/Applications/Utilities/System Information.app", sysinfo_link)
        if is_root:
            os.lchown(sysinfo_link, 0, 0)

    screensaver_prefs = {
        "idleTime": 0,
        "askForPassword": False,
        "askForPasswordDelay": 0,
    }
    _write_plist(
        target / "Library/Preferences/com.apple.screensaver.plist",
        screensaver_prefs,
        0o644,
        0,
        0,
        fmt=plistlib.FMT_BINARY,
    )

    # 3. Seed /Users/<username> from Library/User Template + skip SetupAssistant / MiniBuddy
    home = target / "Users" / username
    home.mkdir(parents=True, exist_ok=True)
    user_tpl = target / "Library/User Template"
    for sub in ("Non_localized", "English.lproj"):
        src = user_tpl / sub
        if src.is_dir():
            subprocess.run(["/usr/bin/ditto", str(src), str(home)], check=True)
    user_global_path = home / "Library/Preferences/.GlobalPreferences.plist"
    user_global = _load_plist(user_global_path) if user_global_path.is_file() else {}
    user_global.update(locale_prefs)
    _write_plist(user_global_path, user_global, 0o600, uid, 20, fmt=plistlib.FMT_BINARY)
    _write_plist(
        home / "Library/Preferences/com.apple.screensaver.plist",
        screensaver_prefs,
        0o600,
        uid,
        20,
        fmt=plistlib.FMT_BINARY,
    )
    setup_pref = {
        "DidSeeCloudSetup": True,
        "DidSeeSyncSetup": True,
        "DidSeeSyncSetup2": True,
        "DidSeePrivacy": True,
        "DidSeeSiriSetup": True,
        "DidSeeTouchIDSetup": True,
        "DidSeeScreenTime": True,
        "DidSeeActivationLock": True,
        "DidSeeAppearanceSetup": True,
        "DidSeeAccessibility": True,
        "DidSeeApplePaySetup": True,
        "DidSeeIntelligence": True,
        "LastSeenCloudProductVersion": product_version,
        "LastSeenSyncProductVersion": product_version,
        "LastSeenBuddyBuildVersion": product_build,
    }
    _write_plist(
        home / "Library/Preferences/com.apple.SetupAssistant.plist",
        setup_pref,
        0o600,
        uid,
        20,
        fmt=plistlib.FMT_BINARY,
    )
    _chown_tree(home, uid, 20)

    # 3. System-wide SetupAssistant marker
    setup_done = target / "private/var/db/.AppleSetupDone"
    setup_done.parent.mkdir(parents=True, exist_ok=True)
    setup_done.write_bytes(b"")
    os.chmod(setup_done, 0o600)
    if is_root:
        os.chown(setup_done, 0, 0)

    # 4. Auto-login via /private/etc/kcpassword + /Library/Preferences/com.apple.loginwindow.plist
    if autologin:
        kc_path = target / "private/etc/kcpassword"
        kc_path.parent.mkdir(parents=True, exist_ok=True)
        kc_path.write_bytes(encode_kcpassword(pw_bytes))
        os.chmod(kc_path, 0o600)
        if is_root:
            os.chown(kc_path, 0, 0)

        lw_path = target / "Library/Preferences/com.apple.loginwindow.plist"
        lw = _load_plist(lw_path) if lw_path.is_file() else {}
        lw["autoLoginUser"] = username
        lw["SkipRestartTALWarning"] = True
        lw["TALLogoutSavesState"] = False
        _write_plist(lw_path, lw, 0o644, 0, 0, fmt=plistlib.FMT_BINARY)

    # 5. Day-1 SSH drop-in (respects stock sshd_config's `Include /etc/ssh/sshd_config.d/*`)
    sshd_dropin = target / "private/etc/ssh/sshd_config.d/99-macosonipad.conf"
    sshd_dropin.write_text(
        "# macOS on iPad Day-1 bring-up SSH access\n"
        "PermitRootLogin yes\n"
        "PasswordAuthentication yes\n"
        "KbdInteractiveAuthentication yes\n"
    )
    os.chmod(sshd_dropin, 0o644)
    if is_root:
        os.chown(sshd_dropin, 0, 0)

    print(
        f"  [OK] Staged macOS account '{username}' (uid={uid}, guid={guid}, autologin={autologin}, "
        f"SetupAssistant skipped for {product_version} {product_build})"
    )


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("target", type=Path, help="Target macOS rootfs directory")
    ap.add_argument("--username", default="admin")
    ap.add_argument("--full-name", default="iPad Admin")
    ap.add_argument("--password", default="ipad")
    ap.add_argument("--no-autologin", action="store_true")
    ap.add_argument("--product-version", default=None)
    ap.add_argument("--product-build", default=None)
    args = ap.parse_args()
    stage_account(
        args.target,
        username=args.username,
        full_name=args.full_name,
        password=args.password,
        autologin=not args.no_autologin,
        product_version=args.product_version,
        product_build=args.product_build,
    )


if __name__ == "__main__":
    main()
