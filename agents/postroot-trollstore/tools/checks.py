#!/usr/bin/env python3
"""postroot-trollstore checks: static evidence only (no device).

Reads the repo files (entitlements plists, sandbox profile, BackupAgent2) and the
27.3 binaries extracted in $EXTRACT_DIR (default /tmp/postroot-trollstore):
  ios/libmis.dylib, ios/MobileInstallation, ios/InstalledContentLibrary,
  ios/MobileContainerManager, rootfs/24C69__iPhone14,2/usr/libexec/installd
If the binaries are absent the binary checks are SKIPped unless --require-bins.
Exit 0 if every executed check passes, 1 otherwise.
"""
import hashlib
import os
import plistlib
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(AGENT))
EXTRACT = os.environ.get("EXTRACT_DIR", "/tmp/postroot-trollstore")
ENV = os.path.join(REPO, "lab", "backupd", "env")
PLISTS = os.path.join(REPO, "lab", "plists", "24C69__iPhone14,2")

EXPECTED_SHA = {
    "ios/libmis.dylib": "1350dc26383e4fcd5524b5a4881153fe3532151481f43f37820ca1e785d76024",
    "ios/MobileInstallation": "e5df17990175b06861e187b04aa0d657aabee5bea9e84ed90de1fbf89a9c0531",
    "ios/InstalledContentLibrary": "b8c32461a4fd9705cd14f6910c1655647f65f0975cf1b31a622aa23b64f462c8",
    "ios/MobileContainerManager": "0f551be25e51d5e0ec2cdde6c4bc1cbda459060e0941ce82455c6cf69d3a3d33",
    "rootfs/24C69__iPhone14,2/usr/libexec/installd": "def758438b221861c9c77a37799dfe8bc00a073ead1c869cd638d4e44429c1f0",
}
EXPECTED_BA2_SHA = "c861df7f32e42b02ab4024bd31ad34ecddd7d1473b2aeb49f2217fb57632e84f"

results = []


def check(desc, cond):
    cond = bool(cond)
    results.append((desc, cond))
    print(("ok   " if cond else "FAIL ") + desc)


def skip(desc, why):
    results.append((desc, None))
    print("SKIP " + desc + " (" + why + ")")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def subs(data, items):
    """Return list of items (str) missing from bytes data."""
    return [s for s in items if s.encode() not in data]


def main():
    require_bins = "--require-bins" in sys.argv[1:]

    # ---------- 1. entitlements (repo plists, from the 27.3 binaries) ----------
    ba = plistlib.load(open(os.path.join(ENV, "entitlements-BackupAgent2-27.3.plist"), "rb"))
    bd = plistlib.load(open(os.path.join(ENV, "entitlements-backupd-27.3.plist"), "rb"))
    spi_ba = ["Archive", "RemoveArchive", "CopySafeHarbors", "Install", "InstallForLaunchServices",
              "Uninstall", "UninstallForLaunchServices", "Lookup", "ProcessRestoredContainer",
              "RegisterSafeHarbor", "RemoveSafeHarbor"]
    check("BackupAgent2: 62 keys", len(ba) == 62)
    check("BackupAgent2: allowedSPI = 11 operations, incl. Install + InstallForLaunchServices",
          sorted(ba.get("com.apple.private.mobileinstall.allowedSPI", [])) == sorted(spi_ba))
    check("BackupAgent2: com.apple.rootless.install = True", ba.get("com.apple.rootless.install") is True)
    check("BackupAgent2: datavault.controller = True",
          ba.get("com.apple.private.security.datavault.controller") is True)
    classes = sorted(k.rsplit(".", 1)[1] for k in ba
                     if k.startswith("com.apple.private.security.storage."))
    check("BackupAgent2: 7 storage classes (trustd-private, ManagedConfiguration, eligibilityd, ...)",
          classes == ["DoNotDisturb", "FileProvider", "ManagedConfiguration", "MessagesMetaData",
                      "MobileBackup", "eligibilityd", "trustd-private"])
    forbidden = ["platform-application", "com.apple.private.security.no-sandbox", "get-task-allow",
                 "dynamic-codesigning", "com.apple.private.cs.debugger", "task_for_pid-allow",
                 "com.apple.private.cs.allow-jit"]
    check("BackupAgent2: no platform-application / no-sandbox / get-task-allow / dynamic-codesigning / cs.debugger / task_for_pid / allow-jit",
          not [k for k in forbidden if k in ba])
    check("BackupAgent2: no amfi.* entitlement", not [k for k in ba if "amfi" in k.lower()])
    check("BackupAgent2: no InstallCoordination.allowed (backupd only)",
          "com.apple.private.InstallCoordination.allowed" not in ba)
    check("BackupAgent2: canmaplsdatabase + mis.profiles.write",
          ba.get("com.apple.private.coreservices.canmaplsdatabase") is True
          and ba.get("com.apple.private.mis.profiles.write") is True)
    check("backupd: InstallCoordination.allowed = True",
          bd.get("com.apple.private.InstallCoordination.allowed") is True)
    check("backupd: allowedSPI has 10 operations incl. CreateSerializedPlaceholder (no Archive/RemoveArchive)",
          sorted(bd.get("com.apple.private.mobileinstall.allowedSPI", [])) == sorted(
              ["CopySafeHarbors", "Install", "InstallForLaunchServices", "CreateSerializedPlaceholder",
               "Lookup", "ProcessRestoredContainer", "RegisterSafeHarbor", "RemoveSafeHarbor",
               "Uninstall", "UninstallForLaunchServices"]))
    check("backupd: same 7 storage classes + rootless.install",
          sorted(k.rsplit(".", 1)[1] for k in bd
                 if k.startswith("com.apple.private.security.storage.")) == classes
          and bd.get("com.apple.rootless.install") is True)

    # ---------- 2. sandbox MobileBackup (27.3) ----------
    sb = open(os.path.join(ENV, "sandbox-MobileBackup-27.3.sb"), encoding="utf-8").read()
    check("sandbox: (allow default)", "(allow default)" in sb)
    check("sandbox: (deny job-creation)", "(deny job-creation)" in sb)
    check("sandbox: deny file-write-unlink on /private /private/var /private/var/run",
          "(deny file-write-unlink" in sb and '(literal "/private/var/run")' in sb)
    check("sandbox: no (deny mach-lookup*) line", "(deny mach-lookup" not in sb)
    check("sandbox: no explicit /var/ read-write exception (backupd only)",
          "absolute-path.read-write" not in sb or "/var/" not in sb.split("absolute-path.read-write")[1][:40])

    # ---------- 3. BackupAgent2 (27.3) embedded entitlements ----------
    # the ignored BackupAgent2 binary lives in Nobreak/lab/plists (if present) or in the
    # workspace sibling lab/plists (chat root)
    ba2_path = None
    for cand in (os.path.join(PLISTS, "usr/libexec/BackupAgent2"),
                 os.path.join(os.path.dirname(REPO), "lab", "plists", "24C69__iPhone14,2",
                              "usr/libexec", "BackupAgent2")):
        if os.path.isfile(cand):
            ba2_path = cand
            break
    if ba2_path:
        raw = open(ba2_path, "rb").read()
        check("BackupAgent2 binary sha256 c861df7f...", sha256_file(ba2_path) == EXPECTED_BA2_SHA)
        miss = subs(raw, ["com.apple.private.mobileinstall.allowedSPI",
                          "<string>InstallForLaunchServices</string>", "<string>Install</string>",
                          "com.apple.rootless.install",
                          "com.apple.private.security.storage.trustd-private"])
        check("BackupAgent2 binary: embedded entitlements carry allowedSPI/InstallForLaunchServices/Install/rootless.install/trustd-private",
              not miss)
    else:
        skip("BackupAgent2 binary checks", "file missing")

    # ---------- 4. extracted 27.3 binaries ----------
    have = all(os.path.isfile(os.path.join(EXTRACT, k)) for k in EXPECTED_SHA)
    if not have:
        msg = "extracted binaries missing under " + EXTRACT + " (tools/extract.sh)"
        if require_bins:
            check("extracted binaries present", False)
        else:
            for k in EXPECTED_SHA:
                skip("binary checks " + k, msg)
        return finish()

    for k, want in EXPECTED_SHA.items():
        got = sha256_file(os.path.join(EXTRACT, k))
        check("sha256 %s" % k, got == want)

    def rd(k):
        return open(os.path.join(EXTRACT, k), "rb").read()

    icl = rd("ios/InstalledContentLibrary")
    inst = rd("rootfs/24C69__iPhone14,2/usr/libexec/installd")
    mi = rd("ios/MobileInstallation")
    mis = rd("ios/libmis.dylib")

    # libmis: signature validation entry points
    miss = subs(mis, ["_MISValidateSignatureAndCopyInfo", "_MISValidateSignature",
                      "_kMISValidationOptionValidateSignatureOnly", "_kMISValidationOptionDetachedSignature",
                      "_SecStaticCodeCheckValidityWithErrors", "_amfi_developer_mode_status",
                      "_CTEvaluateAMFICodeSignatureCMS",
                      "A valid provisioning profile for this executable was not found."])
    check("libmis 27.3: exports MISValidateSignatureAndCopyInfo/MISValidateSignature, uses SecStaticCodeCheckValidityWithErrors + provision profile",
          not miss)

    # InstalledContentLibrary: MICodeSigningVerifier + gated ad-hoc / boot-arg switches
    miss = subs(icl, ["_validateSignatureAndCopyInfoForURL:withOptions:error:",
                      "performValidationWithError:", "codeSigningEnforcementIsDisabled",
                      "_amfi_interface_query_bootarg_state", "_kMISValidationOptionAllowAdHocSigning",
                      "_MISValidateSignatureAndCopyInfo",
                      "Code signing enforcement is disabled.",
                      "INTERNAL-ONLY BEHAVIOR: allowing bundle at %@ despite its ad-hoc signature because boot-args allow it to be runnable.",
                      "Pref set to ignore code signing enforcement boot-args",
                      "In test mode, forcing code signing enforcement to be enabled",
                      "Allowing possibly ad-hoc signed binary at path %@ because we're running in test mode",
                      "com.apple.installd.testMode"])
    check("InstalledContentLibrary 27.3: MICodeSigningVerifier -> MISValidateSignatureAndCopyInfo; allowAdhocSigning/boot-arg/test-mode strings",
          not miss)

    # installd: install-time bundle validation and SPI allowlist
    miss = subs(inst, ["_validateBundle:validatingResources:performingOnlineAuthorization:checkingTrustCacheIfApplicable:allowingFreeProfileValidation:skippingProfileIDValidation:error:",
                       "MICodeSigningVerifier", "ApplicationVerificationFailed",
                       "_ValidateMIAllowedSPIEntitlement",
                       "Process %@ is required to have an entitlement named",
                       "System app upgrade is missing upgrade entitlement (disable code signing enforcement via boot-args to avoid this).",
                       "com.apple.mobile.installd"])
    check("installd 27.3: _validateBundle(...) + MICodeSigningVerifier + ApplicationVerificationFailed + allowedSPI check",
          not miss)

    miss = subs(mi, ["MIInstallerClient", "MobileInstallationSetTestMode",
                     "MobileInstallationGetTestModeEnabled", "com.apple.mobile.installd"])
    check("MobileInstallation 27.3: MIInstallerClient + test-mode API + installd service", not miss)
    check("MobileInstallation 27.3: no MobileInstallationInstallForLaunchServices symbol",
          b"MobileInstallationInstallForLaunchServices" not in mi)

    # optional: symbol addresses (needs LIEF)
    try:
        import lief  # noqa
    except Exception:
        skip("LIEF symbol addresses", "lief not importable")
        return finish()
    b = lief.parse(os.path.join(EXTRACT, "ios/InstalledContentLibrary"))
    sm = {s.name: s.value for s in b.symbols if s.value}
    want_syms = {
        "-[MIDaemonConfiguration codeSigningEnforcementIsDisabled]": 0x1abc27a3c,
        "+[MICodeSigningVerifier _validateSignatureAndCopyInfoForURL:withOptions:error:]": 0x1abc61bd4,
        "-[MICodeSigningVerifier performValidationWithError:]": 0x1abc622e0,
        "-[MIExecutableBundle codeSigningInfoByValidatingResources:performingOnlineAuthorization:ignoringCachedSigningInfo:checkingTrustCacheIfApplicable:skippingProfileIDValidation:error:]": 0x1abc48888,
    }
    bad = [n for n, a in want_syms.items() if sm.get(n) != a]
    check("InstalledContentLibrary symbols at expected addresses (codeSigningEnforcementIsDisabled 0x1abc27a3c, _validateSignatureAndCopyInfo 0x1abc61bd4, performValidation 0x1abc622e0)", not bad)
    return finish()


def finish():
    ok = sum(1 for _, c in results if c is True)
    bad = [d for d, c in results if c is False]
    sk = sum(1 for _, c in results if c is None)
    print("----")
    print("checks: %d ok, %d FAIL, %d skip" % (ok, len(bad), sk))
    if bad:
        print("FAILED:")
        for d in bad:
            print("  - " + d)
        return 1
    print("ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
