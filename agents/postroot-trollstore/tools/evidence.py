#!/usr/bin/env python3
"""Dump the raw static evidence used by postroot-trollstore (no device).

Prints: the exact BackupAgent2 / backupd entitlements of interest, the extracted
27.3 binaries with sha256, key symbol addresses (LIEF, if available) and the
presence of the quoted strings in each binary.
"""
import hashlib
import os
import plistlib

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(AGENT))
EXTRACT = os.environ.get("EXTRACT_DIR", "/tmp/postroot-trollstore")
ENV = os.path.join(REPO, "lab", "backupd", "env")

KEYS_BA = ["com.apple.private.mobileinstall.allowedSPI", "com.apple.rootless.install",
           "com.apple.private.security.datavault.controller",
           "com.apple.private.coreservices.canmaplsdatabase", "com.apple.private.mis.profiles.write",
           "com.apple.private.InstallCoordination.allowed"]
KEYS_BD = KEYS_BA + ["com.apple.appstored.coordinate-apps", "com.apple.private.appstored"]

STRINGS = {
    "ios/InstalledContentLibrary": [
        "Code signing enforcement is disabled.",
        "amfi_interface_query_bootarg_state returned error %s",
        "Pref set to ignore code signing enforcement boot-args",
        "INTERNAL-ONLY BEHAVIOR: allowing bundle at %@ despite its ad-hoc signature because boot-args allow it to be runnable.",
        "Locally signed apps are unrestricted because boot-args are set",
        "In test mode, forcing code signing enforcement to be enabled",
        "Allowing possibly ad-hoc signed binary at path %@ because we're running in test mode",
        "Skipping macho file not runnable failure during test mode",
        "com.apple.installd.testMode",
    ],
    "rootfs/24C69__iPhone14,2/usr/libexec/installd": [
        "_validateBundle:validatingResources:performingOnlineAuthorization:checkingTrustCacheIfApplicable:allowingFreeProfileValidation:skippingProfileIDValidation:error:",
        "ApplicationVerificationFailed",
        "Process %@ is required to have an entitlement named \"%@\" with an array containing \"%@\" to call the MobileInstallation SPI.",
        "_ValidateMIAllowedSPIEntitlement",
        "System app upgrade is missing upgrade entitlement (disable code signing enforcement via boot-args to avoid this).",
        "Can't set test flags because installd is not in test mode.",
        "com.apple.mobile.installd",
    ],
    "ios/MobileInstallation": [
        "MIInstallerClient", "MobileInstallationSetTestMode", "MobileInstallationGetTestModeEnabled",
        "MobileInstallationCopyInstalledDeveloperAppsForLaunchServices", "com.apple.mobile.installd",
    ],
    "ios/libmis.dylib": [
        "_MISValidateSignatureAndCopyInfo", "_MISValidateSignature",
        "_SecStaticCodeCheckValidityWithErrors", "_amfi_developer_mode_status",
        "A valid provisioning profile for this executable was not found.",
    ],
}
SYMS = [
    "-[MIDaemonConfiguration codeSigningEnforcementIsDisabled]",
    "+[MICodeSigningVerifier _validateSignatureAndCopyInfoForURL:withOptions:error:]",
    "-[MICodeSigningVerifier performValidationWithError:]",
    "-[MICodeSigningVerifier allowAdhocSigning]",
    "-[MICodeSigningVerifier setAllowAdhocSigning:]",
    "-[MIExecutableBundle codeSigningInfoByValidatingResources:performingOnlineAuthorization:ignoringCachedSigningInfo:checkingTrustCacheIfApplicable:skippingProfileIDValidation:error:]",
]


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def main():
    for fn, keys in (("entitlements-BackupAgent2-27.3.plist", KEYS_BA),
                     ("entitlements-backupd-27.3.plist", KEYS_BD)):
        d = plistlib.load(open(os.path.join(ENV, fn), "rb"))
        print("== %s (%d keys)" % (fn, len(d)))
        for k in keys:
            print("  %s = %r" % (k, d.get(k, "<absent>")))
        cls = sorted(k.rsplit(".", 1)[1] for k in d if k.startswith("com.apple.private.security.storage."))
        print("  storage classes (%d): %s" % (len(cls), ", ".join(cls)))
    print()
    for rel, strs in STRINGS.items():
        p = os.path.join(EXTRACT, rel)
        if not os.path.isfile(p):
            print("== %s : MISSING" % rel)
            continue
        data = open(p, "rb").read()
        print("== %s  sha256=%s  size=%d" % (rel, sha(p), len(data)))
        for s in strs:
            print("  [%s] %s" % ("yes" if s.encode() in data else "NO ", s))
    print()
    p = os.path.join(EXTRACT, "ios/InstalledContentLibrary")
    try:
        import lief
    except Exception as e:
        print("LIEF unavailable: %s" % e)
        return
    if not os.path.isfile(p):
        print("InstalledContentLibrary missing")
        return
    b = lief.parse(p)
    sm = {s.name: s.value for s in b.symbols if s.value}
    print("== InstalledContentLibrary imagebase %#x" % b.imagebase)
    for n in SYMS:
        print("  %#x %s" % (sm.get(n, 0), n))


if __name__ == "__main__":
    main()
