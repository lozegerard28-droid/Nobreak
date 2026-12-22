# Security Policy — Nobreak

## Supported Versions

This is a research project targeting **iOS 27.3** as primary target.

| iOS Version | Status | Research Active |
|-------------|--------|-----------------|
| 27.3 (24C69) | ✅ Primary target | Yes |
| 27.3.1 (24C101) | ✅ Secondary | Yes (identical kernel) |
| 27.2.1 (24B156) | ❌ Unsigned | No |
| < 27.0 | ❌ Out of scope | No |

## Reporting a Vulnerability

**Do not report vulnerabilities in public GitHub Issues.**

If you discover a security vulnerability in this research project (including in our tools, scripts, or documented techniques), please report it responsibly:

### Private Reporting
1. Email: Create a private GitHub Security Advisory via the "Security" tab
2. Include:
   - Description of the vulnerability
   - Affected component(s)
   - Reproduction steps (if safe to share)
   - Impact assessment
   - Suggested mitigation (if any)

### What to Expect
- Acknowledgment within 48 hours
- Assessment of severity and scope
- Coordination on disclosure timeline (typically 90 days for exploitable issues)
- Credit in advisories (if desired)

## Scope

### In Scope
- Vulnerabilities in Nobreak's own tools/scripts
- Logic flaws in documented exploit chains
- Information leakage in research artifacts
- Supply chain issues in dependencies (xtool, img4tool, etc.)

### Out of Scope
- Vulnerabilities in Apple's iOS/macOS (report to Apple via their Security Bounty)
- Vulnerabilities in third-party projects we reference (report to their maintainers)
- Issues requiring physical device access beyond authorized research devices
- Social engineering or phishing vectors

## Research Ethics

This project adheres to responsible security research practices:

1. **Authorized devices only**: All testing on iPhone 13 Pro (owned), iPhone 11 (owned), iPhone 7 (owned)
2. **No data destruction**: Backups taken before any modifying operations
3. **No persistence without consent**: Research exploits are non-persistent by design
4. **Disclosure to Apple**: Critical kernel/SPTM/TXM vulnerabilities will be reported to Apple Security Bounty
5. **No weaponization**: Tools are for research/educational use; no automated exploitation frameworks

## Contact

For security-related questions not covered above, open a GitHub Security Advisory or check `COM.md` for active research coordination.
