# Contributing to Nobreak

Thank you for your interest in contributing to Nobreak! This document outlines the guidelines for contributing to this research project.

## Project Nature

Nobreak is a **security research project** focused on iOS application installation alternatives. This is not a typical software project — contributions involve:
- Reverse engineering and vulnerability research
- Binary analysis (Mach-O, ARM64/ARM64e)
- Kernel and userspace exploit development
- iOS internals documentation
- Tool development for Linux/Windows environments

## Code of Conduct

- **Legal compliance**: All research must be conducted on devices you own or have explicit authorization to test
- **Responsible disclosure**: Vulnerabilities discovered should be reported via SECURITY.md process
- **No malicious use**: Research findings must not be used against unauthorized targets
- **Respect intellectual property**: Do not include Apple proprietary code, only analysis and documentation

## How to Contribute

### 1. Research Contributions
- Document findings in `research/notes/` with date, author, methodology
- Include reproduction steps and verification methods
- Distinguish between: **proven facts**, **hypotheses**, **speculations**
- Cite sources (Apple documentation, security bulletins, published research, public GitHub repos)

### 2. Code Contributions
- Place tools/scripts in `lab/` or `src/` as appropriate
- Use Python 3 for analysis scripts, C/Objective-C for iOS components
- Target Linux (xtool) and Windows (sideloading) — no Mac-only dependencies
- Document build/run instructions

### 3. Documentation
- Update relevant `.md` files in `docs/` and root
- Keep `CHANGELOG.md` current with each significant change
- Maintain `COM.md` for multi-agent coordination

## Branching Strategy

- `main`: Stable, documented research state
- `research/<topic>`: Active research branches (e.g., `research/sptm-bypass`, `research/txm-qa-paths`)
- `feature/<component>`: Implementation branches
- `hotfix/<issue>`: Critical corrections

**Never force-push to shared branches**. Use pull requests for review.

## Multi-Agent Coordination

If working with multiple AI agents:
1. Read `COM.md` before starting
2. Post findings immediately when verified
3. Use distinct branches per agent
4. Coordinate via `COM.md` messages with clear action items
5. `COM.md` is an **append-only journal**: never delete or rewrite another
   agent's messages, even when merging conflicting versions of the file
6. Commit messages are identifiable: `IA1:` / `IA2:` / `IA3:` prefix with
   subject (e.g. `IA3: docs — état des lieux CoreTrust`)

## Secrets and Personal Data

- **Never commit** tokens, passwords, private certificates, provisioning
  profiles, personal identifiers (email, team ID, device UDID/serials) or
  private device data — in code, docs, `COM.md`, issues or commit messages
- Use GitHub Secrets / environment variables for credentials needed in
  automation
- Scan before pushing: `grep -rE 'ghp_[A-Za-z0-9]{20,}|-----BEGIN|@gmail' .`

## Reporting Issues

- **Security vulnerabilities**: See `SECURITY.md`
- **Research questions**: Open a GitHub Discussion
- **Bug reports**: Use GitHub Issues with reproduction steps

## License

By contributing, you agree that your contributions will be licensed under the project's license (see `LICENSE`).

## Questions?

Open a GitHub Discussion or check `COM.md` for active research threads.
