#!/usr/bin/env python3
"""
iOS Release Monitor for Jailbreak Research
Checks for:
- New iOS beta releases (27.4 beta 2, etc.)
- CVE publications (Apple security updates)
- GitHub commits (TrollStore, hotd0g, palera1n, etc.)
- ipsw.me signature status
"""

import os
import json
import subprocess
import time
import urllib.request
from pathlib import Path
from datetime import datetime

LOG_FILE = Path(os.environ.get('NOBREAK_LEGACY_ROOT', '.') + '/logs/monitor.log')
STATE_FILE = Path(os.environ.get('NOBREAK_LEGACY_ROOT', '.') + '/state/monitor_state.json')

def log(msg: str):
    timestamp = datetime.now().isoformat()
    line = f"[{timestamp}] {msg}"
    print(line)
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(LOG_FILE, 'a') as f:
        f.write(line + '\n')

def load_state():
    if STATE_FILE.exists():
        with open(STATE_FILE) as f:
            return json.load(f)
    return {}

def save_state(state):
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(STATE_FILE, 'w') as f:
        json.dump(state, f, indent=2)

def check_ipsw_signature(device='iPhone14,2'):
    """Check which iOS versions are still signed for iPhone 13 Pro."""
    try:
        url = f'https://api.ipsw.me/v4/device/{device}'
        req = urllib.request.Request(url, headers={'User-Agent': 'JailbreakResearch/1.0'})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
        
        signed = []
        for fw in data.get('firmwares', []):
            if fw.get('signed'):
                signed.append({
                    'version': fw['version'],
                    'build': fw['buildid'],
                    'released': fw['releasedate'],
                    'url': fw['url']
                })
        return signed
    except Exception as e:
        log(f"❌ ipsw.me check failed: {e}")
        return []

def check_github_repos():
    """Check key repos for new commits/releases."""
    repos = [
        'opa334/Dopamine',
        'opa334/TrollStore',
        'lostfnm/hotd0g',
        'palera1n/palera1n',
        'tihmstar/img4tool',
        'blacktop/ipsw',
        'ChOma/TrollStore27',
    ]
    
    updates = []
    for repo in repos:
        try:
            url = f'https://api.github.com/repos/{repo}/commits?per_page=1'
            req = urllib.request.Request(url, headers={'User-Agent': 'JailbreakResearch/1.0'})
            with urllib.request.urlopen(req, timeout=10) as resp:
                commits = json.loads(resp.read().decode())
            if commits:
                latest = commits[0]
                updates.append({
                    'repo': repo,
                    'sha': latest['sha'][:8],
                    'message': latest['commit']['message'][:100],
                    'date': latest['commit']['author']['date'],
                    'author': latest['commit']['author']['name']
                })
        except Exception as e:
            log(f"❌ GitHub check {repo} failed: {e}")
    
    return updates

def check_apple_cve():
    """Check Apple security updates for new CVEs."""
    try:
        url = 'https://support.apple.com/en-us/HT201222'
        req = urllib.request.Request(url, headers={'User-Agent': 'JailbreakResearch/1.0'})
        with urllib.request.urlopen(req, timeout=10) as resp:
            content = resp.read().decode()
        
        # Look for iOS 27 entries
        lines = content.split('\n')
        ios27_entries = []
        for line in lines:
            if 'iOS 27' in line or 'iOS 26' in line:
                ios27_entries.append(line.strip())
        return ios27_entries
    except Exception as e:
        log(f"❌ Apple CVE check failed: {e}")
        return []

def main():
    log("🔍 Starting iOS monitor check")
    state = load_state()
    
    # 1. Check ipsw.me signatures
    log("📱 Checking ipsw.me signatures...")
    signed = check_ipsw_signature()
    prev_signed = state.get('signed_versions', [])
    
    for fw in signed:
        key = f"{fw['version']} ({fw['build']})"
        if key not in prev_signed:
            log(f"🆕 NEW SIGNED: {fw['version']} build {fw['build']} - {fw['url']}")
    
    state['signed_versions'] = [f"{fw['version']} ({fw['build']})" for fw in signed]
    state['last_ipsw_check'] = datetime.now().isoformat()
    
    # 2. Check GitHub repos
    log("📦 Checking GitHub repos...")
    updates = check_github_repos()
    prev_commits = state.get('github_commits', {})
    
    for update in updates:
        repo = update['repo']
        sha = update['sha']
        if prev_commits.get(repo) != sha:
            log(f"🆕 NEW COMMIT: {repo} - {sha} - {update['message']}")
            prev_commits[repo] = sha
    
    state['github_commits'] = prev_commits
    
    # 3. Check Apple CVEs
    log("🛡️ Checking Apple security updates...")
    cve_entries = check_apple_cve()
    prev_cve = state.get('cve_entries', [])
    new_cve = [e for e in cve_entries if e not in prev_cve]
    for entry in new_cve:
        log(f"🆕 NEW CVE ENTRY: {entry}")
    state['cve_entries'] = cve_entries
    
    state['last_check'] = datetime.now().isoformat()
    save_state(state)
    
    log("✅ Monitor check complete")
    
    # Print summary
    print("\n📊 MONITOR SUMMARY")
    print(f"   Signed iOS versions: {len(signed)}")
    for fw in signed:
        key = f"{fw['version']} ({fw['build']})"
    status = 'NEW' if key not in prev_signed else 'known'
    print(f"      {fw['version']} ({fw['build']}) - {status}")
    print(f"   GitHub updates: {sum(1 for r, s in prev_commits.items() if s != state.get('github_commits', {}).get(r))}")
    print(f"   New CVE entries: {len(new_cve)}")

if __name__ == '__main__':
    main()