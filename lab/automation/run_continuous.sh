#!/bin/bash
# Continuous Jailbreak Research Runner
# Runs analysis scripts in loop, survives restarts via state files

set -euo pipefail

BASE_DIR="${NOBREAK_LEGACY_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
LOG_DIR="$BASE_DIR/logs"
SCRIPTS_DIR="$BASE_DIR/scripts"
PYTHON="/usr/bin/python3"

mkdir -p "$LOG_DIR"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" | tee -a "$LOG_DIR/continuous.log"
}

run_analysis() {
    local script="$1"
    local name="$2"
    
    log "▶️ Starting $name..."
    if "$PYTHON" "$SCRIPTS_DIR/$script" 2>&1 | tee -a "$LOG_DIR/$name.log"; then
        log "✅ $name completed"
        return 0
    else
        log "❌ $name failed (exit code: ${PIPESTATUS[0]})"
        return 1
    fi
}

run_monitor() {
    log "🔍 Running iOS monitor..."
    "$PYTHON" "$BASE_DIR/automation/monitor_ios.py" 2>&1 | tee -a "$LOG_DIR/monitor.log"
}

# Check if we're in the maintenance window (2:00-7:00)
check_maintenance() {
    local hour=$(date '+%H')
    if [[ $hour -ge 2 && $hour -lt 7 ]]; then
        log "🌙 Maintenance window (2:00-7:00). Sleeping until 7:00..."
        local secs=$(( (7 - hour) * 3600 + (60 - $(date '+%M')) * 60 ))
        sleep "$secs"
    fi
}

# Main loop
log "🚀 Starting continuous jailbreak research"
log "📁 Base dir: $BASE_DIR"

# Initial state
log "📊 Initial status:"
ls -la "$BASE_DIR/data/"
ls -la "$BASE_DIR/findings/" 2>/dev/null || true

# Run initial analyses
log "🏁 Running initial analyses..."

run_analysis "analyze_sptm.py" "SPTM Analysis"
run_analysis "analyze_txm.py" "TXM Analysis"
run_analysis "diff_kernels.py" "Kernel Diff 27.3 vs 27.3.1"

run_monitor

# Main continuous loop
log "🔄 Entering continuous loop (checks every 30 min, sleeps 2-7am)"

while true; do
    check_maintenance
    
    log "⏰ Cycle start"
    
    # Re-run monitor (quick)
    run_monitor
    
    # Re-run kernel diff (in case new IPSW downloaded)
    run_analysis "diff_kernels.py" "Kernel Diff"
    
    # Sleep 30 minutes
    log "💤 Sleeping 30 minutes..."
    sleep 1800
done