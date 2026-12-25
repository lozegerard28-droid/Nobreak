#!/usr/bin/env python3
"""patch_xlog.py - lab-only instrumentation for the xLog-route experiment
(agents/xlog-lab).  Applied to the sqlite3.c already patched by
patch_sim_xz + patch_f + dbg_patch + patch_arb + patch_jop.

Additions (trace-only + address accessors; no behaviour change):
  - nb_xlog_cfg_xlog(), nb_xlog_cfg_plogarg(), nb_xlog_cfg_xtest(),
    nb_xlog_cfg_blocal(): return the addresses of the real fields of
    sqlite3Config in this binary (non-PIE, fixed);
  - NBXLOG_LOG / NBXLOG_RENDER traces (enabled by env NB_XLOG_TRACE=1,
    variable nb_xlog_trace defined in sim_xlog.c).

Usage: python3 patch_xlog.py <in.c> <out.c>
"""
import pathlib
import sys

src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
s = src.read_text()


def rep(old, new):
    global s
    n = s.count(old)
    assert n == 1, (n, old[:120])
    s = s.replace(old, new)


# 1) address accessors + trace in renderLogMsg
rep(
    """static void renderLogMsg(int iErrCode, const char *zFormat, va_list ap){
  StrAccum acc;                          /* String accumulator */
  char zMsg[SQLITE_MAX_LOG_MESSAGE];     /* Complete log message */

  sqlite3StrAccumInit(&acc, 0, zMsg, sizeof(zMsg), 0);
  sqlite3_str_vappendf(&acc, zFormat, ap);
  sqlite3GlobalConfig.xLog(sqlite3GlobalConfig.pLogArg, iErrCode,
                           sqlite3StrAccumFinish(&acc));
}
""",
    """/* ---- xlog-lab accessors (lab only) ---- */
void *nb_xlog_cfg_xlog(void){ return (void *)&sqlite3GlobalConfig.xLog; }
void *nb_xlog_cfg_plogarg(void){ return (void *)&sqlite3GlobalConfig.pLogArg; }
void *nb_xlog_cfg_xtest(void){ return (void *)&sqlite3GlobalConfig.xTestCallback; }
void *nb_xlog_cfg_blocal(void){ return (void *)&sqlite3GlobalConfig.bLocaltimeFault; }

static void renderLogMsg(int iErrCode, const char *zFormat, va_list ap){
  StrAccum acc;                          /* String accumulator */
  char zMsg[SQLITE_MAX_LOG_MESSAGE];     /* Complete log message */

  sqlite3StrAccumInit(&acc, 0, zMsg, sizeof(zMsg), 0);
  sqlite3_str_vappendf(&acc, zFormat, ap);
  {
    char *zM = sqlite3StrAccumFinish(&acc);
    extern int nb_xlog_trace;
    if( nb_xlog_trace ){
      fprintf(stderr, "NBXLOG_RENDER rc=%d xLog=%p pLogArg=%p zMsg=%.110s\\n",
              iErrCode, (void *)sqlite3GlobalConfig.xLog,
              sqlite3GlobalConfig.pLogArg, zM ? zM : "(null)");
    }
    sqlite3GlobalConfig.xLog(sqlite3GlobalConfig.pLogArg, iErrCode, zM);
  }
}
""",
)

# 2) trace at sqlite3_log entry
rep(
    """SQLITE_API void sqlite3_log(int iErrCode, const char *zFormat, ...){
  va_list ap;                             /* Vararg list */
  if( sqlite3GlobalConfig.xLog ){
""",
    """SQLITE_API void sqlite3_log(int iErrCode, const char *zFormat, ...){
  va_list ap;                             /* Vararg list */
  {
    extern int nb_xlog_trace;
    if( nb_xlog_trace ){
      fprintf(stderr, "NBXLOG_LOG rc=%d xLog=%p pLogArg=%p fmt=%.90s\\n",
              iErrCode, (void *)sqlite3GlobalConfig.xLog,
              sqlite3GlobalConfig.pLogArg, zFormat ? zFormat : "(null)");
    }
  }
  if( sqlite3GlobalConfig.xLog ){
""",
)

dst.write_text(s)
print("wrote", dst)
