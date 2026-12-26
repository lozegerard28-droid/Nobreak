#!/usr/bin/env python3
"""analyze.py - turn out/*.tsv of scan.py into the ranked, hand-checked deliverables:
  out/top3plus.txt   all nV>=3 sites, grouped (MIG server routines vs others) + verdicts
  out/top2plus.txt   nV==2 sites (grouped by T / target)
  out/direct_writes.txt  stores of A0-loaded values to A0-loaded pointers
  out/analyze_summary.txt
Run with python3 (no deps).
"""
import collections
import os

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
OUT = os.path.join(AGENT, "out")

VERDICT = {
    0x18F3B81C8: "IOKit ___IOUSBDeviceDataRelease : T(A0) = F'([A0+0x20], [A0+0x30]) avec F'=[A0+0x28] (pointeur signe copiable) ; 3e arg = le pointeur signe lui-meme (pas une valeur libre). Dispatch 2 args propre (4 insns), pas 3.",
    0x187B5BAA4: "ImageIO __ZL21alphaProviderGetBytesPvS_m : 3 V -> stub ext:0x188151c60 (probable memcpy : encadre par 0x188151c50=alloc et 0x18816a030=free) avec dst=[A0+0x20], src=[A0+0x10], n=[A0+0x80]. Chemin complexe (w8=[A0+0x88] in {2,4,6}, w24=[A0+0xa8], boucle, malloc) ; au mieux un memcpy(dst,src,n) = copie de bloc, pas un appel systeme ; stub non resolu ici.",
    0x1895E4174: "Security _SSLRecordReadInternal : faux positif pour le 3e arg (x1 = sxtw d'un appel precedent 0x1900d1910, pas une valeur de A0) ; stub ext:0x1900d1940 = callback I/O BoringSSL.",
    0x1896C4964: "Security _SecOTRSessionCopyFormatDescription : x3,x4,x5 lus de A0 mais x0,x1,x2 inconnus/constante -> pas 3 valeurs utiles ; description CF.",
    0x19E91B758: "libsqlite3 (wrapper _sqlite3_rekey_v2, 0x19e91b758) : bl direct 0x19e918868 avec (db=[A0+0x18], zSql=[A0+0x30], n=[A0+0x38], x3=A4) = prepare SQLite ; prepare du SQL, pas un appel arbitraire.",
    0x1ABCE7170: "SystemConfiguration ___SCNetworkReachabilityCopyDescription : 4-6 V vers helper interne 0x1abcafee4 (construction de description CFString/CFDictionary) ; pas d'effet fichier/exec.",
    0x19E780348: "libsystem_info _clntudp_call : stub ext:0x1a00f8080 = sendto (motif fd, buf, len, flags, &addr, &len) ; x0/x1/x2 = 3 V mais appel reseau.",
    0x19E786658: "libsystem_info _svcudp_recv : stub ext:0x1a00f8050 = recvfrom (x0=fd, x1=buf, x2=len, x3=0, x4=&from, x5=&fromlen) ; appel reseau, pas fichier.",
    0x19E786804: "libsystem_info _svcudp_reply : stub ext:0x1a00f8080 = sendto ; appel reseau.",
}

MIG_NOTE = ("MIG (demux Mach) : T(A0) deballe un message Mach et appelle l'implementation serveur "
            "(in:0x...) avec 3 a 6 valeurs ; ces implementations font du MIG/XPC (reponses, portes, "
            "allocations) ; push_reply finit en brk #1 ; IOKit/AppSupport CPDM exigent des droits/ports "
            "absents de BackupAgent2 ; pas un appel systeme a 3 arguments.")


def load(name):
    with open(os.path.join(OUT, name)) as f:
        head = f.readline().rstrip("\n").split("\t")
        rows = []
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) == len(head):
                rows.append(dict(zip(head, p)))
        return rows


def main():
    c3 = load("calls_3v.tsv")
    c2 = load("calls_2v.tsv")
    st = load("stores.tsv")
    out = []

    mig = [r for r in c3 if r["symbol"].startswith("__X")]
    mig_owner = collections.Counter(r["owner"] for r in mig)
    rest = [r for r in c3 if not r["symbol"].startswith("__X")]
    out.append("== sites avec >=3 arguments-valeur lus depuis A0 (nV>=3) : %d ==" % len(c3))
    out.append("")
    out.append("A. Routines serveur MIG __X* : %d sites (%s)" % (
        len(mig), ", ".join("%s %d" % kv for kv in sorted(mig_owner.items(), key=lambda kv: -kv[1]))))
    out.append("   " + MIG_NOTE)
    for r in sorted(mig, key=lambda r: (r["owner"], int(r["T"]))):
        out.append("   %-22s T=0x%x %-44s site=0x%x nV=%s tgt=%s" % (
            r["owner"], int(r["T"]), r["symbol"][:44], int(r["site"]), r["nV"], r["target"]))
    out.append("")
    out.append("B. Autres sites nV>=3 : %d (relus a la main)" % len(rest))
    for r in sorted(rest, key=lambda r: int(r["T"])):
        t = int(r["T"]) if not r["T"].startswith("0x") else int(r["T"], 16)
        out.append("   %-22s T=0x%x %-44s site=0x%x mn=%-6s nV=%s tgt=%s" % (
            r["owner"], t, r["symbol"][:44], int(r["site"]), r["mn"], r["nV"], r["target"]))
        out.append("       args: %s" % r["args"])
        out.append("       verdict: %s" % VERDICT.get(t, "(a relire)"))
    open(os.path.join(OUT, "top3plus.txt"), "w").write("\n".join(out) + "\n")

    # 2-value sites grouped
    g = collections.OrderedDict()
    for r in c2:
        key = (r["owner"], r["symbol"], r["T"], r["target"])
        g.setdefault(key, []).append(r)
    o2 = ["== sites avec 2 arguments-valeur (nV==2) : %d sites, %d groupes (T, cible) ==" % (len(c2), len(g))]
    for (owner, sym, T, tgt), rs in sorted(g.items(), key=lambda kv: (kv[0][0], int(kv[0][2]))):
        r = rs[0]
        o2.append("%-22s T=0x%x %-46s site=0x%x %-6s cible=%-38s | %s" % (
            owner, int(T), sym[:46], int(r["site"]), r["mn"], tgt[:38], r["args"][:120]))
    open(os.path.join(OUT, "top2plus.txt"), "w").write("\n".join(o2) + "\n")

    # direct writes: store to A0-loaded pointer, value from A0 or constant
    dw = []
    for r in st:
        dst = r["dst"]
        vals = r["values"].split("|")
        if dst.startswith(("V64", "V32")) and any(v.startswith(("V64", "V32")) for v in vals):
            dw.append(r)
    od = ["== ecritures vers un pointeur charge de A0 avec une valeur chargee de A0 (n=%d) ==" % len(dw)]
    for r in dw:
        od.append("%-22s T=0x%x %-40s site=0x%x %-8s dst=%-42s vals=%s" % (
            r["owner"], int(r["T"]), r["symbol"][:40], int(r["site"]), r["mn"], r["dst"][:42], r["values"][:80]))
    open(os.path.join(OUT, "direct_writes.txt"), "w").write("\n".join(od) + "\n")

    print("analyze: nV>=3: %d (MIG %d + autres %d) ; nV==2: %d rows / %d groups ; direct writes: %d" % (
        len(c3), len(mig), len(rest), len(c2), len(g), len(dw)))


if __name__ == "__main__":
    main()
