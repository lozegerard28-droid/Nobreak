#!/usr/bin/env python3
"""enum_montages.py - énumération symbolique des montages possibles avec le vrai R.

Modèle (sémantique exacte des cibles 27.3, cf. RAPPORT) :
  R (vrai) : fn=[p+0x10] ; r = fn(p, x1, x2, x3) ; [p+0x20] = r
  A (_Launch): fn=[p+0x10] (si 0 -> ret 0) ; r = fn([p+0x18], [p+0x20], x2, x3) ;
               [p+0x28] = (w0(r)==0) | low32(old)  (store 32 bits : pointeur détruit)
  C (IOKit)  : fn=[p+0x28] ; r = fn([p+0x20], [p+0x30], fn, x3)
  T (unixClose): arg0=[P+0x68], arg1=[P+0x58] ; slot(arg0, arg1, x2) ; zéroïse P..P+0xbf
                 (les cases [P+0xa0], [P+0x10], [P+0x30] doivent être 0 ; bit31 de [P+0x18]
                  hors modèle ici)
  OPEN      : open(path, flags) -> 'FD' si path == 'STR' (ou 'A0STR') et flags == 'K' ; sinon 'ERR'
  FN2       : cible finale choisie (close/fchmod/write/ftruncate/...) ; enregistre ses arguments.

Question : existe-t-il un montage (affectation des cases de A0 + cibles xSqllog/xLog +
décalage pLogArg) où, après la capture du fd (R stocke le retour de open dans une case),
un 2e appel donne DEUX arguments choisis a0=fd_capturé ET a1=constante choisie ?

Le script :
  1. énumère les affectations des cases A0+0x10..0x38 (valeurs : 0, A, C, R, OPEN, FN2, STR, K) ;
  2. simule l'appel 1 (xSqllog = R/A/C, pSqllogArg = A0) ; garde les états où 'FD' apparaît ;
  3. pour chaque état, essaie l'appel 2 (xLog = T/A/C/R avec pLogArg = A0+d, d = -0x48..0x38) ;
  4. classe les appels FN2 obtenus : (a0 == FD) et (a1 choisi ?= K/STR).
Sortie : out/enum_montages.txt ; exit 0 si l'assertion « aucun montage à 2 args choisis » tient.
"""
import itertools, os, sys

DOM = ('0', 'A', 'C', 'R', 'OPEN', 'FN2', 'STR', 'K')
CELLS = (0x10, 0x18, 0x20, 0x28, 0x30, 0x38)
DELTAS = tuple(range(-0x48, 0x40, 8))


class Crash(Exception):
    pass


class State:
    __slots__ = ('m', 'calls')

    def __init__(self, m=None, calls=None):
        self.m = dict(m) if m is not None else {}
        self.calls = list(calls) if calls is not None else []

    def get(self, off):
        if off < 0:
            return '0'          # zone sous A0 supposée nulle (cells zéroïse)
        return self.m.get(off, '0')

    def set(self, off, v):
        if off >= 0:
            self.m[off] = v


def call(fn, args, st, depth):
    if depth > 6:
        raise Crash()
    if fn == '0':
        raise Crash()
    if fn == 'A':
        return dispA(args, st, depth)
    if fn == 'C':
        return dispC(args, st, depth)
    if fn == 'R':
        return dispR(args, st, depth)
    if fn == 'OPEN':
        if (args[0] == 'STR' and args[1] == 'K'):
            return 'FD'
        return 'ERR'
    if fn == 'FN2':
        st.calls.append(('FN2', args))
        return 'OK'
    raise Crash()


def dispR(args, st, depth):
    p = args[0]
    if not isinstance(p, int):
        raise Crash()
    fn = st.get(p + 0x10)
    r = call(fn, (p, args[1], args[2], args[3]), st, depth + 1)
    st.set(p + 0x20, r)
    return r


def dispA(args, st, depth):
    p = args[0]
    if not isinstance(p, int):
        raise Crash()
    fn = st.get(p + 0x10)
    if fn == '0':
        return '0'
    a0 = st.get(p + 0x18)
    a1 = st.get(p + 0x20)
    r = call(fn, (a0, a1, args[2], args[3]), st, depth + 1)
    old = st.get(p + 0x28)
    r0 = (r == '0')
    if old == '0':
        st.set(p + 0x28, 'BIT1' if r0 else '0')
    else:
        st.set(p + 0x28, 'BITG')     # store 32 bits : pointeur détruit
    return r


def dispC(args, st, depth):
    p = args[0]
    if not isinstance(p, int):
        raise Crash()
    fn = st.get(p + 0x28)
    a0 = st.get(p + 0x20)
    a1 = st.get(p + 0x30)
    return call(fn, (a0, a1, fn, args[3]), st, depth + 1)


def dispT(args, st, depth, P):
    # cases de contrôle hors A0 (P < 0) ou nulles dans A0
    for off in (P + 0xa0, P + 0x10, P + 0x30):
        if off >= 0 and st.get(off) != '0':
            raise Crash()
    arg0 = st.get(P + 0x68)
    arg1 = st.get(P + 0x58)
    if arg0 != '0':
        # le slot aSyscall.munmap (réécrit par le payload) = FN2
        st.calls.append(('T', (arg0, arg1, args[2])))
    # zéroïse P..P+0xbf (dans A0 seulement)
    for off in list(st.m):
        if P <= off <= P + 0xbf:
            st.m[off] = '0'
    return '0'


def sim_call1(assign, target):
    st = State({0x00: '0', 0x08: '0'})
    for c, v in zip(CELLS, assign):
        st.m[c] = v
    try:
        call(target, (0, 'DB', 'ZEXP', 'ONE'), st, 0)
    except Crash:
        return None
    return st


def fd_where(st):
    return [off for off, v in st.m.items() if v == 'FD']


def sim_call2(st0, xtarget, delta):
    st = State(st0.m, st0.calls)
    P = delta
    try:
        if xtarget == 'T':
            dispT(('P', 'RC', 'ZMSG'), st, 0, P)
        else:
            call(xtarget, (P, 'RC', 'ZMSG', 'X3'), st, 0)
    except Crash:
        return None
    return st


def main():
    res = []
    n_cap = 0
    n_arg0_fd = 0
    best2 = []
    arg1_vals = {}
    seen_shapes = {}
    for target in ('R', 'A', 'C'):
        for assign in itertools.product(DOM, repeat=len(CELLS)):
            st = sim_call1(assign, target)
            if st is None:
                continue
            fw = fd_where(st)
            if not fw:
                continue
            n_cap += 1
            shape = (target, assign, tuple(fw), tuple(st.m.get(c, '0') for c in CELLS))
            for xt in ('T', 'A', 'C', 'R'):
                for d in DELTAS:
                    st2 = sim_call2(st, xt, d)
                    if st2 is None:
                        continue
                    for c in st2.calls:
                        kind, args = c
                        if kind == 'T':
                            a0, a1 = args[0], args[1]
                        elif kind == 'FN2':
                            a0, a1 = args[0], args[1]
                        else:
                            continue
                        if a0 == 'FD':
                            n_arg0_fd += 1
                            arg1_vals[a1] = arg1_vals.get(a1, 0) + 1
                            if a1 in ('K', 'STR'):
                                best2.append((shape, xt, d, c))
                            key = (a1,)
                            if key not in seen_shapes:
                                seen_shapes[key] = (shape, xt, d, c)
    lines = []
    lines.append('montages enumeres : %d affectations x 3 cibles xSqllog' % (len(DOM) ** len(CELLS) * 3))
    lines.append('etats avec FD capture apres appel 1 : %d' % n_cap)
    lines.append('appels 2e (FN2 ou T) avec a0 == FD : %d' % n_arg0_fd)
    lines.append('valeurs de a1 observees quand a0 == FD : %s' % sorted(arg1_vals.items()))
    lines.append('montages avec a0 == FD ET a1 choisi (K/STR) : %d' % len(best2))
    for k, (shape, xt, d, c) in sorted(seen_shapes.items()):
        lines.append('  exemple a1=%s : appel1=%s affect=%s -> xLog=%s P=A0%+d -> %s %s'
                     % (k[0], shape[0], dict(zip([hex(x) for x in CELLS], shape[1])), xt, d, c[0], c[1]))
    out = '\n'.join(lines) + '\n'
    os.makedirs(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'out'), exist_ok=True)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'out', 'enum_montages.txt'), 'w').write(out)
    print(out)
    ok = (len(best2) == 0 and n_arg0_fd > 0)
    print('ASSERT aucun montage a 2 arguments choisis (a0=fd, a1=choisi) : %s' % ('OK' if len(best2) == 0 else 'VIOLE'))
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
