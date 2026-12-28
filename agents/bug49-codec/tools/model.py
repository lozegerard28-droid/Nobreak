#!/usr/bin/env python3
"""model.py - simulateur Python du chemin bug 49 (SQLite 3.54.0, FTS3/FTS4 NEAR)

Reproduit fidelement (source sqlite3.c 3.54.0) :
  - sqlite3Fts3PutVarint / GetVarint  (varints FTS3 : 7 bits, poids faible d'abord)
  - fts3PoslistPhraseMerge(pp, nToken, isSaveLeft, isExact, pp1, pp2)
  - fts3PoslistMerge(pp, pp1, pp2)  (avec .colcopy : copies de column-lists)
  - fts3PoslistNearMerge(pp, aTmp, nRight, nLeft, pp1, pp2)
Le modele travaille sur des octets (bytes) : pp1/pp2 = position-list (bytes,
terminees ou non par des octets de structure). Les valeurs i64 sont en
complement a deux (wrap 64 bits) comme le binaire x86_64.

Validation : tools/check_model.py rejoue le PoC amont 2.2 et compare aux traces
de sqlite3_trace_asan (logs/stock.err).
"""
MASK64 = (1 << 64) - 1
POS_END = 0
POS_COLUMN = 1
END_COL = 0x7FFFFFFF   # iCol1 = 0x7fffffff quand *p == POS_END
POSLIST_END = (1 << 63) - 1   # POSITION_LIST_END = LARGEST_INT64


def read_next_pos(buf, pos, cur):
    """fts3ReadNextPos : (*pp)&0xFE -> lecture delta, pi += iVal - 2 ; sinon END."""
    if (buf[pos] if pos < len(buf) else 0) & 0xFE:
        v, pos = get_varint(buf, pos)
        cur = s64(cur + s64(v) - 2)
        return cur, pos
    return POSLIST_END, pos


def s64(x):
    x &= MASK64
    return x - (1 << 64) if x >= (1 << 63) else x


def u64(x):
    return x & MASK64


# ---------------------------------------------------------------- varints
def put_varint(v):
    """sqlite3Fts3PutVarint (v: entier non signe 0..2^64-1)."""
    v = u64(v)
    out = bytearray()
    while True:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
        if v == 0:
            break
    out[-1] &= 0x7F
    return bytes(out)


def get_varint(buf, pos):
    """sqlite3Fts3GetVarintU : renvoie (valeur u64, nouvelle position)."""
    v = buf[pos]
    pos += 1
    if (v & 0x80) == 0:
        return v, pos
    a = v
    shift = 7
    mask = 0x4000
    m1 = 0x7F
    m2 = 0x200000
    # etapes 2..4 (comme GETVARINT_STEP)
    a = (a & 0x7F) | (buf[pos] << 7)
    pos += 1
    if a & 0x4000 == 0:
        return a, pos
    a = (a & 0x3FFF) | (buf[pos] << 14)
    pos += 1
    if a & 0x200000 == 0:
        return a, pos
    a = (a & 0x1FFFFF) | (buf[pos] << 21)
    pos += 1
    if a & 0x10000000 == 0:
        return a, pos
    b = a & 0x0FFFFFFF
    for shift in range(28, 64, 7):
        c = buf[pos]
        pos += 1
        b += (c & 0x7F) << shift
        if (c & 0x80) == 0:
            break
    return b & MASK64, pos


def get_delta_varint(buf, pos, val):
    """fts3GetDeltaVarint : *pVal += iVal (i64)."""
    v, pos = get_varint(buf, pos)
    return s64(val + s64(v)), pos


def skip_poslist(buf, pos):
    """fts3PoslistCopy(0, &p) : avance jusqu'au 0x00 de fin de position-list
    (ou jusqu'a la fin du tampon). Renvoie la position apres le 0x00."""
    c = 0
    n = len(buf)
    while pos < n and (buf[pos] | c) != 0:
        c = buf[pos] & 0x80
        pos += 1
    if pos < n:
        pos += 1  # pEnd++ (passe le 0x00)
    return pos


def skip_columnlist(buf, pos):
    """fts3ColumnlistCopy(0, &p) : avance jusqu'au 0x00 ou 0x01 terminateur
    (sans le consommer)."""
    c = 0
    n = len(buf)
    while pos < n and (0xFE & (buf[pos] | c)) != 0:
        c = buf[pos] & 0x80
        pos += 1
    return pos


class Event:
    def __init__(self, **kw):
        self.__dict__.update(kw)

    def __repr__(self):
        return "Event(%s)" % ", ".join("%s=%r" % (k, v) for k, v in sorted(self.__dict__.items()))


def put_col_number(out, iCol):
    if iCol:
        out += bytes([0x01]) + put_varint(u64(iCol))
    return out


def phrase_merge(list1, list2, nToken, isSaveLeft, isExact=0, events=None, tag="PM"):
    """fts3PoslistPhraseMerge. Renvoie (out_bytes, ok) ; ok=0 si rien ecrit.
    list1/list2 : position-lists (bytes) ; ils ne sont pas modifies ici."""
    p = bytearray()
    n1 = len(list1)
    n2 = len(list2)
    pos1 = 0
    pos2 = 0

    def cur(b, i):
        return b[i] if i < len(b) else 0

    iCol1 = 0
    iCol2 = 0
    if cur(list1, 0) == POS_COLUMN:
        v, np = get_varint(list1, 1)
        iCol1 = s64(v) if v < (1 << 31) else (v & 0x7FFFFFFF)
        pos1 = np
        if iCol1 == 0:
            return b"", 0
    if cur(list2, 0) == POS_COLUMN:
        v, np = get_varint(list2, 1)
        iCol2 = s64(v) if v < (1 << 31) else (v & 0x7FFFFFFF)
        pos2 = np
        if iCol2 == 0:
            return b"", 0

    while True:
        if iCol1 == iCol2:
            iPrev = 0
            if iCol1:
                p += bytes([0x01]) + put_varint(u64(iCol1))
            iPos1, pos1 = get_delta_varint(list1, pos1, 0)
            iPos1 = s64(iPos1 - 2)
            iPos2, pos2 = get_delta_varint(list2, pos2, 0)
            iPos2 = s64(iPos2 - 2)
            if iPos1 < 0 or iPos2 < 0:
                break
            while True:
                if iPos2 == s64(iPos1 + nToken) or (
                    isExact == 0 and iPos2 > iPos1 and iPos2 <= s64(iPos1 + nToken)
                ):
                    iSave = iPos1 if isSaveLeft else iPos2
                    if events is not None:
                        events.append(Event(kind="SAVE", sl=isSaveLeft, save=iSave, pos1=iPos1, pos2=iPos2, p1off=pos1, p2off=pos2))
                    iVal = s64(iSave + 2)
                    if s64(iVal - iPrev) >= 0:
                        p += put_varint(u64(iVal) - u64(iPrev))
                        iPrev = iVal
                    iPrev = s64(iPrev - 2)
                if (not isSaveLeft and iPos2 <= s64(iPos1 + nToken)) or iPos2 <= iPos1:
                    if (cur(list2, pos2) & 0xFE) == 0:
                        break
                    iPos2, pos2 = get_delta_varint(list2, pos2, iPos2)
                    iPos2 = s64(iPos2 - 2)
                else:
                    if (cur(list1, pos1) & 0xFE) == 0:
                        break
                    iPos1, pos1 = get_delta_varint(list1, pos1, iPos1)
                    iPos1 = s64(iPos1 - 2)
            pos1 = skip_columnlist(list1, pos1)
            pos2 = skip_columnlist(list2, pos2)
            if cur(list1, pos1) == 0 or cur(list2, pos2) == 0:
                break
            pos1 += 1
            v, pos1 = get_varint(list1, pos1)
            iCol1 = v & 0x7FFFFFFF if v < (1 << 31) else s64(v)
            pos2 += 1
            v, pos2 = get_varint(list2, pos2)
            iCol2 = v & 0x7FFFFFFF if v < (1 << 31) else s64(v)
        elif iCol1 < iCol2:
            pos1 = skip_columnlist(list1, pos1)
            if cur(list1, pos1) == 0:
                break
            pos1 += 1
            v, pos1 = get_varint(list1, pos1)
            iCol1 = v & 0x7FFFFFFF if v < (1 << 31) else s64(v)
        else:
            pos2 = skip_columnlist(list2, pos2)
            if cur(list2, pos2) == 0:
                break
            pos2 += 1
            v, pos2 = get_varint(list2, pos2)
            iCol2 = v & 0x7FFFFFFF if v < (1 << 31) else s64(v)

    pos2 = skip_poslist(list2, pos2)
    pos1 = skip_poslist(list1, pos1)
    if len(p) == 0:
        if events is not None:
            events.append(Event(kind="PM", tok=nToken, sl=isSaveLeft, ex=isExact, out=b""))
        return b"", 0
    if events is not None:
        events.append(Event(kind="PM", tok=nToken, sl=isSaveLeft, ex=isExact, out=bytes(p)))
    p.append(0x00)
    return bytes(p), 1


def poslist_merge(list1, list2, events=None):
    """fts3PoslistMerge (sortie = union triee par colonnes).
    Renvoie (out_bytes, colcopies) ou colcopies = liste de (src_off, n, dst_off_sans_p)."""
    p = bytearray()
    pos1 = 0
    pos2 = 0
    n1 = len(list1)
    n2 = len(list2)
    colcopies = []

    def cur(b, i):
        return b[i] if i < len(b) else 0

    while cur(list1, pos1) != 0 or cur(list2, pos2) != 0:
        if cur(list1, pos1) == POS_COLUMN:
            v, _ = get_varint(list1, pos1 + 1)
            iCol1 = v if v < (1 << 31) else 0x7FFFFFFF
            if iCol1 == 0:
                return bytes(p), colcopies
        elif cur(list1, pos1) == POS_END:
            iCol1 = END_COL
        else:
            iCol1 = 0
        if cur(list2, pos2) == POS_COLUMN:
            v, _ = get_varint(list2, pos2 + 1)
            iCol2 = v if v < (1 << 31) else 0x7FFFFFFF
            if iCol2 == 0:
                return bytes(p), colcopies
        elif cur(list2, pos2) == POS_END:
            iCol2 = END_COL
        else:
            iCol2 = 0

        if events is not None:
            events.append(Event(kind="M", c1=iCol1, c2=iCol2, o1=pos1, o2=pos2, out=len(p)))
        if iCol1 == iCol2:
            i1 = 0
            i2 = 0
            iPrev = 0
            if iCol1:
                p += bytes([0x01]) + put_varint(u64(iCol1))
                pos1 += len(put_varint(u64(iCol1))) + 1
                pos2 += len(put_varint(u64(iCol2))) + 1
            i1, pos1 = get_delta_varint(list1, pos1, 0)
            i2, pos2 = get_delta_varint(list2, pos2, 0)
            if i1 < 2 or i2 < 2:
                break
            while True:
                iVal = i1 if i1 < i2 else i2
                if s64(iVal - iPrev) >= 0:
                    p += put_varint(u64(iVal) - u64(iPrev))
                    iPrev = iVal
                iPrev = s64(iPrev - 2)
                if i1 == i2:
                    i1, pos1 = read_next_pos(list1, pos1, i1)
                    i2, pos2 = read_next_pos(list2, pos2, i2)
                elif i1 < i2:
                    i1, pos1 = read_next_pos(list1, pos1, i1)
                else:
                    i2, pos2 = read_next_pos(list2, pos2, i2)
                if i1 == POSLIST_END and i2 == POSLIST_END:
                    break
        elif iCol1 < iCol2:
            if iCol1:
                p += bytes([0x01]) + put_varint(u64(iCol1))
            pos1 += (1 + len(put_varint(u64(iCol1)))) if iCol1 else 0
            start = pos1
            pos1 = skip_columnlist(list1, pos1)
            n = pos1 - start
            colcopies.append((start, n, len(p)))
            p += list1[start:pos1]
        else:
            if iCol2:
                p += bytes([0x01]) + put_varint(u64(iCol2))
            pos2 += (1 + len(put_varint(u64(iCol2)))) if iCol2 else 0
            start = pos2
            pos2 = skip_columnlist(list2, pos2)
            n = pos2 - start
            colcopies.append((start, n, len(p)))
            p += list2[start:pos2]
        if events is not None:
            events.append(Event(kind="Mend", c1=iCol1, c2=iCol2, o1=pos1, o2=pos2, out=len(p)))

    p.append(0x00)
    return bytes(p), colcopies


def near_merge(aTmp_size, nRight, nLeft, plist1, plist2, events=None):
    """fts3PoslistNearMerge(pp, aTmp, nRight, nLeft, pp1=&plist1, pp2=&plist2).
    Modele simplifie : aTmp est un tampon de taille aTmp_size ; sortie = bytes
    ecrits dans pp (= pOut). Renvoie (out, res, aTmp_bytes, colcopies, warn)."""
    # PM1: fts3PoslistPhraseMerge(&pTmp1=aTmp, nRight, 0, 0, pp1, pp2)
    out1, r1 = phrase_merge(plist1, plist2, nRight, 0, 0, events, "PM1")
    # PM2: fts3PoslistPhraseMerge(&pTmp2=aTmp+len1, nLeft, 1, 0, pp2, pp1)
    out2, r2 = phrase_merge(plist2, plist1, nLeft, 1, 0, events, "PM2")
    aTmp = out1 + out2
    warn = len(out1) + len(out2) > aTmp_size
    colcopies = []
    if r1 and r2:
        res_out, colcopies = poslist_merge(out1, out2, events)
    elif r1:
        # fts3PoslistCopy(pp, &aTmp) : copie out1 (sans le 0x00 final)
        res_out = out1[:-1] + b"\x00"
    elif r2:
        res_out = out2[:-1] + b"\x00"
    else:
        res_out = b""
    return res_out, (1 if (r1 or r2) else 0), aTmp, colcopies, warn


if __name__ == "__main__":
    # petit test : varints
    for v in [0, 1, 2, 127, 128, 148, 300, 343, (1 << 63), MASK64]:
        b = put_varint(v)
        w, np = get_varint(b, 0)
        assert w == u64(v) and np == len(b), (v, b.hex(), w)
    print("varint ok")
