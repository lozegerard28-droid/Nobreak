# Source: SQLite forum 2026-12-01T10:50:37Z, issue 6B — UBSan only (upstream misc005.sql)
.bail off
.open c6b.db
.dbconfig defensive off
CREATE VIRTUAL TABLE ft_phr USING fts4(x);
INSERT INTO ft_phr VALUES('a b');
UPDATE ft_phr_segdir SET root = X'00'
   || X'016114' || X'01'
   || X'FFFFFFFFFFFFFFFF7F' || X'FFFFFFFFFFFFFFFF7F' || X'00'
   || X'00016214' || X'01'
   || X'FFFFFFFFFFFFFFFF7F' || X'FFFFFFFFFFFFFFFF7F' || X'00';
SELECT rowid FROM ft_phr WHERE ft_phr MATCH 'a NEAR/10 b';
