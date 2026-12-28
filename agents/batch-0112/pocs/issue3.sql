# Source: SQLite forum 2026-12-01T10:50:37Z (public domain), issue 3 reproducer
.bail off
.open corrupt_b2_04.db
.dbconfig defensive off
CREATE VIRTUAL TABLE ft_564 USING fts5(a, b, c, detail=full);
BEGIN;
INSERT INTO ft_564 VALUES('apple', 'apple', 'apple');
INSERT INTO ft_564 VALUES('apple', 'apple', 'apple');
COMMIT;
UPDATE ft_564_data
SET block = X'0000001906306170706C65017002020202020202020202020204'
WHERE id = 137438953473;
WITH RECURSIVE cnt(x) AS (
   SELECT 2 UNION ALL SELECT x+1 FROM cnt WHERE x <= 12
)
INSERT OR REPLACE INTO ft_564_data(id, block)
SELECT 137438953472 + x, X'000000080202018080808002' FROM cnt;

-- Reopen corrupt_b2_04.db in a fresh hardened connection:
.open corrupt_b2_04.db
.dbconfig defensive on
.dbconfig trusted_schema off
SELECT rowid FROM ft_564 WHERE ft_564 MATCH '{a c} : apple';
