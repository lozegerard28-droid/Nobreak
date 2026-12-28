# Source: SQLite forum 2026-12-01T10:50:37Z (public domain), issue 4 reproducer
.bail off
.open corrupt_b2_05.db
.dbconfig defensive off
CREATE VIRTUAL TABLE ft_off USING fts5(a, b, c, d, detail=column);
INSERT INTO ft_off VALUES('apple', 'apple', 'apple', 'apple');
UPDATE ft_off_data
SET block =
X'0000002806306170706C65013605000105000105000105000105000105000105000105000105000104'
WHERE id = 137438953473;

-- Reopen corrupt_b2_05.db in a fresh hardened connection:
.open corrupt_b2_05.db
.dbconfig defensive on
.dbconfig trusted_schema off
SELECT rowid FROM ft_off WHERE ft_off MATCH '{a d} : apple';
