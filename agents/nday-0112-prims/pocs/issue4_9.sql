.bail off
.open :memory:
.dbconfig defensive off
CREATE VIRTUAL TABLE ft_off USING fts5(a, b, c, d, detail=column);
INSERT INTO ft_off VALUES('apple', 'apple', 'apple', 'apple');
UPDATE ft_off_data SET block = X'0000002806306170706c65013605000105000105000105000105000105000105000105000105000104' WHERE id = 137438953473;
SELECT rowid FROM ft_off WHERE ft_off MATCH '{a d} : apple';
