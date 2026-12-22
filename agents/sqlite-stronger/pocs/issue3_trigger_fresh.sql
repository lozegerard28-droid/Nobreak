.open i3.db
.dbconfig defensive on
.dbconfig trusted_schema off
SELECT rowid FROM ft_564 WHERE ft_564 MATCH '{a c} : apple';
