.open i4.db
.dbconfig defensive on
.dbconfig trusted_schema off
SELECT rowid FROM ft_off WHERE ft_off MATCH '{a d} : apple';
