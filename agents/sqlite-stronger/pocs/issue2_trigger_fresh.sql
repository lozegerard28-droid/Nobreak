.open i2.db
.dbconfig defensive on
.dbconfig trusted_schema off
SELECT highlight(ft, 0, '[', ']') FROM ft WHERE ft MATCH '{c0 c1}: ^a';
