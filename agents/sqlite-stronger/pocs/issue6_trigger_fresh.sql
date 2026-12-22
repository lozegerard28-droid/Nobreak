.open i6.db
.dbconfig defensive on
.dbconfig trusted_schema off
SELECT rowid FROM ft WHERE ft MATCH 'a NEAR/5 b';
