.open i5.db
.dbconfig defensive on
.dbconfig trusted_schema off
SELECT docid FROM ft WHERE ft MATCH '"tok1 tok2"';
