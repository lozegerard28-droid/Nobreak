.open i7.db
.dbconfig defensive on
.dbconfig trusted_schema off
UPDATE OR REPLACE rt SET id = 2 WHERE id = 1;
