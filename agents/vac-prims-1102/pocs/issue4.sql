.bail off
.dbconfig defensive on
.dbconfig trusted_schema off
SELECT DISTINCT p4 FROM (
 SELECT p4, count(*) FROM bytecode('SELECT * FROM sqlite_schema') WHERE opcode = 'OpenRead'
);
