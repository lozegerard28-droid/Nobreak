.bail off
.dbconfig defensive on
.dbconfig trusted_schema off
CREATE TABLE t_target_table_name_for_uaf(a INT);
SELECT
 type,
 (SELECT count(*) FROM bytecode('PRAGMA writable_schema=RESET')),
 name
FROM tables_used('SELECT * FROM t_target_table_name_for_uaf');
