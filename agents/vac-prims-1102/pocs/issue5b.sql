.bail off
.dbconfig defensive on
.dbconfig trusted_schema off
CREATE TABLE t_strict_target_for_p4_uaf(a INT) STRICT;
SELECT
 opcode,
 (SELECT count(*) FROM bytecode('PRAGMA writable_schema=RESET')),
 p4
FROM bytecode('INSERT INTO t_strict_target_for_p4_uaf VALUES(1)')
WHERE opcode = 'TypeCheck';
