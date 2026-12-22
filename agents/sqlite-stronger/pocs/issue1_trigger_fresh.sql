.open i1.db
.dbconfig defensive on
.dbconfig trusted_schema off
SELECT count(*) FROM ft_prefix WHERE ft_prefix MATCH 'tok*';
