.dbconfig defensive on
.dbconfig trusted_schema off
CREATE VIRTUAL TABLE td1 USING fts5(a, b, tokendata=1, detail=none, prefix='2', u_meta UNINDEXED, locale=1);
INSERT INTO td1(rowid,a,u_meta) VALUES(91,fts5_locale('en_US','dependent element historic controllable controlling rollinstall waterfall'),'m0');
INSERT INTO td1(td1, rank) VALUES('pgsz', 32), ('secure-delete', 1), ('crisismerge', 2);
INSERT INTO td1(td1, rank) VALUES('hashsize', 128),('usermerge', 4),('deletemerge', 10),('secure-delete', 1),('insttoken', 1),('automerge', 0);
INSERT INTO td1(rowid, a, b) VALUES(512, 'alpha beta', 'gamma'), (1, 'alpha delta', 'epsilon'), (3, 'alpha zeta', 'eta');
INSERT INTO td1(a) VALUES('00_dup aa bb');
INSERT INTO td1(a) VALUES('00_dup bb cc');
INSERT INTO td1(a) VALUES('00_dup cc dd');
CREATE VIRTUAL TABLE IF NOT EXISTS temp.vc_m_2 USING fts5vocab('main','td1','col');
CREATE TEMP TABLE IF NOT EXISTS sk_m_2(t TEXT);
CREATE TEMP TRIGGER IF NOT EXISTS tr_sk_m_2 AFTER INSERT ON sk_m_2 BEGIN
INSERT INTO td1(a) VALUES('00_mut zz');
END;
INSERT OR IGNORE INTO sk_m_2 SELECT term FROM temp.vc_m_2 LIMIT 4;
