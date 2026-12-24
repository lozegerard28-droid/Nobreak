#include "amal354/sqlite3.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int g_target=64; static unsigned char *g_rec=0; static unsigned char g_tail[256]; static int g_ntail=0; static int g_hits=0;
static void *mm(int n){ unsigned char *p=malloc((size_t)n+16+256); if(!p) return 0; memset(p,0xAA,(size_t)n+16+256); *(size_t*)p=(size_t)n; if(n==g_target){ g_rec=p+16; g_hits++; } return p+16; }
static void mf(void *p){ if(!p) return; unsigned char *q=(unsigned char*)p-16; if(p==g_rec){ int k; memset(g_tail,0,sizeof g_tail); for(k=0;k<160;k++) g_tail[k]=((unsigned char*)p)[k]; g_ntail=160; g_rec=0; } free(q); }
static void *mr(void *p,int n){ if(!p) return mm(n); unsigned char *q=(unsigned char*)p-16; size_t on=*(size_t*)q; void *r=mm(n); if(r){ size_t m=(size_t)n<on?(size_t)n:on; memcpy(r,p,m); mf(p); } return r; }
static int msz(void *p){ if(!p) return 0; return (int)*(size_t*)((unsigned char*)p-16); }
static int mru(int n){ return (n+7)&~7; }
static int minit(void *p){ (void)p; return 0; } static void mshut(void *p){ (void)p; }
static void ex(sqlite3 *db, const char *z, const char *t){
  char *e=0; int rc=sqlite3_exec(db,z,0,0,&e); printf("[%s] rc=%d %s\n",t,rc,e?e:""); if(e) sqlite3_free(e); fflush(stdout);
}
int main(int argc,char**argv){
  sqlite3_mem_methods m = { mm, mf, mr, msz, mru, minit, mshut, 0 };
  g_target = argc>2?atoi(argv[2]):64;
  sqlite3_config(SQLITE_CONFIG_MALLOC, &m);
  sqlite3_vfs *v=sqlite3_vfs_find(0);
  sqlite3 *db=0; int rc=sqlite3_open_v2(argv[1],&db,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE,0);
  printf("open rc=%d szOsFile=%d target=%d\n",rc,v->szOsFile,g_target);
  if(rc) return 1;
  ex(db,"PRAGMA temp_store=FILE; PRAGMA cache_size=1; DROP TABLE IF EXISTS big; CREATE TABLE big(a TEXT); WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<6000) INSERT INTO big SELECT printf('%01000d',x) FROM c;","fill");
  printf("hits(before shrink)=%d\n",g_hits);
  v->szOsFile = g_target;
  ex(db,"SELECT count(*) FROM (SELECT a FROM big ORDER BY a DESC);","sort");
  printf("hits(total)=%d ntail=%d\n", g_hits, g_ntail);
  if(g_ntail>0){
    int k; printf("bytes at +%d..+%d of the %d-byte allocation (after free-copy):\n", g_target, g_target+127, g_target);
    for(k=g_target;k<g_target+128 && k<160;k+=16){ int j; printf("%04x: ",k); for(j=0;j<16 && k+j<160;j++) printf("%02x ",g_tail[k+j]); printf("\n"); }
  }
  sqlite3_close(db);
  return 0;
}
