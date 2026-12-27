import sys
src = open(sys.argv[1]).read()
def rep(old, new, count=1):
    global src
    assert src.count(old) == count, (old[:60], src.count(old))
    src = src.replace(old, new)

rep('''static RtreeNode *nodeHashLookup(Rtree *pRtree, i64 iNode){
  RtreeNode *p;
  for(p=pRtree->aHash[nodeHash(iNode)]; p && p->iNode!=iNode; p=p->pNext);
  return p;
}''','''static int nbdbg = -1;
static RtreeNode *nodeHashLookup(Rtree *pRtree, i64 iNode){
  RtreeNode *p;
  if( nbdbg<0 ) nbdbg = getenv("NB_DBG")!=0;
  for(p=pRtree->aHash[nodeHash(iNode)]; p && p->iNode!=iNode; p=p->pNext);
  if( nbdbg ) fprintf(stderr,"[NB] lookup(%lld) -> %p\\n",(long long)iNode,(void*)p);
  return p;
}''')
rep('''static void nodeHashInsert(Rtree *pRtree, RtreeNode *pNode){
  int iHash;
  assert( pNode->pNext==0 );''','''static void nodeHashInsert(Rtree *pRtree, RtreeNode *pNode){
  int iHash;
  if( nbdbg<0 ) nbdbg = getenv("NB_DBG")!=0;
  if( nbdbg ) fprintf(stderr,"[NB] hashInsert p=%p iNode=%lld\\n",(void*)pNode,(long long)pNode->iNode);
  assert( pNode->pNext==0 );''')
rep('''    if( pNode->iNode==0 && rc==SQLITE_OK ){
      pNode->iNode = sqlite3_last_insert_rowid(pRtree->db);
      nodeHashInsert(pRtree, pNode);
    }''','''    if( nbdbg<0 ) nbdbg = getenv("NB_DBG")!=0;
    if( nbdbg ) fprintf(stderr,"[NB] nodeWrite p=%p iNode=%lld isDirty? rc=%d lastid=%lld\\n",(void*)pNode,(long long)pNode->iNode,rc,(long long)sqlite3_last_insert_rowid(pRtree->db));
    if( pNode->iNode==0 && rc==SQLITE_OK ){
      pNode->iNode = sqlite3_last_insert_rowid(pRtree->db);
      nodeHashInsert(pRtree, pNode);
    }''')
rep('''      nodeHashDelete(pRtree, pNode);
      sqlite3_free(pNode);''','''      if( nbdbg<0 ) nbdbg = getenv("NB_DBG")!=0;
      if( nbdbg ) fprintf(stderr,"[NB] nodeRelease free p=%p iNode=%lld zData=%p\\n",(void*)pNode,(long long)pNode->iNode,(void*)pNode->zData);
      nodeHashDelete(pRtree, pNode);
      sqlite3_free(pNode);''')
open(sys.argv[2],"w").write(src)
print("patched")
