/* probe_layout.c -- tailles et offsets des structures internes SQLite 3.53.0
 * avec les memes options que le harnais (THREADSAFE=1, release/NDEBUG).
 * Compile en incluant l'amalgame dans la meme unite de compilation. */
#include "sqlite3.c"
#include <stddef.h>

int main(void){
  printf("sizeof(Btree)=%zu sharable=%zu pBt=%zu pNext=%zu\n",
         sizeof(Btree), offsetof(Btree, sharable), offsetof(Btree, pBt),
         offsetof(Btree, pNext));
  printf("sizeof(BtShared)=%zu pCursor=%zu\n",
         sizeof(BtShared), offsetof(BtShared, pCursor));
  printf("sizeof(BtCursor)=%zu pNext=%zu pBt=%zu\n",
         sizeof(BtCursor), offsetof(BtCursor, pNext), offsetof(BtCursor, pBt));
  printf("sizeof(Index)=%zu zName=%zu pNext=%zu\n",
         sizeof(Index), offsetof(Index, zName), offsetof(Index, pNext));
  printf("sizeof(Table)=%zu pIndex=%zu\n", sizeof(Table), offsetof(Table, pIndex));
  printf("sizeof(HashElem)=%zu sizeof(VTable)=%zu sizeof(Rtree)=%zu\n",
         sizeof(HashElem), sizeof(VTable), sizeof(Rtree));
  return 0;
}
