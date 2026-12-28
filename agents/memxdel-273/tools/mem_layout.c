/* mem_layout.c - offsets de struct sqlite3_value (Mem) dans SQLite 3.54.0 (amalgame vanilla).
 * Compile : gcc -O0 -I<amalgame> -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION -o mem_layout mem_layout.c -lm
 * (le source amalgame est inclus ; aucun test iPhone).
 */
#include <stdio.h>
#include <stddef.h>
#include "sqlite3.c"
int main(void){
  printf("sizeof(Mem)=%zu\n", sizeof(Mem));
  printf("u=0 z=%zu n=%zu flags=%zu enc=%zu eSubtype=%zu db=%zu szMalloc=%zu uTemp=%zu zMalloc=%zu xDel=%zu\n",
    offsetof(Mem,z), offsetof(Mem,n), offsetof(Mem,flags), offsetof(Mem,enc), offsetof(Mem,eSubtype),
    offsetof(Mem,db), offsetof(Mem,szMalloc), offsetof(Mem,uTemp), offsetof(Mem,zMalloc), offsetof(Mem,xDel));
  printf("MEM_Dyn=0x%x MEM_Agg=0x%x MEM_Str=0x%x MEM_Blob=0x%x MEM_Null=0x%x MEM_Static=0x%x MEM_Ephem=0x%x\n",
    MEM_Dyn, MEM_Agg, MEM_Str, MEM_Blob, MEM_Null, MEM_Static, MEM_Ephem);
  return 0;
}
