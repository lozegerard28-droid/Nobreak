#include "amal354/sqlite3.c"
#include <stdio.h>
#include <stddef.h>
#define P(f) printf("  %-24s +0x%03zx (%zu)\n", #f, offsetof(unixFile, f), sizeof(((unixFile*)0)->f))
int main(){
  printf("sizeof(unixFile)=%zu\n", sizeof(unixFile));
  P(pMethod);P(pVfs);P(pInode);P(h);P(eFileLock);P(ctrlFlags);P(lastErrno);P(lockingContext);P(pPreallocatedUnused);P(zPath);P(pShm);P(szChunk);P(nFetchOut);P(mmapSize);P(mmapSizeActual);P(mmapSizeMax);P(pMapRegion);P(sectorSize);P(deviceCharacteristics);
  return 0;
}
