/* vanilla_layout.c - offsets of FTS5 internal structs in SQLite 3.54.0
 * (amalgamation source, lab only; no iPhone test, directive COM.md d367d03).
 * Build: gcc -O0 -I<amalgamation> -o vanilla_layout vanilla_layout.c
 * (includes sqlite3.c directly so the static Fts5Config/Fts5FullTable are visible).
 */
#include <stdio.h>
#include <stddef.h>
#include "sqlite3.c"

#define O(T, F) printf("VAN %-22s %-16s +0x%02zx\n", #T, #F, offsetof(T, F))
#define S(T)    printf("VAN %-22s sizeof=%zu (0x%zx)\n", #T, sizeof(T), sizeof(T))

int main(void){
  S(Fts5Config); S(Fts5TokenizerConfig); S(Fts5Table); S(Fts5FullTable);
  S(Fts5TokenizerModule); S(fts5_tokenizer); S(fts5_tokenizer_v2); S(fts5_api);
  S(sqlite3_vtab); S(sqlite3_module);
  O(Fts5Config, db); O(Fts5Config, pGlobal); O(Fts5Config, zDb); O(Fts5Config, zName);
  O(Fts5Config, nCol); O(Fts5Config, azCol); O(Fts5Config, abUnindexed);
  O(Fts5Config, nPrefix); O(Fts5Config, aPrefix); O(Fts5Config, eContent);
  O(Fts5Config, bContentlessDelete); O(Fts5Config, bContentlessUnindexed);
  O(Fts5Config, zContent); O(Fts5Config, zContentRowid); O(Fts5Config, bColumnsize);
  O(Fts5Config, bTokendata); O(Fts5Config, bLocale); O(Fts5Config, eDetail);
  O(Fts5Config, zContentExprlist); O(Fts5Config, t); O(Fts5Config, bLock);
  O(Fts5Config, iVersion); O(Fts5Config, iCookie); O(Fts5Config, pgsz);
  O(Fts5Config, nAutomerge); O(Fts5Config, nCrisisMerge); O(Fts5Config, nUsermerge);
  O(Fts5Config, nHashSize); O(Fts5Config, zRank); O(Fts5Config, zRankArgs);
  O(Fts5Config, bSecureDelete); O(Fts5Config, nDeleteMerge); O(Fts5Config, bPrefixInsttoken);
  O(Fts5Config, pzErrmsg);
  O(Fts5TokenizerConfig, pTok); O(Fts5TokenizerConfig, pApi2); O(Fts5TokenizerConfig, pApi1);
  O(Fts5TokenizerConfig, azArg); O(Fts5TokenizerConfig, nArg); O(Fts5TokenizerConfig, ePattern);
  O(Fts5TokenizerConfig, pLocale); O(Fts5TokenizerConfig, nLocale);
  O(Fts5Table, base); O(Fts5Table, pConfig); O(Fts5Table, pIndex);
  O(Fts5FullTable, pStorage); O(Fts5FullTable, pGlobal); O(Fts5FullTable, pSortCsr);
  O(Fts5FullTable, iSavepoint);
  O(Fts5TokenizerModule, zName); O(Fts5TokenizerModule, pUserData);
  O(Fts5TokenizerModule, bV2Native); O(Fts5TokenizerModule, x1); O(Fts5TokenizerModule, x2);
  O(Fts5TokenizerModule, xDestroy); O(Fts5TokenizerModule, pNext);
  O(fts5_tokenizer, xCreate); O(fts5_tokenizer, xDelete); O(fts5_tokenizer, xTokenize);
  O(fts5_tokenizer_v2, iVersion); O(fts5_tokenizer_v2, xCreate);
  O(fts5_tokenizer_v2, xDelete); O(fts5_tokenizer_v2, xTokenize);
  O(fts5_api, iVersion); O(fts5_api, xCreateTokenizer); O(fts5_api, xFindTokenizer);
  O(fts5_api, xCreateFunction);
  printf("VAN MEM_Dyn=%#x MEM_Agg=%#x FTS5_TOKENIZE_QUERY=%#x\n",
         MEM_Dyn, MEM_Agg, FTS5_TOKENIZE_QUERY);
  return 0;
}
