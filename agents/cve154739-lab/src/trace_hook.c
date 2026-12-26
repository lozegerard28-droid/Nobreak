#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int nb_pad_len = -1; static unsigned char nb_pad[64];
static void nb_init_pad(void){
  if( nb_pad_len>=0 ) return;
  nb_pad_len = 0;
  const char *e = getenv("NB_PAD");
  if( e && *e ){
    const char *q = e;
    while( *q && nb_pad_len < 64 ){
      while( *q==' ' || *q==':' ) q++;
      if( !q[0] || !q[1] ) break;
      char h[3] = { q[0], q[1], 0 };
      nb_pad[nb_pad_len++] = (unsigned char)strtoul(h, 0, 16);
      q += 2;
    }
  }
}
void nb_trace_alloc(unsigned char *p, unsigned long long nNew){
  nb_init_pad();
  if( nb_pad_len>0 ){
    for( int i=0; i<64; i++ ) p[nNew+i] = nb_pad[i % nb_pad_len];
  }
}
void nb_trace_append(const unsigned char *p, int nSpace, int n0, int n1, long long iPos){
  int over = n1 - nSpace;
  fprintf(stderr, "NB_OOB pOut=%p nSpace=%d n_before=%d n_after=%d over=%d iPos=%lld oob_bytes=", (const void*)p, nSpace, n0, n1, over, iPos);
  for( int i=nSpace; i<n1; i++ ) fprintf(stderr, "%02x", p[i]);
  fprintf(stderr, " tail64=");
  for( int i=0; i<16; i++ ) fprintf(stderr, "%02x", p[nSpace+i]);
  fprintf(stderr, "\n");
}
void nb_trace_read(const unsigned char *a, int n, int i, long long look, long long pos){
  static int cnt = 0;
  if( cnt++ > 20 ) return;
  fprintf(stderr, "NB_READ a=%p n=%d i_after=%d lookahead=%lld pos=%lld after16=", (const void*)a, n, i, look, pos);
  for( int k=n; k<n+16; k++ ) fprintf(stderr, "%02x", a[k]);
  fprintf(stderr, "\n");
}
