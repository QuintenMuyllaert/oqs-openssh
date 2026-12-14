// Keygen time and key sizes for every signature scheme liboqs 0.16.0 ships, read
// out of the library itself. Names come in on stdin, one liboqs string per line.
//
// Build:
//   gcc -O2 -o keygen-bench keygen-bench.c \
//       -I<liboqs-dev>/include -L<liboqs>/lib -L<openssl>/lib -loqs -lssl -lcrypto
// run with LD_LIBRARY_PATH pointing at the same two lib dirs.
//
// Output: name, level, keygen ms, sign ms, verify ms, pk, sk, sig bytes.
// One line per scheme, tab separated, so it can be sorted and summed.

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <oqs/oqs.h>

static double ms_since(struct timespec *t) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return (now.tv_sec - t->tv_sec) * 1000.0 + (now.tv_nsec - t->tv_nsec) / 1e6;
}

int main(void) {
  char line[256];
  while (fgets(line, sizeof line, stdin)) {
    line[strcspn(line, "\n")] = 0;
    if (!*line) continue;

    OQS_SIG *s = OQS_SIG_new(line);
    if (s == NULL) { printf("X\t%s\n", line); continue; }

    uint8_t *pk = malloc(s->length_public_key);
    uint8_t *sk = malloc(s->length_secret_key);
    uint8_t *msg = (uint8_t *)"abcdefgh";
    size_t msglen = 8;
    uint8_t *sig = malloc(s->length_signature);

    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int r = OQS_SIG_keypair(s, pk, sk);
    double keygen_ms = ms_since(&t0);

    double sign_ms = 0, verify_ms = 0;
    size_t siglen = 0;
    if (r == 0) {
      clock_gettime(CLOCK_MONOTONIC, &t0);
      r = OQS_SIG_sign(s, sig, &siglen, msg, msglen, sk);
      sign_ms = ms_since(&t0);
      if (r == 0) {
        clock_gettime(CLOCK_MONOTONIC, &t0);
        r = OQS_SIG_verify(s, msg, msglen, sig, siglen, pk);
        verify_ms = ms_since(&t0);
      }
    }

    printf("S\t%s\t%d\t%.1f\t%.1f\t%.1f\t%zu\t%zu\t%zu\t%d\n",
           line, s->claimed_nist_level, keygen_ms, sign_ms, verify_ms,
           s->length_public_key, s->length_secret_key, s->length_signature, r);

    free(pk); free(sk); free(sig);
    OQS_SIG_free(s);
  }
  return 0;
}
