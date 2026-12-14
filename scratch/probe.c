// Reads the algorithm table out of the liboqs the fork links against (0.15.0,
// 0.16.0). Names come in on stdin, one per line; nothing here is typed by hand.
//
// Build:
//   gcc -O2 -o probe probe.c -I<liboqs-dev>/include -L<liboqs>/lib -loqs -lssl -lcrypto
//
// Against the 0.16.0 pin, the openssl in scope is 3.6.5, not the 3.5.9 the fork
// builds with, so point -L at both:
//   gcc -O2 -o probe16 probe.c -I<nix/store/…-liboqs-0.16.0-dev>/include \
//       -L<nix/store/…-liboqs-0.16.0>/lib -L<nix/store/…-openssl-3.6.5>/lib \
//       -loqs -lssl -lcrypto
// and run it with LD_LIBRARY_PATH set to the same two lib dirs.
//
// The names are liboqs' own strings, e.g. "HQC-5", "Classic-McEliece-348864",
// "ML-KEM-1024". In 0.16.0 HQC is HQC-1/3/5; in 0.15.0 it was HQC-128/192/256.
// A name the library does not know prints as "X\t<name>".

#include <stdio.h>
#include <string.h>
#include <oqs/oqs.h>

int main(void) {
  char line[256];
  while (fgets(line, sizeof line, stdin)) {
    line[strcspn(line, "\n")] = 0;
    if (!*line) continue;

    OQS_SIG *s = OQS_SIG_new(line);
    if (s) {
      printf("S\t%s\t%d\t%s\t%zu\t%zu\t%zu\t%d\n",
             line, s->claimed_nist_level, s->alg_version,
             s->length_public_key, s->length_secret_key, s->length_signature,
             s->euf_cma);
      OQS_SIG_free(s);
      continue;
    }

    OQS_KEM *k = OQS_KEM_new(line);
    if (k) {
      printf("K\t%s\t%d\t%s\t%zu\t%zu\t%zu\t%zu\t%d\n",
             line, k->claimed_nist_level, k->alg_version,
             k->length_public_key, k->length_secret_key, k->length_ciphertext,
             k->length_shared_secret, k->decaps != NULL);
      OQS_KEM_free(k);
      continue;
    }
    printf("X\t%s\n", line);
  }
  return 0;
}
