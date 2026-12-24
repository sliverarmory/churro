#define CHURRO_TEST 1
#include "../stage0.c"
#include <stdio.h>
#include <stdlib.h>

/* The normal linker supplies this symbol at the end of the raw image. This
 * harness calls depack_ap32 directly, so its loader entry is never executed. */
const u8 churro_payload[1] = {0};

/* Exercises the exact decoder embedded in stage0, on the build host. */
int main(int argc, char **argv) {
  if (argc != 4) return 2;
  FILE *in = fopen(argv[1], "rb");
  if (!in || fseek(in, 0, SEEK_END)) return 2;
  long n = ftell(in);
  if (n < 0 || n > MAX_IMAGE || fseek(in, 0, SEEK_SET)) return 2;
  u8 *packed = malloc((size_t)n + 1);
  u32 length = (u32)strtoul(argv[3], 0, 10);
  u8 *plain = malloc((size_t)length + 1);
  if (!packed || !plain || fread(packed, 1, (size_t)n, in) != (size_t)n) return 2;
  fclose(in);
  if (!depack_ap32(packed, (u32)n, plain, length)) return 1;
  FILE *out = fopen(argv[2], "wb");
  if (!out || fwrite(plain, 1, length, out) != length || fclose(out)) return 2;
  free(packed); free(plain);
  return 0;
}
