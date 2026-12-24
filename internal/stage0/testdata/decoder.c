#define CHURRO_TEST 1
#include "../stage0.c"
#include <stdio.h>
#include <stdlib.h>

/* The normal linker supplies this symbol at the end of the raw image. This
 * harness calls depack_ap32 directly, so its loader entry is never executed. */
u8 churro_payload[1] = {0};

/* Exercises the exact decoder embedded in stage0, on the build host. */
int main(int argc, char **argv) {
  if (argc == 4 && argv[1][0] == '-' && argv[1][1] == 't') {
    const u8 key[16] = {0x56,0x09,0x4c,0xb4,0xa0,0xee,0x0c,0xd2,0x37,0x2f,0x58,0x6f,0x3a,0x07,0xc3,0xe8};
    u8 block[16] = {0x1b,0xdf,0x8f,0x38,0x4e,0x64,0x34,0x2d,0x1b,0x06,0x0f,0xde,0x53,0x38,0x9b,0x90};
    const u8 expected[16] = {0x64,0x80,0xf3,0xe6,0x2c,0x6a,0x2d,0xc0,0x98,0x9f,0x58,0xa2,0x3f,0xbc,0x16,0x49};
    payload_block(key, block);
    for (u32 i = 0; i < 16; ++i) if (block[i] != expected[i]) return 3;
    u8 ctr_key[16], initial[16], encrypted[16];
    const u8 ctr_expected[16] = {0xf0,0x9f,0xab,0xf1,0xfa,0x51,0x4f,0xc6,0xc8,0x99,0x7b,0xcc,0xd4,0x97,0x5e,0xb1};
    for (u32 i = 0; i < 16; ++i) { ctr_key[i] = (u8)i; initial[i] = (u8)(0xf0 + i); encrypted[i] = (u8)i; }
    payload_crypt(ctr_key, initial, encrypted, 16);
    for (u32 i = 0; i < 16; ++i) if (encrypted[i] != ctr_expected[i]) return 5;
    u8 accented[2] = {0xc3, 0xa9}, emoji[4] = {0xf0, 0x9f, 0x98, 0x80}, overlong[2] = {0xc0, 0xaf};
    u16 wide[8];
    u32 units;
    if (!utf16_from_utf8(accented, 2, wide, 8, &units) || units != 1 || wide[0] != 0x00e9) return 6;
    if (!utf16_from_utf8(emoji, 4, wide, 8, &units) || units != 2 || wide[0] != 0xd83d || wide[1] != 0xde00) return 7;
    if (utf16_from_utf8(overlong, 2, wide, 8, &units)) return 8;
    if (name_hash((const u8 *)"kernel32.dll", 1, 0x0123456789ABCDEFULL) != 0xB1D0E524F687A839ULL) return 4;
    return 0;
  }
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
