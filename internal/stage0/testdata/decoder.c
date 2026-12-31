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
    u32 trap = 0, format = 0, service = 0;
#if defined(__x86_64__)
    const u8 stub[] = {0x4c,0x8b,0xd1,0xb8,0x78,0x56,0x34,0x12,0x0f,0x05,0xc3};
    if (!decode_service(stub, sizeof(stub), 0, &trap, &format, &service) ||
        trap != 8 || format != 1 || service != 0x12345678) return 20;
    const u8 hooked[] = {0xe9,0x8b,0xd1,0xb8,0x78,0x56,0x34,0x12,0x0f,0x05,0xc3};
    if (decode_service(hooked, sizeof(hooked), 0, &trap, &format, &service)) return 21;
    if (decode_service(stub, 9, 0, &trap, &format, &service)) return 22;
#elif defined(__i386__)
    const u8 stub[] = {0xb8,0xfe,0x00,0x34,0x12,0xcd,0x2e,0xc2,0x18,0x00};
    if (!decode_service(stub, sizeof(stub), 24, &trap, &format, &service) ||
        trap != 5 || format != 1 || service != 0x123400fe) return 20;
    if (decode_service(stub, sizeof(stub), 20, &trap, &format, &service)) return 21;
#elif defined(__aarch64__)
    u32 stub[3] = {0xd4000001u | (0x1234u << 5), 0xd65f03c0u, 0};
    if (!decode_service((const u8 *)stub, 8, 0, &trap, &format, &service) ||
        trap != 0 || format != 1 || service != 0x1234) return 20;
    stub[0] = 0x52800008u | (0x2345u << 5); stub[1] = 0xd4000001u; stub[2] = 0xd65f03c0u;
    if (!decode_service((const u8 *)stub, 12, 0, &trap, &format, &service) ||
        trap != 4 || format != 2 || service != 0x2345) return 21;
    stub[1] = 0xd4000021u;
    if (decode_service((const u8 *)stub, 12, 0, &trap, &format, &service)) return 22;
#endif
    struct zw_table table;
    memset(&table, 0, sizeof(table));
    table.count = 5;
    for (u32 i = 0; i < table.count; ++i) table.entries[i].rva = 0x1000 + i * 0x20;
    table.entries[0].clean = table.entries[4].clean = 1;
#if defined(__i386__)
    table.entries[0].service_word = 0x123400fe;
    table.entries[4].service_word = 0x12340102;
    if (!recover_service(&table, 0x1040, &service, &trap, &format) || service != 0x12340100) return 23;
    table.entries[4].service_word = 0x56780102;
    if (!recover_service(&table, 0x1040, &service, &trap, &format) || service != 0x100) return 24;
    table.entries[4].service_word = 0x56780103;
    if (recover_service(&table, 0x1040, &service, &trap, &format)) return 26;
#else
    table.entries[0].service_word = 0xfe;
    table.entries[4].service_word = 0x102;
    if (!recover_service(&table, 0x1040, &service, &trap, &format) || service != 0x100) return 23;
    table.entries[4].service_word = 0x103;
    if (recover_service(&table, 0x1040, &service, &trap, &format)) return 24;
#endif
    for (u32 i = 0; i < table.count; ++i) table.entries[i].clean = 0;
    if (!recover_service(&table, 0x1040, &service, &trap, &format) || service != 2) return 25;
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
