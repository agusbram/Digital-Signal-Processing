/*
 * =============================================================================
 *  aes128.c - AES-128 according to FIPS-197 + ECB, CBC and CTR modes (NIST SP 800-38A)
 * -----------------------------------------------------------------------------
 *  Final project - Digital Signal Processing (IUA, 2026)
 *  See aes128.h for what it is used for and how it was verified.
 *
 *  HOW AES WORKS (summary for the report)
 *  The 16-byte block is arranged as a 4x4 byte matrix (the "state").
 *  Input byte i goes to row i % 4, column i / 4. Then 10 rounds are
 *  applied; each round has four steps:
 *    SubBytes     each byte is replaced by another one using a table (S-box).
 *                 It is the only NON-linear part: without it AES would be a system
 *                 of linear equations that is easy to solve.
 *    ShiftRows    row r is rotated r positions to the left.
 *    MixColumns   each column is multiplied by a fixed matrix in GF(2^8).
 *                 ShiftRows + MixColumns "spread" each byte: after
 *                 two rounds, every output byte depends on all 16 input bytes.
 *    AddRoundKey  XOR with the key of that round.
 *  The last round has no MixColumns. Decrypting means applying the inverses in
 *  reverse order.
 * =============================================================================
 */
#include <string.h>

#include "aes128.h"

/* ------------------------------------------------------------------------- */
/* Arithmetic in GF(2^8): bytes are treated as polynomials of degree < 8     */
/* ------------------------------------------------------------------------- */

/* Multiply by x (that is, by 2): shift and, if the degree went past 7,
 * reduce with the AES polynomial x^8 + x^4 + x^3 + x + 1 (0x11B). */
static uint8_t xtime(uint8_t a)
{
    return (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1B : 0x00));
}

/* General multiplication in GF(2^8) (used in InvMixColumns). */
static uint8_t gmul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b) {
        if (b & 1) {
            r ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    return r;
}

/* ------------------------------------------------------------------------- */
/* S-box and its inverse                                                     */
/* ------------------------------------------------------------------------- */
/*
 * Instead of copying the 512 constants from the standard (it is easy to get one
 * wrong and the error could go unnoticed), they are COMPUTED once, from the very
 * definition in FIPS-197 (section 5.1.1):
 *     S(a) = affine transformation( multiplicative inverse of a in GF(2^8) )
 * p runs over all the non-zero bytes multiplying by 3 (a generator of the
 * group) and q goes the opposite way (dividing by 3), so p * q = 1 always
 * holds, that is, q is the inverse of p.
 * If the table had an error, the test vectors of test_aes.c would fail.
 */
static uint8_t sbox[256];
static uint8_t sbox_inv[256];
static int tables_ready = 0;

#define ROTL8(x, s) ((uint8_t)(((x) << (s)) | ((x) >> (8 - (s)))))

static void compute_tables(void)
{
    uint8_t p = 1;
    uint8_t q = 1;

    do {
        /* p = p * 3 */
        p = (uint8_t)(p ^ (p << 1) ^ ((p & 0x80) ? 0x1B : 0x00));
        /* q = q / 3  (equivalent to multiplying by 0xF6) */
        q = (uint8_t)(q ^ (q << 1));
        q = (uint8_t)(q ^ (q << 2));
        q = (uint8_t)(q ^ (q << 4));
        if (q & 0x80) {
            q ^= 0x09;
        }
        /* affine transformation of the standard */
        uint8_t x = (uint8_t)(q ^ ROTL8(q, 1) ^ ROTL8(q, 2) ^ ROTL8(q, 3) ^ ROTL8(q, 4));
        sbox[p] = (uint8_t)(x ^ 0x63);
    } while (p != 1);

    sbox[0] = 0x63;   /* 0 has no inverse: by definition S(0) = 0x63 */

    for (int i = 0; i < 256; i++) {
        sbox_inv[sbox[i]] = (uint8_t)i;
    }
    tables_ready = 1;
}

/* ------------------------------------------------------------------------- */
/* The four steps of each round (and their inverses)                         */
/* The state is a 16-byte array: row r, column c  ->  s[r + 4*c]             */
/* ------------------------------------------------------------------------- */

static void add_round_key(uint8_t s[16], const uint8_t *round_key)
{
    for (int i = 0; i < 16; i++) {
        s[i] ^= round_key[i];
    }
}

static void sub_bytes(uint8_t s[16])
{
    for (int i = 0; i < 16; i++) {
        s[i] = sbox[s[i]];
    }
}

static void sub_bytes_inv(uint8_t s[16])
{
    for (int i = 0; i < 16; i++) {
        s[i] = sbox_inv[s[i]];
    }
}

/* Row r rotated r positions to the left: s'[r][c] = s[r][(c + r) % 4] */
static void shift_rows(uint8_t s[16])
{
    uint8_t t[16];
    for (int c = 0; c < 4; c++) {
        for (int r = 0; r < 4; r++) {
            t[r + 4 * c] = s[r + 4 * ((c + r) % 4)];
        }
    }
    memcpy(s, t, 16);
}

static void shift_rows_inv(uint8_t s[16])
{
    uint8_t t[16];
    for (int c = 0; c < 4; c++) {
        for (int r = 0; r < 4; r++) {
            t[r + 4 * ((c + r) % 4)] = s[r + 4 * c];
        }
    }
    memcpy(s, t, 16);
}

/* Each column is multiplied by the matrix [2 3 1 1; 1 2 3 1; 1 1 2 3; 3 1 1 2]
 * (3*a is computed as 2*a XOR a). */
static void mix_columns(uint8_t s[16])
{
    for (int c = 0; c < 4; c++) {
        uint8_t *a = &s[4 * c];
        uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
        a[0] = (uint8_t)(xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3);
        a[1] = (uint8_t)(a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3);
        a[2] = (uint8_t)(a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3));
        a[3] = (uint8_t)((xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3));
    }
}

/* Inverse matrix: [14 11 13 9; 9 14 11 13; 13 9 14 11; 11 13 9 14] */
static void mix_columns_inv(uint8_t s[16])
{
    for (int c = 0; c < 4; c++) {
        uint8_t *a = &s[4 * c];
        uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
        a[0] = (uint8_t)(gmul(a0, 0x0e) ^ gmul(a1, 0x0b) ^ gmul(a2, 0x0d) ^ gmul(a3, 0x09));
        a[1] = (uint8_t)(gmul(a0, 0x09) ^ gmul(a1, 0x0e) ^ gmul(a2, 0x0b) ^ gmul(a3, 0x0d));
        a[2] = (uint8_t)(gmul(a0, 0x0d) ^ gmul(a1, 0x09) ^ gmul(a2, 0x0e) ^ gmul(a3, 0x0b));
        a[3] = (uint8_t)(gmul(a0, 0x0b) ^ gmul(a1, 0x0d) ^ gmul(a2, 0x09) ^ gmul(a3, 0x0e));
    }
}

/* ------------------------------------------------------------------------- */
/* Key expansion (FIPS-197, section 5.2)                                     */
/* ------------------------------------------------------------------------- */
/*
 * From the 16-byte key (4 words of 32 bits) 44 words are derived =
 * 11 round keys. Each new word is the one 4 positions back XOR the
 * previous one; every 4 words, the previous one is rotated (RotWord), passed through the
 * S-box (SubWord) and a round constant is added to it (Rcon: 01, 02, 04, ...).
 */
void aes128_init(aes128_ctx *ctx, const uint8_t key[16])
{
    if (!tables_ready) {
        compute_tables();
    }

    uint8_t *w = ctx->round_keys;
    memcpy(w, key, 16);

    uint8_t rcon = 0x01;
    for (int i = 4; i < 44; i++) {
        uint8_t t[4];
        memcpy(t, &w[(i - 1) * 4], 4);

        if (i % 4 == 0) {
            uint8_t first = t[0];                      /* RotWord + SubWord + Rcon */
            t[0] = (uint8_t)(sbox[t[1]] ^ rcon);
            t[1] = sbox[t[2]];
            t[2] = sbox[t[3]];
            t[3] = sbox[first];
            rcon = xtime(rcon);
        }
        for (int j = 0; j < 4; j++) {
            w[i * 4 + j] = (uint8_t)(w[(i - 4) * 4 + j] ^ t[j]);
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Encryption and decryption of one block (FIPS-197, sections 5.1 and 5.3)   */
/* ------------------------------------------------------------------------- */

void aes128_encrypt_block(const aes128_ctx *ctx, const uint8_t in[16], uint8_t out[16])
{
    const uint8_t *rk = ctx->round_keys;
    uint8_t s[16];

    memcpy(s, in, 16);
    add_round_key(s, rk);                     /* round 0: just the key */

    for (int rnd = 1; rnd < 10; rnd++) {
        sub_bytes(s);
        shift_rows(s);
        mix_columns(s);
        add_round_key(s, rk + 16 * rnd);
    }

    sub_bytes(s);                             /* round 10: no MixColumns */
    shift_rows(s);
    add_round_key(s, rk + 160);

    memcpy(out, s, 16);
}

void aes128_decrypt_block(const aes128_ctx *ctx, const uint8_t in[16], uint8_t out[16])
{
    const uint8_t *rk = ctx->round_keys;
    uint8_t s[16];

    memcpy(s, in, 16);
    add_round_key(s, rk + 160);

    for (int rnd = 9; rnd >= 1; rnd--) {
        shift_rows_inv(s);
        sub_bytes_inv(s);
        add_round_key(s, rk + 16 * rnd);
        mix_columns_inv(s);
    }

    shift_rows_inv(s);
    sub_bytes_inv(s);
    add_round_key(s, rk);

    memcpy(out, s, 16);
}

/* ------------------------------------------------------------------------- */
/* Modes of operation (NIST SP 800-38A)                                      */
/* ------------------------------------------------------------------------- */

int aes128_ecb_encrypt(const aes128_ctx *ctx, const uint8_t *in, uint8_t *out, size_t len)
{
    if (len % AES_BLOCK_SIZE != 0) {
        return -1;
    }
    for (size_t i = 0; i < len; i += AES_BLOCK_SIZE) {
        aes128_encrypt_block(ctx, in + i, out + i);
    }
    return 0;
}

int aes128_ecb_decrypt(const aes128_ctx *ctx, const uint8_t *in, uint8_t *out, size_t len)
{
    if (len % AES_BLOCK_SIZE != 0) {
        return -1;
    }
    for (size_t i = 0; i < len; i += AES_BLOCK_SIZE) {
        aes128_decrypt_block(ctx, in + i, out + i);
    }
    return 0;
}

/* C_i = AES(P_i XOR C_(i-1)),  with C_(-1) = IV */
int aes128_cbc_encrypt(const aes128_ctx *ctx, uint8_t iv[16],
                       const uint8_t *in, uint8_t *out, size_t len)
{
    if (len % AES_BLOCK_SIZE != 0) {
        return -1;
    }
    uint8_t mixed[16];
    for (size_t i = 0; i < len; i += AES_BLOCK_SIZE) {
        for (int j = 0; j < 16; j++) {
            mixed[j] = (uint8_t)(in[i + j] ^ iv[j]);
        }
        aes128_encrypt_block(ctx, mixed, out + i);
        memcpy(iv, out + i, 16);             /* the ciphertext becomes the "IV" of the next block */
    }
    return 0;
}

/* P_i = AES^-1(C_i) XOR C_(i-1) */
int aes128_cbc_decrypt(const aes128_ctx *ctx, uint8_t iv[16],
                       const uint8_t *in, uint8_t *out, size_t len)
{
    if (len % AES_BLOCK_SIZE != 0) {
        return -1;
    }
    uint8_t current[16];
    uint8_t decrypted[16];
    for (size_t i = 0; i < len; i += AES_BLOCK_SIZE) {
        memcpy(current, in + i, 16);         /* copy: in and out may be the same buffer */
        aes128_decrypt_block(ctx, current, decrypted);
        for (int j = 0; j < 16; j++) {
            out[i + j] = (uint8_t)(decrypted[j] ^ iv[j]);
        }
        memcpy(iv, current, 16);
    }
    return 0;
}

/* Adds 1 to the 128-bit counter (big-endian), like SP 800-38A and mbedTLS. */
static void increment_counter(uint8_t counter[16])
{
    for (int i = 15; i >= 0; i--) {
        counter[i]++;
        if (counter[i] != 0) {
            break;                           /* no carry: done */
        }
    }
}

/* out = in XOR keystream,  keystream = AES(T_1) || AES(T_2) || ... */
void aes128_ctr(const aes128_ctx *ctx, uint8_t counter[16], uint8_t stream_block[16], size_t *pos,
                const uint8_t *in, uint8_t *out, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (*pos == 0) {
            aes128_encrypt_block(ctx, counter, stream_block);   /* new keystream block */
            increment_counter(counter);
        }
        out[i] = (uint8_t)(in[i] ^ stream_block[*pos]);
        *pos = (*pos + 1) % AES_BLOCK_SIZE;
    }
}
