/*
 * =============================================================================
 *  test_aes.c - Verification of aes128.c with the official test vectors
 * -----------------------------------------------------------------------------
 *  Final project - Digital Signal Processing (IUA, 2026)
 *
 *  WHY IS IT NEEDED?
 *  A badly implemented AES still "encrypts and decrypts": if there is a bug, it is
 *  usually in both the encryption and the decryption and cancels out, so the
 *  round-trip test (decrypt(encrypt(x)) == x) is NOT enough. The only
 *  way to know that it encrypts like AES is to compare against published results.
 *
 *  Vectors used:
 *    - FIPS-197, Appendix B and Appendix C.1 (one block, AES-128)
 *    - NIST SP 800-38A, F.1.1 (ECB), F.2.1 (CBC) and F.5.1 (CTR), AES-128
 *  It also tests what the simulation needs: encrypting in CTR 2 bytes at a time
 *  (one sample) and in CBC one block at a time (8 samples) must give the same
 *  result as encrypting everything at once.
 *
 *  Usage:  ./test_aes      (returns 0 if all the tests pass)
 * =============================================================================
 */
#include <stdio.h>
#include <string.h>

#include "aes128.h"

static int tests = 0;
static int passed = 0;

/* Converts a hexadecimal string ("2b7e...") into bytes. */
static void hex_to_bytes(const char *hex, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void compare(const char *name, const uint8_t *got, const uint8_t *expected, size_t n)
{
    tests++;
    if (memcmp(got, expected, n) == 0) {
        passed++;
        printf("  [OK]    %s\n", name);
    } else {
        printf("  [FAIL]  %s\n          actual:   ", name);
        for (size_t i = 0; i < n; i++) {
            printf("%02x", got[i]);
        }
        printf("\n          expected: ");
        for (size_t i = 0; i < n; i++) {
            printf("%02x", expected[i]);
        }
        printf("\n");
    }
}

int main(void)
{
    aes128_ctx ctx;
    uint8_t key[16], in[64], expected[64], out[64], iv[16], counter[16], stream_block[16];
    size_t pos;

    printf("AES-128 verification with official test vectors\n");
    printf("------------------------------------------------\n");

    /* --- FIPS-197, Appendix C.1 --------------------------------------- */
    hex_to_bytes("000102030405060708090a0b0c0d0e0f", key, 16);
    hex_to_bytes("00112233445566778899aabbccddeeff", in, 16);
    hex_to_bytes("69c4e0d86a7b0430d8cdb78070b4c55a", expected, 16);
    aes128_init(&ctx, key);
    aes128_encrypt_block(&ctx, in, out);
    compare("FIPS-197 C.1  - one-block encryption", out, expected, 16);
    aes128_decrypt_block(&ctx, expected, out);
    compare("FIPS-197 C.1  - one-block decryption", out, in, 16);

    /* --- FIPS-197, Appendix B ----------------------------------------- */
    hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
    hex_to_bytes("3243f6a8885a308d313198a2e0370734", in, 16);
    hex_to_bytes("3925841d02dc09fbdc118597196a0b32", expected, 16);
    aes128_init(&ctx, key);
    aes128_encrypt_block(&ctx, in, out);
    compare("FIPS-197 B    - one-block encryption", out, expected, 16);

    /* --- NIST SP 800-38A: same key and same plaintext (4 blocks) ------ */
    hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
    hex_to_bytes("6bc1bee22e409f96e93d7e117393172a"
                 "ae2d8a571e03ac9c9eb76fac45af8e51"
                 "30c81c46a35ce411e5fbc1191a0a52ef"
                 "f69f2445df4f9b17ad2b417be66c3710", in, 64);
    aes128_init(&ctx, key);

    /* F.1.1 ECB */
    hex_to_bytes("3ad77bb40d7a3660a89ecaf32466ef97"
                 "f5d3d58503b9699de785895a96fdbaaf"
                 "43b1cd7f598ece23881b00e3ed030688"
                 "7b0c785e27e8ad3f8223207104725dd4", expected, 64);
    aes128_ecb_encrypt(&ctx, in, out, 64);
    compare("SP 800-38A F.1.1 - ECB encryption (4 blocks)", out, expected, 64);
    aes128_ecb_decrypt(&ctx, expected, out, 64);
    compare("SP 800-38A F.1.2 - ECB decryption", out, in, 64);

    /* F.2.1 CBC */
    hex_to_bytes("7649abac8119b246cee98e9b12e9197d"
                 "5086cb9b507219ee95db113a917678b2"
                 "73bed6b8e3c1743b7116e69e22229516"
                 "3ff1caa1681fac09120eca307586e1a7", expected, 64);
    hex_to_bytes("000102030405060708090a0b0c0d0e0f", iv, 16);
    aes128_cbc_encrypt(&ctx, iv, in, out, 64);
    compare("SP 800-38A F.2.1 - CBC encryption (4 blocks)", out, expected, 64);
    hex_to_bytes("000102030405060708090a0b0c0d0e0f", iv, 16);
    aes128_cbc_decrypt(&ctx, iv, expected, out, 64);
    compare("SP 800-38A F.2.2 - CBC decryption", out, in, 64);

    /* CBC called one block at a time (like the transmitter: every 8 samples) */
    hex_to_bytes("000102030405060708090a0b0c0d0e0f", iv, 16);
    for (int b = 0; b < 4; b++) {
        aes128_cbc_encrypt(&ctx, iv, in + 16 * b, out + 16 * b, 16);
    }
    compare("CBC one block at a time == CBC all at once", out, expected, 64);

    /* F.5.1 CTR */
    hex_to_bytes("874d6191b620e3261bef6864990db6ce"
                 "9806f66b7970fdff8617187bb9fffdff"
                 "5ae4df3edbd5d35e5b4f09020db03eab"
                 "1e031dda2fbe03d1792170a0f3009cee", expected, 64);
    hex_to_bytes("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", counter, 16);
    pos = 0;
    aes128_ctr(&ctx, counter, stream_block, &pos, in, out, 64);
    compare("SP 800-38A F.5.1 - CTR encryption (4 blocks)", out, expected, 64);

    hex_to_bytes("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", counter, 16);
    pos = 0;
    aes128_ctr(&ctx, counter, stream_block, &pos, expected, out, 64);
    compare("SP 800-38A F.5.2 - CTR decryption", out, in, 64);

    /* CTR 2 bytes at a time (like the transmitter: one 16-bit sample at a time) */
    hex_to_bytes("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", counter, 16);
    pos = 0;
    for (int i = 0; i < 64; i += 2) {
        aes128_ctr(&ctx, counter, stream_block, &pos, in + i, out + i, 2);
    }
    compare("CTR 2 bytes at a time (sample by sample) == CTR all at once", out, expected, 64);

    printf("------------------------------------------------\n");
    printf("RESULT: %d of %d tests OK\n", passed, tests);
    return (passed == tests) ? 0 : 1;
}
