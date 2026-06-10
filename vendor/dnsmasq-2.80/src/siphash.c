/* SipHash-2-4 implementation for dnsmasq.
 * Replaces insecure CRC32 used for DNS query matching (CVE-2020-25685).
 *
 * Reference: https://131002.net/siphash/siphash.pdf
 * Original authors: Jean-Philippe Aumasson, Daniel J. Bernstein (public domain)
 */

#include "siphash.h"
#include <string.h>

#define ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))

#define SIPROUND                                        \
  do {                                                  \
    v0 += v1; v1 = ROTL(v1, 13); v1 ^= v0; v0 = ROTL(v0, 32); \
    v2 += v3; v3 = ROTL(v3, 16); v3 ^= v2;             \
    v0 += v3; v3 = ROTL(v3, 21); v3 ^= v0;             \
    v2 += v1; v1 = ROTL(v1, 17); v1 ^= v2; v2 = ROTL(v2, 32); \
  } while (0)

uint64_t siphash(const uint8_t *in, size_t inlen, const uint8_t k[16])
{
    uint64_t v0, v1, v2, v3;
    uint64_t k0, k1;
    uint64_t m;
    int i;
    const uint8_t *end = in + inlen - (inlen % sizeof(uint64_t));
    int left = (int)(inlen & 7);
    uint64_t b = ((uint64_t)inlen) << 56;

    /* Load key */
    memcpy(&k0, k, 8);
    memcpy(&k1, k + 8, 8);

    v0 = k0 ^ UINT64_C(0x736f6d6570736575);
    v1 = k1 ^ UINT64_C(0x646f72616e646f6d);
    v2 = k0 ^ UINT64_C(0x6c7967656e657261);
    v3 = k1 ^ UINT64_C(0x7465646279746573);

    for (; in != end; in += 8) {
        memcpy(&m, in, sizeof(m));
        v3 ^= m;
        for (i = 0; i < 2; i++) SIPROUND;
        v0 ^= m;
    }

    switch (left) {
    case 7: b |= ((uint64_t)in[6]) << 48; /* fall through */
    case 6: b |= ((uint64_t)in[5]) << 40; /* fall through */
    case 5: b |= ((uint64_t)in[4]) << 32; /* fall through */
    case 4: b |= ((uint64_t)in[3]) << 24; /* fall through */
    case 3: b |= ((uint64_t)in[2]) << 16; /* fall through */
    case 2: b |= ((uint64_t)in[1]) <<  8; /* fall through */
    case 1: b |= ((uint64_t)in[0]);       break;
    case 0: break;
    }

    v3 ^= b;
    for (i = 0; i < 2; i++) SIPROUND;
    v0 ^= b;

    v2 ^= 0xff;
    for (i = 0; i < 4; i++) SIPROUND;

    return v0 ^ v1 ^ v2 ^ v3;
}
