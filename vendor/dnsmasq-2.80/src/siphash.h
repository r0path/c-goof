/* SipHash-2-4 implementation for dnsmasq DNS query fingerprinting.
 * Replaces the insecure CRC32 (CVE-2020-25685 / DNSpooq).
 *
 * Based on the reference implementation by Jean-Philippe Aumasson and
 * Daniel J. Bernstein (public domain).
 */

#ifndef SIPHASH_H
#define SIPHASH_H

#include <stdint.h>
#include <stddef.h>

/* Initialize SipHash key from a 16-byte secret. */
void siphash_init_key(uint8_t key[16]);

/* Hash data[len] bytes using SipHash-2-4. Returns 64-bit digest. */
uint64_t siphash(const uint8_t *data, size_t len, const uint8_t key[16]);

/* Hash a DNS question section for use in query matching. */
uint64_t dns_questions_siphash(const uint8_t *data, size_t len,
                               const uint8_t key[16]);

#endif /* SIPHASH_H */
