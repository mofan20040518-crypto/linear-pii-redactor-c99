#ifndef LINEAR_PII_H
#define LINEAR_PII_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    size_t emails_detected;
    size_t card_runs_masked;
    size_t bytes_scanned;
} LinearPiiReport;

/* Single-pass O(n) zero-regex PII scanner and in-place digit-run redactor.
 * Structurally immune to ReDoS backtracking; zero dynamic heap allocations. */
LinearPiiReport linear_pii_redact_inplace(char *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif
