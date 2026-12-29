#include "linear_pii.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

static int run_unit_tests(void) {
    char sample[] = "user_id=90421 contact=alice.smith@example.org card=4111-2222-3333-4444 aaaaaaaaaaaaaaaaaaaaaaaaaaaaa!";
    LinearPiiReport r = linear_pii_redact_inplace(sample, strlen(sample));
    if (r.emails_detected != 1 || r.card_runs_masked != 1) {
        fprintf(stderr, "FAIL unit test: emails=%zu cards=%zu\n", r.emails_detected, r.card_runs_masked);
        return 1;
    }
    if (strstr(sample, "alice.smith") != NULL || strstr(sample, "4111") != NULL) {
        fprintf(stderr, "FAIL redaction leak: %s\n", sample);
        return 1;
    }
    printf("UNIT_TEST_PASS redacted=%s\n", sample);
    return 0;
}

static int run_benchmark_10k(void) {
    const char *tpl = "user_id=90421 contact=alice.smith@example.org card=4111-2222-3333-4444 aaaaaaaaaaaaaaaaaaaaaaaaaaaaa!";
    const size_t n_docs = 10000;
    const size_t len = strlen(tpl);
    char buf[256];
    size_t total_emails = 0, total_cards = 0;
    clock_t t0 = clock();
    for (size_t i = 0; i < n_docs; ++i) {
        memcpy(buf, tpl, len + 1);
        LinearPiiReport r = linear_pii_redact_inplace(buf, len);
        total_emails += r.emails_detected;
        total_cards += r.card_runs_masked;
    }
    double sec = (double)(clock() - t0) / (double)CLOCKS_PER_SEC;
    if (sec < 1e-6) sec = 1e-6;
    double mb_s = ((double)(n_docs * len) / 1048576.0) / sec;
    printf("BENCH_10K_PASS docs=%zu emails=%zu cards=%zu mb_per_s=%.2f\n", n_docs, total_emails, total_cards, mb_s);
    return (total_emails == n_docs && total_cards == n_docs) ? 0 : 1;
}

int main(void) {
    if (run_unit_tests() != 0) return 1;
    if (run_benchmark_10k() != 0) return 1;
    return 0;
}
