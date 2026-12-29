#include "linear_pii.h"

static int is_ascii_digit(char c) {
    return c >= '0' && c <= '9';
}

static int is_email_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '+';
}

LinearPiiReport linear_pii_redact_inplace(char *buf, size_t len) {
    LinearPiiReport rep = {0, 0, len};
    if (!buf || len == 0) {
        return rep;
    }

    int in_local = 0;
    int seen_at = 0;
    int seen_dot_after_at = 0;
    size_t email_start = 0;

    size_t digit_count = 0;
    size_t run_start = 0;
    int in_run = 0;

    for (size_t i = 0; i <= len; ++i) {
        char c = (i < len) ? buf[i] : ' ';

        /* 1. Single-pass deterministic email recognizer */
        if (c == '@' && in_local && !seen_at) {
            seen_at = 1;
        } else if (c == '.' && seen_at) {
            seen_dot_after_at = 1;
        } else if (is_email_char(c)) {
            if (!in_local && !seen_at) {
                in_local = 1;
                email_start = i;
            }
        } else {
            if (seen_at && seen_dot_after_at && i > email_start + 3) {
                rep.emails_detected++;
                for (size_t k = email_start; k < i; ++k) {
                    if (buf[k] != '@') {
                        buf[k] = '*';
                    }
                }
            }
            in_local = 0;
            seen_at = 0;
            seen_dot_after_at = 0;
        }

        /* 2. Single-pass 12..19 digit payment-card run redactor */
        if (is_ascii_digit(c)) {
            if (!in_run) {
                in_run = 1;
                run_start = i;
                digit_count = 0;
            }
            digit_count++;
        } else if (in_run && (c == '-' || c == ' ')) {
            /* allow separators inside card digit runs */
        } else {
            if (in_run && digit_count >= 12 && digit_count <= 19) {
                rep.card_runs_masked++;
                for (size_t k = run_start; k < i; ++k) {
                    if (is_ascii_digit(buf[k])) {
                        buf[k] = 'X';
                    }
                }
            }
            in_run = 0;
            digit_count = 0;
        }
    }
    return rep;
}
