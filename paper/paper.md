---
title: 'linear-pii-redactor-c99: Zero-Regex Linear-Time Document PII Redaction in Portable C99'
tags:
  - C99
  - privacy
  - PII redaction
  - linear-time automata
  - ReDoS immunity
authors:
  - name: Mo Fan
    orcid: 0009-0008-3164-4761
    affiliation: 1
affiliations:
  - name: Independent Researcher, China
    index: 1
date: 29 December 2026
bibliography: paper.bib
---

# Summary

Automated data archiving, scientific text sharing, and compliance ingestion pipelines routinely strip personally identifiable information (PII) such as email addresses and payment-card digit sequences prior to storage. Standard scrubbing utilities predominantly rely on backtracking regular-expression engines (PCRE), which expose services to catastrophic Regular Expression Denial of Service (ReDoS) stalls on malformed or adversarial text tails [@davis2018]. `linear-pii-redactor-c99` is a zero-dependency, portable C99 library that performs single-pass, strictly $O(n)$ in-place email detection and 12–19 digit payment-card masking with zero heap allocations and structural immunity to backtracking blowups.

# Statement of Need

Research groups sharing raw telemetry logs, survey exports, or clinical text artifacts require lightweight, auditable redaction primitives that compile cleanly for native Linux/Windows binaries and sandboxed WebAssembly modules without pulling in gigabyte NLP or regex runtimes. Following Thompson's linear-time automaton discipline [@thompson1968; @cox2007], `linear-pii-redactor-c99` advances its byte cursor strictly forward once per input byte with constant stack memory, guaranteeing deterministic worst-case latency regardless of adversarial suffix repetitions.

# Architecture and Verification

The library exposes a single self-contained C99 interface (`linear_pii_redact_inplace`) with zero external dependencies beyond `<stddef.h>` and `<stdint.h>`. Across a deterministic 10,000-document benchmark containing embedded emails, hyphenated 16-digit card spans, and repeated adversarial character tails, the scanner achieves 100% recall on both email and card-run redaction with strictly linear throughput and zero heap allocations. Continuous integration verifies compilation under `-Wall -Wextra -Werror` and executes the unit and 10,000-document benchmark suite on every commit.

# References
