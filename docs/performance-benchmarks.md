# IP matcher performance benchmarks

The benchmark harness measures the current IPv4/IPv6 validator and CIDR matcher without bootstrapping WordPress.

## Requirements

- PHP 7.4 or newer.
- Run from a local clone of this repository.
- No database, WordPress installation, external service, or production traffic is used.

## Run

From the repository root:

```bash
php tools/benchmark-cidr-matcher.php
```

Increase the number of full scans with:

```bash
php tools/benchmark-cidr-matcher.php --iterations=5
```

The accepted iteration range is 1–100. Output is JSON and includes PHP version, operating-system family, scenario sizes, elapsed time, comparisons per second, match count, and process peak memory.

## Scenarios

| Scenario | What it measures |
| --- | --- |
| 100 / 1,000 / 10,000 / 50,000 rules | Full scan of distinct IPv4 /32 CIDR rules |
| Hit at last rule | Worst-position successful match; all preceding rules must be checked |
| Full-scan miss | Candidate does not match any rule |
| IPv4 microbenchmark | Repeated IPv4 CIDR hit and miss |
| IPv6 microbenchmark | Repeated IPv6 CIDR hit and miss |

The generated IPv4 addresses use the benchmarking range 198.18.0.0/15. The IPv6 cases use 2001:db8::/32. These are synthetic values and are not real visitor addresses.

## Comparison protocol

1. Run the benchmark on an otherwise idle machine.
2. Record the full JSON output and machine/runtime details.
3. Use the same PHP version, hardware, operating system, and iteration count for before/after comparisons.
4. Run at least three separate benchmark invocations and compare medians; do not rely on a single run.
5. Run PHPUnit separately. A fast benchmark is not evidence of correct blocking behavior.
6. After an optimization, rerun the exact same command and compare each scenario independently.

## Interpretation and limitations

- The hit-at-last and miss scenarios intentionally exercise a complete rule scan. They do not model the distribution of real traffic or rule ordering.
- These measurements isolate matcher work. They do not include WordPress bootstrap, option retrieval, database I/O, web-server latency, concurrent requests, or cache effects.
- Peak memory is process-level PHP peak memory, not a precise per-operation allocation measurement.
- Small timing differences may be noise. No universal pass/fail timing threshold is enforced in CI.
- Do not use synthetic benchmark results alone to claim production performance or to justify a database redesign.

The baseline harness is intentionally separate from the production plugin runtime. It must not be included in the WordPress.org production package.

## Phase 5 compiled matcher optimization and results

### What changed

- Added `Aouwal_IP_Blocker_Compiled_Rules` (pure matcher used by the request handler and allowlist check).
- The client IP is normalized and packed once per request instead of once per rule comparison.
- Enabled valid rules are compiled once per request into packed binary addresses/networks with cached prefix masks; matching uses binary comparison and bitwise AND instead of re-normalizing the candidate and every CIDR rule per comparison.
- `Aouwal_IP_Blocker_Rules_Repository::get_settings()` already validates and canonicalizes stored rules, so the request handler compiles canonical values directly while keeping a normalizing path for direct callers.
- Malformed, disabled, unknown-type, invalid, and cross-family entries are still skipped/rejected exactly as before; IPv4/IPv6 family separation and CIDR boundary behavior are preserved.
- Allowlist precedence uses the same compiled matcher; PHP request interception priority (1) and the 403 response semantics are unchanged.

### Before/after benchmark

Command (same synthetic scenarios as the baseline harness, hit-at-last-rule and full-scan miss):

```bash
php tools/benchmark-compiled-matcher.php --iterations=1
```

Environment for this recorded run: PHP 8.0.30 CLI, Windows x64 (XAMPP), single invocation on 2027-01-02. `compiled` elapsed time includes per-request compile time plus scan time. Follow the comparison protocol above (multiple runs, medians, same environment) for release decisions; treat single runs as indicative only.

| IPv4 /32 rules | Case | Baseline | Compiled (compile + scan) | Speedup |
|---|---|---|---|---|
| 100 | hit last | 0.000535 s | 0.000204 s (0.000153 + 0.000052) | 2.62x |
| 100 | miss | 0.000458 s | 0.000156 s | 2.94x |
| 1,000 | hit last | 0.008525 s | 0.002128 s (0.001628 + 0.000500) | 4.01x |
| 1,000 | miss | 0.004152 s | 0.001654 s | 2.51x |
| 10,000 | hit last | 0.059671 s | 0.027364 s (0.018402 + 0.008963) | 2.18x |
| 10,000 | miss | 0.067733 s | 0.016760 s | 4.04x |
| 50,000 | hit last | 0.287301 s | 0.140180 s (0.082088 + 0.058092) | 2.05x |
| 50,000 | miss | 0.253671 s | 0.123050 s | 2.06x |

Match counts were correct for every scenario (1 hit and 0 miss per iteration). Unit tests assert equivalence between the compiled matcher and the baseline matcher across IPv4/IPv6 single, CIDR, `/0`, `/32`, `/128`, boundary, disabled, malformed, and family-separation cases.

### Rule retrieval and cache investigation (Stage 3)

- WordPress core caches options in the in-memory object cache; the non-autoloaded `aouwal_ip_blocker_settings` option is fetched once per request when `check_request()` calls `get_settings()`, and repeated reads in the same request are served from the option cache.
- `get_settings()` still validates/normalizes stored rules on each call; the request flow calls it once per request.
- No additional persistent cache or database table was added: the measured bottleneck was repeated per-comparison parsing/normalization inside the rule loop, addressed by per-request compilation. A second cache layer would add invalidation complexity across add/delete/toggle/global changes and external option edits without benchmark evidence of need.
- Non-autoloaded option storage is unchanged.

### Bulk operation and memory notes (Stage 4)

- `tests/BulkOperationsTest.php` exercises a 200-rule batch add, duplicate detection at scale, toggling 50 rules, deleting 50 rules, compiled matching for enabled/disabled entries, and failed option-write behavior during a bulk sequence (existing rules and global state remain unchanged; failures are reported as `save_failed`).
- Local filtered run of that test class completed in well under a second on PHP 8.0.30; no strict timing thresholds are asserted in CI because results depend on hardware/runtime.
- Repository mutations re-save the full option and `get_settings()` re-normalizes all stored rules, so repeated single-rule edits scale roughly quadratically in validation work with rule count. This is acceptable for the intended manual rule-management UI; no import UI, custom table, or chunked storage was added in this phase. Very large imported rule sets are outside the measured UI scope.

### Verification (Stage 5)

- PHPUnit: full suite passes on PHP 7.4, 8.0, 8.1, 8.2, and 8.3 in GitHub Actions; local PHP 8.0.30 run included 139 tests / 1123 assertions (3 environment skips for symlink/chmod on Windows, executed on Linux CI).
- PHPCS (WordPress Coding Standards) and official WordPress Plugin Check pass in CI.
- Local WordPress 7.2 + Apache 2.4.58 check after the optimization: block rule `::1` returns HTTP 403; block CIDR `::1/128` plus allowlist `::1` returns HTTP 200 (allowlist precedence preserved); clearing the allowlist returns 403; cleanup restores HTTP 200 for frontend and admin.
- Remaining limits: synthetic matcher measurements exclude WordPress bootstrap, option I/O, web-server latency, and concurrent traffic; no production performance claim is made beyond the measured relative improvement.
