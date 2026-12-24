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
