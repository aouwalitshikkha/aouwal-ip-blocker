<?php
/**
 * Synthetic baseline benchmark for the IP/CIDR matcher.
 *
 * Run from the repository root:
 *   php tools/benchmark-cidr-matcher.php
 *   php tools/benchmark-cidr-matcher.php --iterations=5
 *
 * This script is CLI-only and uses documentation-only TEST-NET/benchmark
 * addresses. It does not bootstrap WordPress or contact a network.
 *
 * @package Aouwal_IP_Blocker
 */

if ( 'cli' !== PHP_SAPI ) {
	exit( 1 );
}

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', dirname( __DIR__ ) . DIRECTORY_SEPARATOR );
}

require_once dirname( __DIR__ ) . '/includes/class-aouwal-ip-validator.php';
require_once dirname( __DIR__ ) . '/includes/class-aouwal-cidr-matcher.php';

$iterations = 3;
foreach ( $argv as $argument ) {
	if ( 0 === strpos( $argument, '--iterations=' ) ) {
		$value = substr( $argument, strlen( '--iterations=' ) );
		if ( ctype_digit( $value ) && (int) $value > 0 && (int) $value <= 100 ) {
			$iterations = (int) $value;
		} else {
			fwrite( STDERR, "Invalid --iterations value. Use an integer from 1 to 100.\n" );
			exit( 2 );
		}
	}
}

/**
 * Generate deterministic, unique IPv4 /32 networks in the benchmarking range.
 *
 * @param int $count Number of rules.
 * @return array
 */
function aouwal_benchmark_ipv4_rules( $count ) {
	$rules = array();

	for ( $i = 0; $i < $count; $i++ ) {
		$address = '198.18.' . (int) floor( $i / 256 ) . '.' . ( $i % 256 );
		$rules[] = $address . '/32';
	}

	return $rules;
}

/**
 * Time a complete scan using the current production matcher.
 *
 * @param array  $rules       CIDR rules.
 * @param string $candidate  Candidate address.
 * @param int    $iterations Number of scans.
 * @return array
 */
function aouwal_benchmark_scan( $rules, $candidate, $iterations ) {
	$comparisons = 0;
	$matches     = 0;
	$start       = hrtime( true );

	for ( $iteration = 0; $iteration < $iterations; $iteration++ ) {
		$matched = false;

		foreach ( $rules as $rule ) {
			$comparisons++;
			if ( Aouwal_IP_Blocker_CIDR_Matcher::matches( $candidate, $rule ) ) {
				$matches++;
				$matched = true;
				break;
			}
		}

		// A miss is intentionally a complete scan; a hit can stop at the last rule.
		unset( $matched );
	}

	$elapsed_ns = hrtime( true ) - $start;
	$elapsed_s  = $elapsed_ns / 1000000000;

	return array(
		'iterations'             => $iterations,
		'comparisons'            => $comparisons,
		'matches'                => $matches,
		'elapsed_seconds'        => round( $elapsed_s, 6 ),
		'comparisons_per_second' => $elapsed_s > 0 ? (int) round( $comparisons / $elapsed_s ) : null,
	);
}

/**
 * Run a repeated single-rule matcher microbenchmark.
 *
 * @param string $ip         Candidate IP.
 * @param string $cidr       CIDR network.
 * @param int    $iterations Number of calls.
 * @return array
 */
function aouwal_benchmark_micro( $ip, $cidr, $iterations ) {
	$start   = hrtime( true );
	$matches = 0;

	for ( $i = 0; $i < $iterations; $i++ ) {
		if ( Aouwal_IP_Blocker_CIDR_Matcher::matches( $ip, $cidr ) ) {
			$matches++;
		}
	}

	$elapsed_ns = hrtime( true ) - $start;
	$elapsed_s  = $elapsed_ns / 1000000000;

	return array(
		'iterations'      => $iterations,
		'matches'         => $matches,
		'elapsed_seconds' => round( $elapsed_s, 6 ),
		'operations_per_second' => $elapsed_s > 0 ? (int) round( $iterations / $elapsed_s ) : null,
	);
}

// Warm up the matcher before collecting measurements.
Aouwal_IP_Blocker_CIDR_Matcher::matches( '198.18.0.1', '198.18.0.0/24' );
Aouwal_IP_Blocker_CIDR_Matcher::matches( '2001:db8::1', '2001:db8::/32' );

$results = array(
	'benchmark' => 'aouwal-ip-blocker-cidr-baseline',
	'environment' => array(
		'php_version' => PHP_VERSION,
		'php_sapi'    => PHP_SAPI,
		'os'          => PHP_OS_FAMILY,
		'iterations'  => $iterations,
		'generated_at_utc' => gmdate( 'c' ),
	),
	'methodology' => array(
		'warmup' => 'One IPv4 and one IPv6 match call before measurement.',
		'address_data' => 'Synthetic documentation-only IPv4 benchmark range 198.18.0.0/15 and IPv6 documentation prefix 2001:db8::/32.',
		'hit_case' => 'Candidate is the final /32 rule; the scan must examine all rules before matching.',
		'miss_case' => 'Candidate is outside all generated /32 rules; the scan examines every rule.',
		'limitations' => 'Synthetic matcher-only measurements. Does not include WordPress bootstrap, database option retrieval, web-server latency, concurrent traffic, or production workload distribution.',
	),
	'scenarios' => array(),
);

foreach ( array( 100, 1000, 10000, 50000 ) as $rule_count ) {
	$rules = aouwal_benchmark_ipv4_rules( $rule_count );
	$hit_ip = substr( $rules[ $rule_count - 1 ], 0, strpos( $rules[ $rule_count - 1 ], '/' ) );
	$miss_ip = '203.0.113.254';

	$results['scenarios'][] = array(
		'rule_count' => $rule_count,
		'hit_at_last_rule' => aouwal_benchmark_scan( $rules, $hit_ip, $iterations ),
		'full_scan_miss' => aouwal_benchmark_scan( $rules, $miss_ip, $iterations ),
		'peak_memory_bytes' => memory_get_peak_usage( true ),
	);

	unset( $rules );
}

$micro_iterations = $iterations * 10000;
$results['microbenchmarks'] = array(
	'ipv4_hit' => aouwal_benchmark_micro( '198.18.0.10', '198.18.0.0/24', $micro_iterations ),
	'ipv4_miss' => aouwal_benchmark_micro( '203.0.113.10', '198.18.0.0/24', $micro_iterations ),
	'ipv6_hit' => aouwal_benchmark_micro( '2001:db8:abcd::1', '2001:db8::/32', $micro_iterations ),
	'ipv6_miss' => aouwal_benchmark_micro( '2001:db9::1', '2001:db8::/32', $micro_iterations ),
);

echo json_encode( $results, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . PHP_EOL;
