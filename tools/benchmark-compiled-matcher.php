<?php
/**
 * Before/after benchmark comparing the baseline per-rule matcher with the
 * compiled per-request matcher.
 *
 * Run from the repository root:
 *   php tools/benchmark-compiled-matcher.php
 *   php tools/benchmark-compiled-matcher.php --iterations=3
 *
 * CLI-only, synthetic documentation/benchmark ranges, no WordPress bootstrap.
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
require_once dirname( __DIR__ ) . '/includes/class-aouwal-compiled-rules.php';

$iterations = 1;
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
 * Build synthetic rule arrays for a rule count.
 *
 * @param int $count Number of rules.
 * @return array
 */
function aouwal_bench_rules( $count ) {
	$rules = array();

	for ( $i = 0; $i < $count; $i++ ) {
		$rules[] = array(
			'id'      => 'r-' . $i,
			'type'    => 'cidr',
			'value'   => '198.18.' . (int) floor( $i / 256 ) . '.' . ( $i % 256 ) . '/32',
			'enabled' => true,
		);
	}

	return $rules;
}

/**
 * Baseline matcher: normalize candidate and rule CIDR per comparison.
 *
 * @param array  $rules      Rules.
 * @param string $candidate  Candidate IP.
 * @param int    $iterations Iterations.
 * @return array
 */
function aouwal_bench_baseline( $rules, $candidate, $iterations ) {
	$matches = 0;
	$start   = hrtime( true );

	for ( $iteration = 0; $iteration < $iterations; $iteration++ ) {
		foreach ( $rules as $rule ) {
			if ( Aouwal_IP_Blocker_CIDR_Matcher::matches( $candidate, $rule['value'] ) ) {
				$matches++;
				break;
			}
		}
	}

	$elapsed_ns = hrtime( true ) - $start;
	$elapsed_s  = $elapsed_ns / 1000000000;

	return array(
		'iterations'      => $iterations,
		'matches'         => $matches,
		'elapsed_seconds' => round( $elapsed_s, 6 ),
		'rule_scans_per_second' => $elapsed_s > 0 ? (int) round( ( count( $rules ) * $iterations ) / $elapsed_s ) : null,
	);
}

/**
 * Compiled matcher: compile once per request, then scan packed rules.
 *
 * @param array  $rules      Rules.
 * @param string $candidate  Candidate IP.
 * @param int    $iterations Iterations.
 * @return array
 */
function aouwal_bench_compiled( $rules, $candidate, $iterations ) {
	$compile_start = hrtime( true );
	$compiled      = Aouwal_IP_Blocker_Compiled_Rules::compile( $rules, true );
	$compile_s     = ( hrtime( true ) - $compile_start ) / 1000000000;

	$matches = 0;
	$scan_ns = 0;

	for ( $iteration = 0; $iteration < $iterations; $iteration++ ) {
		$packed    = Aouwal_IP_Blocker_Compiled_Rules::pack_client_ip( $candidate );
		$scan_start = hrtime( true );

		if ( Aouwal_IP_Blocker_Compiled_Rules::matches_packed( $packed, $compiled ) ) {
			$matches++;
		}

		$scan_ns += ( hrtime( true ) - $scan_start );
	}

	$scan_s = $scan_ns / 1000000000;

	return array(
		'iterations'      => $iterations,
		'matches'         => $matches,
		'compile_seconds' => round( $compile_s, 6 ),
		'elapsed_seconds' => round( $compile_s + $scan_s, 6 ),
		'scan_seconds'    => round( $scan_s, 6 ),
		'rule_scans_per_second' => ( $compile_s + $scan_s ) > 0 ? (int) round( ( count( $rules ) * $iterations ) / ( $compile_s + $scan_s ) ) : null,
	);
}

$scenarios = array();

foreach ( array( 100, 1000, 10000, 50000 ) as $count ) {
	$rules     = aouwal_bench_rules( $count );
	$last_ip   = '198.18.' . (int) floor( ( $count - 1 ) / 256 ) . '.' . ( ( $count - 1 ) % 256 );
	$miss_ip   = '198.19.0.1';
	$hit_base  = aouwal_bench_baseline( $rules, $last_ip, $iterations );
	$hit_comp  = aouwal_bench_compiled( $rules, $last_ip, $iterations );
	$miss_base = aouwal_bench_baseline( $rules, $miss_ip, $iterations );
	$miss_comp = aouwal_bench_compiled( $rules, $miss_ip, $iterations );

	$scenarios[] = array(
		'rule_count'            => $count,
		'hit_at_last_rule'      => array(
			'baseline' => $hit_base,
			'compiled' => $hit_comp,
			'speedup'  => $hit_comp['elapsed_seconds'] > 0 ? round( $hit_base['elapsed_seconds'] / $hit_comp['elapsed_seconds'], 2 ) : null,
		),
		'full_scan_miss'        => array(
			'baseline' => $miss_base,
			'compiled' => $miss_comp,
			'speedup'  => $miss_comp['elapsed_seconds'] > 0 ? round( $miss_base['elapsed_seconds'] / $miss_comp['elapsed_seconds'], 2 ) : null,
		),
	);
}

echo json_encode(
	array(
		'benchmark'   => 'aouwal-ip-blocker-compiled-matcher-phase5',
		'environment' => array(
			'php_version'      => PHP_VERSION,
			'php_sapi'         => PHP_SAPI,
			'os'               => PHP_OS_FAMILY,
			'iterations'       => $iterations,
			'generated_at_utc' => gmdate( 'c' ),
			'peak_memory_bytes' => memory_get_peak_usage( true ),
		),
		'methodology' => array(
			'baseline' => 'Existing Aouwal_IP_Blocker_CIDR_Matcher::matches() loop: normalizes candidate and rule and packs addresses per comparison.',
			'compiled' => 'Aouwal_IP_Blocker_Compiled_Rules::compile() once per request plus packed scan; elapsed_seconds includes compile time.',
			'limitations' => 'Synthetic matcher-only measurements; excludes WordPress bootstrap, option reads, web-server latency, and concurrent traffic.',
		),
		'scenarios'   => $scenarios,
	),
	JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
) . "\n";
