<?php
/**
 * Pure Apache 2.4 authorization rules generator.
 *
 * Generates the plugin-owned .htaccess block exclusively from validated,
 * enabled IPv4/IPv6 single-address and CIDR rules. It never accepts raw
 * directives or arbitrary configuration text and performs no file I/O.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Pure Apache 2.4 authorization rules generator.
 */
final class Aouwal_IP_Blocker_Apache_Rules_Generator {

	/**
	 * Whether automatic .htaccess management may be considered for a server.
	 *
	 * @param string $server Detected server identifier.
	 * @return bool
	 */
	public static function is_supported_server( $server ) {
		return is_string( $server ) && in_array( strtolower( $server ), array( 'apache', 'litespeed' ), true );
	}

	/**
	 * Generate the managed block from stored settings.
	 *
	 * Returns an empty string when global blocking is disabled or there are no
	 * enabled valid rules, which signals that the managed section should be
	 * absent from the file.
	 *
	 * @param mixed $settings Settings array with enabled and rules keys.
	 * @return string Managed block with LF line endings, or empty string.
	 */
	public static function generate( $settings ) {
		if ( ! is_array( $settings ) || empty( $settings['enabled'] ) ) {
			return '';
		}

		$rules = isset( $settings['rules'] ) && is_array( $settings['rules'] ) ? $settings['rules'] : array();

		return self::build_block( self::entries( $rules ) );
	}

	/**
	 * Extract canonical entries from validated, enabled stored rules.
	 *
	 * Malformed stored entries and disabled rules are skipped. Duplicate
	 * canonical entries are emitted once, preserving rule order.
	 *
	 * @param mixed $rules Stored rules.
	 * @return array List of canonical IP addresses and CIDR networks.
	 */
	public static function entries( $rules ) {
		if ( ! is_array( $rules ) ) {
			return array();
		}

		$entries = array();
		$seen    = array();

		foreach ( $rules as $rule ) {
			if ( ! is_array( $rule ) || empty( $rule['enabled'] ) ) {
				continue;
			}

			if ( ! isset( $rule['type'], $rule['value'] ) || ! is_string( $rule['type'] ) || ! is_string( $rule['value'] ) ) {
				continue;
			}

			if ( 'single' === $rule['type'] ) {
				$normalized = Aouwal_IP_Blocker_IP_Validator::normalize_ip( $rule['value'] );
			} elseif ( 'cidr' === $rule['type'] ) {
				$normalized = Aouwal_IP_Blocker_IP_Validator::normalize_cidr( $rule['value'] );
			} else {
				$normalized = false;
			}

			if ( false === $normalized || isset( $seen[ $normalized ] ) ) {
				continue;
			}

			$seen[ $normalized ] = true;
			$entries[]           = $normalized;
		}

		return $entries;
	}

	/**
	 * Build the managed block from canonical entries.
	 *
	 * @param array $entries Canonical IP addresses and CIDR networks.
	 * @return string
	 */
	private static function build_block( $entries ) {
		if ( empty( $entries ) ) {
			return '';
		}

		$lines = array(
			Aouwal_IP_Blocker_Managed_Section::BEGIN_MARKER,
			'<RequireAll>',
			'    Require all granted',
		);

		foreach ( $entries as $entry ) {
			$lines[] = '    Require not ip ' . $entry;
		}

		$lines[] = '</RequireAll>';
		$lines[] = Aouwal_IP_Blocker_Managed_Section::END_MARKER;

		return implode( "\n", $lines );
	}
}
