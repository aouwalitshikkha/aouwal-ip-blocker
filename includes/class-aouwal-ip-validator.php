<?php
/**
 * IP and CIDR validation utilities.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * IP and CIDR validation and normalization utilities.
 */
final class Aouwal_IP_Blocker_IP_Validator {

	/**
	 * Validate and normalize a single IP address.
	 *
	 * @param string $ip Candidate address.
	 * @return string|false Normalized address or false.
	 */
	public static function normalize_ip( $ip ) {
		if ( ! is_string( $ip ) || '' === $ip || trim( $ip ) !== $ip ) {
			return false;
		}

		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}

		$packed = inet_pton( $ip );
		if ( false === $packed ) {
			return false;
		}

		$normalized = inet_ntop( $packed );
		return false === $normalized ? false : strtolower( $normalized );
	}

	/**
	 * Validate and normalize a CIDR network.
	 *
	 * Host bits are cleared so equivalent networks have one canonical value.
	 *
	 * @param string $cidr Candidate CIDR.
	 * @return string|false Canonical CIDR or false.
	 */
	public static function normalize_cidr( $cidr ) {
		if ( ! is_string( $cidr ) || '' === $cidr || trim( $cidr ) !== $cidr ) {
			return false;
		}

		if ( 1 !== substr_count( $cidr, '/' ) ) {
			return false;
		}

		list( $ip, $prefix_text ) = explode( '/', $cidr, 2 );

		if ( '' === $prefix_text || ! ctype_digit( $prefix_text ) ) {
			return false;
		}

		$normalized_ip = self::normalize_ip( $ip );
		if ( false === $normalized_ip ) {
			return false;
		}

		$packed = inet_pton( $normalized_ip );
		$bits   = 8 * strlen( $packed );
		$prefix = (int) $prefix_text;

		if ( (string) $prefix !== $prefix_text ) {
			// Reject non-canonical numeric forms such as /024.
			return false;
		}

		if ( $prefix < 0 || $prefix > $bits ) {
			return false;
		}

		$network    = self::mask_packed_address( $packed, $prefix );
		$network_ip = inet_ntop( $network );

		if ( false === $network_ip ) {
			return false;
		}

		return strtolower( $network_ip ) . '/' . $prefix;
	}

	/**
	 * Apply a network prefix to a packed IP address.
	 *
	 * @param string  $packed Packed address.
	 * @param integer $prefix Prefix length.
	 * @return string
	 */
	public static function mask_packed_address( $packed, $prefix ) {
		$length    = strlen( $packed );
		$output    = '';
		$remaining = (int) $prefix;

		for ( $i = 0; $i < $length; $i++ ) {
			if ( $remaining >= 8 ) {
				$output    .= $packed[ $i ];
				$remaining -= 8;
				continue;
			}

			if ( $remaining <= 0 ) {
				$output .= chr( 0 );
				continue;
			}

			$mask      = ( 0xFF << ( 8 - $remaining ) ) & 0xFF;
			$output   .= chr( ord( $packed[ $i ] ) & $mask );
			$remaining = 0;
		}

		return $output;
	}
}
