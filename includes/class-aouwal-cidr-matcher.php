<?php
/**
 * Binary IP and CIDR matching.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Binary IP and CIDR matching.
 */
final class Aouwal_IP_Blocker_CIDR_Matcher {

	/**
	 * Determine whether an IP address belongs to a CIDR network.
	 *
	 * @param string $ip   Candidate IP.
	 * @param string $cidr Canonical or valid CIDR.
	 * @return bool
	 */
	public static function matches( $ip, $cidr ) {
		$normalized_ip   = Aouwal_IP_Blocker_IP_Validator::normalize_ip( $ip );
		$normalized_cidr = Aouwal_IP_Blocker_IP_Validator::normalize_cidr( $cidr );

		if ( false === $normalized_ip || false === $normalized_cidr ) {
			return false;
		}

		list( $network_ip, $prefix_text ) = explode( '/', $normalized_cidr, 2 );

		$packed_ip      = inet_pton( $normalized_ip );
		$packed_network = inet_pton( $network_ip );

		// Different address families must never match.
		if ( strlen( $packed_ip ) !== strlen( $packed_network ) ) {
			return false;
		}

		$prefix = (int) $prefix_text;

		return hash_equals(
			Aouwal_IP_Blocker_IP_Validator::mask_packed_address( $packed_ip, $prefix ),
			$packed_network
		);
	}
}
