<?php
/**
 * Resolve the connecting client IP without trusting arbitrary headers.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Trusted-proxy aware client IP resolver.
 */
final class Aouwal_IP_Blocker_IP_Resolver {

	/**
	 * Return the client address.
	 *
	 * By default only REMOTE_ADDR is trusted. A site owner may define
	 * AOUWAL_IP_BLOCKER_TRUSTED_PROXIES as an array of proxy IPs/CIDRs.
	 * CF-Connecting-IP is read only when REMOTE_ADDR matches that list.
	 *
	 * @return string|false
	 */
	public static function get_client_ip() {
		$remote_address = isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] )
			? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) )
			: '';
		$remote         = Aouwal_IP_Blocker_IP_Validator::normalize_ip( $remote_address );

		if ( false === $remote ) {
			return false;
		}

		if ( ! defined( 'AOUWAL_IP_BLOCKER_TRUSTED_PROXIES' ) || ! is_array( AOUWAL_IP_BLOCKER_TRUSTED_PROXIES ) ) {
			return $remote;
		}

		$trusted = false;
		foreach ( AOUWAL_IP_BLOCKER_TRUSTED_PROXIES as $proxy_rule ) {
			if ( ! is_string( $proxy_rule ) ) {
				continue;
			}

			$proxy_ip = Aouwal_IP_Blocker_IP_Validator::normalize_ip( $proxy_rule );
			if ( false !== $proxy_ip && hash_equals( $proxy_ip, $remote ) ) {
				$trusted = true;
				break;
			}

			$proxy_cidr = Aouwal_IP_Blocker_IP_Validator::normalize_cidr( $proxy_rule );
			if ( false !== $proxy_cidr && Aouwal_IP_Blocker_CIDR_Matcher::matches( $remote, $proxy_cidr ) ) {
				$trusted = true;
				break;
			}
		}

		if ( ! $trusted ) {
			return $remote;
		}

		// Cloudflare's header is accepted only from an explicitly trusted proxy.
		$cloudflare_header = isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) && is_string( $_SERVER['HTTP_CF_CONNECTING_IP'] )
			? sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) )
			: '';

		if ( '' !== $cloudflare_header ) {
			$cloudflare_ip = Aouwal_IP_Blocker_IP_Validator::normalize_ip( $cloudflare_header );
			if ( false !== $cloudflare_ip ) {
				return $cloudflare_ip;
			}
		}

		return $remote;
	}
}
