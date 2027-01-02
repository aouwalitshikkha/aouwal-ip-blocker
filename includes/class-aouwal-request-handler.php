<?php
/**
 * Early request interception.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Early PHP request interception and blocking.
 */
final class Aouwal_IP_Blocker_Request_Handler {

	/**
	 * Register the request check.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'plugins_loaded', array( __CLASS__, 'check_request' ), 1 );
	}

	/**
	 * Check the current client against enabled rules.
	 *
	 * @return void
	 */
	public static function check_request() {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ( defined( 'AOUWAL_IP_BLOCKER_DISABLE' ) && AOUWAL_IP_BLOCKER_DISABLE ) ) {
			return;
		}

		$settings = Aouwal_IP_Blocker_Rules_Repository::get_settings();

		if ( empty( $settings['enabled'] ) || empty( $settings['rules'] ) ) {
			return;
		}

		$client_ip = Aouwal_IP_Blocker_IP_Resolver::get_client_ip();
		if ( false === $client_ip ) {
			// Fail open when the server does not provide a valid remote address.
			return;
		}

		if ( self::is_allowlisted( $client_ip, $settings ) ) {
			return;
		}

		$packed_client = Aouwal_IP_Blocker_Compiled_Rules::pack_client_ip( $client_ip );

		if ( false === $packed_client ) {
			return;
		}

		// Rules from the repository are already validated and canonical; compile them once for this request.
		$compiled_rules = Aouwal_IP_Blocker_Compiled_Rules::compile( $settings['rules'], true );

		if ( Aouwal_IP_Blocker_Compiled_Rules::matches_packed( $packed_client, $compiled_rules ) ) {
			self::forbidden();
		}
	}

	/**
	 * Check whether the client matches an enabled allowlist entry.
	 *
	 * @param string $client_ip Resolved client IP.
	 * @param array  $settings  Plugin settings.
	 * @return bool
	 */
	public static function is_allowlisted( $client_ip, $settings ) {
		if ( ! is_array( $settings ) || empty( $settings['allowlist'] ) || ! is_array( $settings['allowlist'] ) ) {
			return false;
		}

		$packed = Aouwal_IP_Blocker_Compiled_Rules::pack_client_ip( $client_ip );

		if ( false === $packed ) {
			return false;
		}

		// Allowlist values from the repository are already validated and canonical.
		$compiled = Aouwal_IP_Blocker_Compiled_Rules::compile( $settings['allowlist'], true );

		return Aouwal_IP_Blocker_Compiled_Rules::matches_packed( $packed, $compiled );
	}

	/**
	 * Send a non-cacheable 403 response and stop WordPress execution.
	 *
	 * @return void
	 */
	private static function forbidden() {
		if ( ! headers_sent() ) {
			status_header( 403 );
			nocache_headers();
			header( 'Content-Type: text/plain; charset=utf-8' );
		}

		echo 'Forbidden'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		exit;
	}
}
