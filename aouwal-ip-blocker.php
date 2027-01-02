<?php
/**
 * Plugin Name: Aouwal IP Blocker
 * Description: Block individual IPv4/IPv6 addresses and CIDR networks from accessing WordPress.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 * Author: Aouwal
 * License: GPL-2.0-or-later
 * Text Domain: aouwal-ip-blocker
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'AOUWAL_IP_BLOCKER_VERSION', '1.0.0' );
define( 'AOUWAL_IP_BLOCKER_FILE', __FILE__ );
define( 'AOUWAL_IP_BLOCKER_DIR', plugin_dir_path( __FILE__ ) );

require_once AOUWAL_IP_BLOCKER_DIR . 'includes/class-aouwal-ip-validator.php';
require_once AOUWAL_IP_BLOCKER_DIR . 'includes/class-aouwal-cidr-matcher.php';
require_once AOUWAL_IP_BLOCKER_DIR . 'includes/class-aouwal-compiled-rules.php';
require_once AOUWAL_IP_BLOCKER_DIR . 'includes/class-aouwal-managed-section.php';
require_once AOUWAL_IP_BLOCKER_DIR . 'includes/class-aouwal-apache-rules-generator.php';
require_once AOUWAL_IP_BLOCKER_DIR . 'includes/class-aouwal-htaccess-manager.php';
require_once AOUWAL_IP_BLOCKER_DIR . 'includes/class-aouwal-server-sync.php';
require_once AOUWAL_IP_BLOCKER_DIR . 'includes/class-aouwal-ip-resolver.php';
require_once AOUWAL_IP_BLOCKER_DIR . 'includes/class-aouwal-server-capability.php';
require_once AOUWAL_IP_BLOCKER_DIR . 'includes/class-aouwal-server-status.php';
require_once AOUWAL_IP_BLOCKER_DIR . 'includes/class-aouwal-rules-repository.php';
require_once AOUWAL_IP_BLOCKER_DIR . 'includes/class-aouwal-request-handler.php';
require_once AOUWAL_IP_BLOCKER_DIR . 'includes/class-aouwal-admin.php';

/**
 * Main plugin bootstrap.
 */
final class Aouwal_IP_Blocker {

	/**
	 * Start the plugin.
	 *
	 * @return void
	 */
	public static function init() {
		register_activation_hook( AOUWAL_IP_BLOCKER_FILE, array( __CLASS__, 'activate' ) );
		register_deactivation_hook( AOUWAL_IP_BLOCKER_FILE, array( __CLASS__, 'deactivate' ) );

		// Run before normal WordPress request handling and before theme loading.
		add_action( 'plugins_loaded', array( __CLASS__, 'load' ), 0 );
	}

	/**
	 * Create default settings without overwriting existing configuration.
	 *
	 * @return void
	 */
	public static function activate() {
		Aouwal_IP_Blocker_Rules_Repository::maybe_create_defaults();
	}

	/**
	 * Deactivation intentionally preserves rules.
	 *
	 * @return void
	 */
	public static function deactivate() {
		// No cleanup: administrators may reactivate the plugin later.
	}

	/**
	 * Initialize request handling and the dashboard.
	 *
	 * @return void
	 */
	public static function load() {
		if ( defined( 'AOUWAL_IP_BLOCKER_DISABLE' ) && AOUWAL_IP_BLOCKER_DISABLE ) {
			return;
		}

		Aouwal_IP_Blocker_Request_Handler::check_request();

		if ( is_admin() ) {
			Aouwal_IP_Blocker_Admin::init();
		}
	}
}

Aouwal_IP_Blocker::init();
