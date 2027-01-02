<?php
/**
 * Uninstall handler.
 *
 * Settings are preserved by default. To remove them on uninstall, define
 * AOUWAL_IP_BLOCKER_DELETE_DATA as true in wp-config.php.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

if ( defined( 'AOUWAL_IP_BLOCKER_DELETE_DATA' ) && AOUWAL_IP_BLOCKER_DELETE_DATA ) {
	delete_option( 'aouwal_ip_blocker_settings' );
	delete_option( 'aouwal_ip_blocker_server_sync' );
}
