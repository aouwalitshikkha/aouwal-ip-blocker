<?php
/**
 * Opt-in server integration synchronization service.
 *
 * Synchronizes the managed .htaccess section from validated rules when the
 * administrator explicitly opts in. PHP blocking remains the primary
 * compatibility and failure fallback regardless of integration state.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Opt-in server integration synchronization service.
 */
final class Aouwal_IP_Blocker_Server_Sync {

	const OPTION_NAME     = 'aouwal_ip_blocker_server_sync';
	const BACKUP_DIR_NAME = 'aouwal-ip-blocker-backups';

	/**
	 * Default integration state.
	 *
	 * @return array
	 */
	public static function defaults() {
		return array(
			'enabled'              => false,
			'last_result'          => '',
			'last_attempt_at'      => 0,
			'last_synced_at'       => 0,
			'last_rule_count'      => 0,
			'last_server'          => '',
			'last_error'           => '',
			'last_backup'          => '',
			'last_changed'         => false,
			'enforcement_verified' => false,
		);
	}

	/**
	 * Read normalized integration state.
	 *
	 * @return array
	 */
	public static function get_state() {
		$stored = get_option( self::OPTION_NAME, array() );
		$state  = wp_parse_args( is_array( $stored ) ? $stored : array(), self::defaults() );

		$state['enabled']              = ! empty( $state['enabled'] );
		$state['last_result']          = is_string( $state['last_result'] ) ? $state['last_result'] : '';
		$state['last_attempt_at']      = (int) $state['last_attempt_at'];
		$state['last_synced_at']       = (int) $state['last_synced_at'];
		$state['last_rule_count']      = (int) $state['last_rule_count'];
		$state['last_server']          = is_string( $state['last_server'] ) ? $state['last_server'] : '';
		$state['last_error']           = is_string( $state['last_error'] ) ? $state['last_error'] : '';
		$state['last_backup']          = is_string( $state['last_backup'] ) ? $state['last_backup'] : '';
		$state['last_changed']         = ! empty( $state['last_changed'] );
		$state['enforcement_verified'] = false;

		return $state;
	}

	/**
	 * Save integration state without autoloading.
	 *
	 * @param array $state State.
	 * @return bool
	 */
	public static function save_state( $state ) {
		$state['enforcement_verified'] = false;

		if ( false === get_option( self::OPTION_NAME, false ) ) {
			return add_option( self::OPTION_NAME, $state, '', false );
		}

		return update_option( self::OPTION_NAME, $state, false );
	}

	/**
	 * Whether the administrator opted into server integration.
	 *
	 * @return bool
	 */
	public static function is_enabled() {
		$state = self::get_state();
		return $state['enabled'];
	}

	/**
	 * Backup directory for integration backups.
	 *
	 * Defaults to a sibling directory outside the WordPress root. The
	 * AOUWAL_IP_BLOCKER_BACKUP_DIR constant can override it.
	 *
	 * @return string
	 */
	public static function backup_dir() {
		if ( defined( 'AOUWAL_IP_BLOCKER_BACKUP_DIR' ) && is_string( AOUWAL_IP_BLOCKER_BACKUP_DIR ) && '' !== AOUWAL_IP_BLOCKER_BACKUP_DIR ) {
			return AOUWAL_IP_BLOCKER_BACKUP_DIR;
		}

		$root = rtrim( ABSPATH, '/\\' );

		return dirname( $root ) . DIRECTORY_SEPARATOR . self::BACKUP_DIR_NAME;
	}

	/**
	 * Proxy/Cloudflare safety gate.
	 *
	 * Server-level rules are not enabled automatically when trusted proxies
	 * are configured, because PHP cannot verify origin real-client-IP handling.
	 *
	 * @param mixed $trusted_proxies Optional override for testing.
	 * @return array
	 */
	public static function proxy_gate( $trusted_proxies = null ) {
		if ( null === $trusted_proxies ) {
			$trusted_proxies = defined( 'AOUWAL_IP_BLOCKER_TRUSTED_PROXIES' ) ? AOUWAL_IP_BLOCKER_TRUSTED_PROXIES : array();
		}

		if ( is_array( $trusted_proxies ) && ! empty( $trusted_proxies ) ) {
			return array(
				'ok'     => false,
				'reason' => __( 'Trusted proxy or Cloudflare handling is configured. Automatic server-level rules stay disabled until real client IP handling at the origin is verified manually; PHP blocking remains active.', 'aouwal-ip-blocker' ),
			);
		}

		return array(
			'ok'     => true,
			'reason' => '',
		);
	}

	/**
	 * Whether the filesystem/server capability allows managing .htaccess.
	 *
	 * @param array|null $capability Optional capability override.
	 * @return array
	 */
	public static function can_manage_files( $capability = null ) {
		if ( null === $capability ) {
			$capability = Aouwal_IP_Blocker_Server_Capability::inspect();
		}

		if ( ! is_array( $capability ) ) {
			return array(
				'ok'     => false,
				'reason' => __( 'Server capability could not be inspected.', 'aouwal-ip-blocker' ),
			);
		}

		$server = isset( $capability['server'] ) && is_string( $capability['server'] ) ? $capability['server'] : 'unknown';

		if ( ! Aouwal_IP_Blocker_Apache_Rules_Generator::is_supported_server( $server ) ) {
			return array(
				'ok'     => false,
				'reason' => __( 'Automatic .htaccess management is only considered for Apache and LiteSpeed. PHP blocking remains the active fallback.', 'aouwal-ip-blocker' ),
			);
		}

		$status = isset( $capability['status'] ) && is_string( $capability['status'] ) ? $capability['status'] : '';

		if ( 'candidate' !== $status ) {
			$reason = isset( $capability['reason'] ) && is_string( $capability['reason'] ) && '' !== $capability['reason']
				? $capability['reason']
				: __( 'The .htaccess path is not a safe filesystem candidate. PHP blocking remains active.', 'aouwal-ip-blocker' );

			return array(
				'ok'     => false,
				'reason' => $reason,
			);
		}

		return array(
			'ok'     => true,
			'reason' => '',
		);
	}

	/**
	 * Whether all preconditions for writing server rules are met.
	 *
	 * @param array|null $capability      Optional capability override.
	 * @param mixed      $trusted_proxies Optional proxy override.
	 * @return array
	 */
	public static function can_sync( $capability = null, $trusted_proxies = null ) {
		$manage = self::can_manage_files( $capability );
		if ( ! $manage['ok'] ) {
			return $manage;
		}

		return self::proxy_gate( $trusted_proxies );
	}

	/**
	 * Ensure the default backup directory exists and is protected from web access.
	 *
	 * @param string $backup_dir Backup directory path.
	 * @return bool
	 */
	private static function ensure_backup_protection( $backup_dir ) {
		if ( ! is_string( $backup_dir ) || '' === $backup_dir ) {
			return false;
		}

		if ( is_link( $backup_dir ) ) {
			return false;
		}

		if ( ! file_exists( $backup_dir ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir, WordPress.PHP.NoSilencedErrors.Discouraged -- The backup directory is created outside the WordPress root with private 0700 permissions and receives its own deny rules before any backup is written.
			if ( ! @mkdir( $backup_dir, 0700, true ) && ! is_dir( $backup_dir ) ) {
				return false;
			}
		}

		if ( ! is_dir( $backup_dir ) ) {
			return false;
		}

		$rules_file = $backup_dir . DIRECTORY_SEPARATOR . '.htaccess';

		if ( ! file_exists( $rules_file ) ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- The protected backup directory needs a deny-rules .htaccess; failures are checked through the boolean return.
			$written = @file_put_contents( $rules_file, "Require all denied\n" );
			if ( false === $written ) {
				return false;
			}
		} else {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Existing protection rules are read only from the plugin-managed backup directory; failures are handled.
			$rules = @file_get_contents( $rules_file );
			if ( ! is_string( $rules ) || ( false === stripos( $rules, 'Require all denied' ) && false === stripos( $rules, 'Deny from all' ) ) ) {
				return false;
			}
		}

		$index_file = $backup_dir . DIRECTORY_SEPARATOR . 'index.php';

		if ( ! file_exists( $index_file ) ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- The backup directory receives a silence index.php so directory listing never exposes backups.
			@file_put_contents( $index_file, "<?php\n// Silence is golden.\n" );
		}

		return true;
	}

	/**
	 * Build an updated state after a sync attempt.
	 *
	 * @param array $state      Previous state.
	 * @param array $result     Manager result.
	 * @param mixed $capability Capability array.
	 * @param int   $rule_count Synchronized rule count.
	 * @return array
	 */
	private static function state_from_result( $state, $result, $capability, $rule_count ) {
		$now = time();

		$state['last_attempt_at']      = $now;
		$state['last_result']          = isset( $result['status'] ) && is_string( $result['status'] ) ? $result['status'] : 'failed';
		$state['last_error']           = isset( $result['error'] ) && is_string( $result['error'] ) ? $result['error'] : '';
		$state['last_backup']          = isset( $result['backup'] ) && is_string( $result['backup'] ) ? $result['backup'] : '';
		$state['last_changed']         = ! empty( $result['changed'] );
		$state['last_server']          = is_array( $capability ) && isset( $capability['server'] ) && is_string( $capability['server'] ) ? $capability['server'] : 'unknown';
		$state['last_rule_count']      = (int) $rule_count;
		$state['enforcement_verified'] = false;

		if ( 'ok' === $state['last_result'] ) {
			$state['last_synced_at'] = $now;
		}

		return $state;
	}

	/**
	 * Synchronize server rules after a rule/global-setting change or manual action.
	 *
	 * Does nothing unless the administrator opted in. Synchronization failures
	 * are recorded in state and never roll back rule changes in WordPress.
	 *
	 * @param array|null  $settings        Optional settings override.
	 * @param array|null  $capability      Optional capability override.
	 * @param object|null $manager        Optional manager override.
	 * @param mixed       $trusted_proxies Optional proxy override.
	 * @return array
	 */
	public static function sync_rules( $settings = null, $capability = null, $manager = null, $trusted_proxies = null ) {
		$state = self::get_state();

		if ( ! $state['enabled'] ) {
			return array(
				'status'      => 'disabled',
				'changed'     => false,
				'backup'      => '',
				'rolled_back' => false,
				'error'       => '',
				'state'       => $state,
			);
		}

		if ( null === $settings ) {
			$settings = Aouwal_IP_Blocker_Rules_Repository::get_settings();
		}

		if ( null === $capability ) {
			$capability = Aouwal_IP_Blocker_Server_Capability::inspect();
		}

		$rules      = is_array( $settings ) && isset( $settings['rules'] ) && is_array( $settings['rules'] ) ? $settings['rules'] : array();
		$active     = is_array( $settings ) && ! empty( $settings['enabled'] );
		$rule_count = $active ? count( Aouwal_IP_Blocker_Apache_Rules_Generator::entries( $rules ) ) : 0;
		$gate       = self::can_sync( $capability, $trusted_proxies );

		if ( ! $gate['ok'] ) {
			$result = array(
				'status'      => 'refused',
				'changed'     => false,
				'backup'      => '',
				'rolled_back' => false,
				'error'       => $gate['reason'],
			);
		} else {
			if ( null === $manager ) {
				if ( ! self::ensure_backup_protection( self::backup_dir() ) ) {
					$result = array(
						'status'      => 'refused',
						'changed'     => false,
						'backup'      => '',
						'rolled_back' => false,
						'error'       => __( 'The backup directory could not be prepared or protected from web access. The .htaccess file was not modified.', 'aouwal-ip-blocker' ),
					);
				} else {
					$manager = new Aouwal_IP_Blocker_Htaccess_Manager( ABSPATH, self::backup_dir(), 10 );
				}
			}

			if ( isset( $manager ) && null !== $manager ) {
				$block  = Aouwal_IP_Blocker_Apache_Rules_Generator::generate( $settings );
				$result = $manager->sync( $block );
			}
		}

		$state = self::state_from_result( $state, $result, $capability, $rule_count );
		self::save_state( $state );

		return array_merge( $result, array( 'state' => $state ) );
	}

	/**
	 * List backups from the default backup directory, newest first.
	 *
	 * @return array
	 */
	public static function backups() {
		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( ABSPATH, self::backup_dir(), 10 );

		return $manager->list_backups();
	}

	/**
	 * Restore a verified backup as a manual recovery action.
	 *
	 * @param string      $backup_file Backup file name (basename only).
	 * @param object|null $manager     Optional manager override.
	 * @param array|null  $capability  Optional capability override.
	 * @return array
	 */
	public static function restore_backup( $backup_file, $manager = null, $capability = null ) {
		$state = self::get_state();

		if ( null === $capability ) {
			$capability = Aouwal_IP_Blocker_Server_Capability::inspect();
		}

		$manage = self::can_manage_files( $capability );

		if ( ! $manage['ok'] ) {
			$result = array(
				'status'        => 'refused',
				'changed'       => false,
				'backup'        => '',
				'restored_from' => '',
				'rolled_back'   => false,
				'error'         => $manage['reason'],
			);
		} else {
			if ( null === $manager ) {
				if ( ! self::ensure_backup_protection( self::backup_dir() ) ) {
					$result = array(
						'status'        => 'refused',
						'changed'       => false,
						'backup'        => '',
						'restored_from' => '',
						'rolled_back'   => false,
						'error'         => __( 'The backup directory could not be prepared or protected from web access. The .htaccess file was not modified.', 'aouwal-ip-blocker' ),
					);
				} else {
					$manager = new Aouwal_IP_Blocker_Htaccess_Manager( ABSPATH, self::backup_dir(), 10 );
				}
			}

			if ( isset( $manager ) && null !== $manager ) {
				$result = $manager->restore_backup( $backup_file );
			}
		}

		$settings = Aouwal_IP_Blocker_Rules_Repository::get_settings();
		$rules    = isset( $settings['rules'] ) && is_array( $settings['rules'] ) ? $settings['rules'] : array();
		$count    = ! empty( $settings['enabled'] ) ? count( Aouwal_IP_Blocker_Apache_Rules_Generator::entries( $rules ) ) : 0;

		$state = self::state_from_result( $state, $result, $capability, $count );
		self::save_state( $state );

		return array_merge( $result, array( 'state' => $state ) );
	}

	/**
	 * Explicitly enable server integration after confirmation.
	 *
	 * @param object|null $manager         Optional manager override.
	 * @param array|null  $capability      Optional capability override.
	 * @param mixed       $trusted_proxies Optional proxy override.
	 * @return array
	 */
	public static function enable( $manager = null, $capability = null, $trusted_proxies = null ) {
		$state = self::get_state();

		if ( null === $capability ) {
			$capability = Aouwal_IP_Blocker_Server_Capability::inspect();
		}

		$gate = self::can_sync( $capability, $trusted_proxies );

		if ( ! $gate['ok'] ) {
			return array(
				'ok'    => false,
				'error' => $gate['reason'],
				'sync'  => null,
				'state' => $state,
			);
		}

		if ( null === $manager && ! self::ensure_backup_protection( self::backup_dir() ) ) {
			return array(
				'ok'    => false,
				'error' => __( 'The backup directory could not be prepared or protected from web access.', 'aouwal-ip-blocker' ),
				'sync'  => null,
				'state' => $state,
			);
		}

		$state['enabled'] = true;
		self::save_state( $state );

		$result = self::sync_rules( null, $capability, $manager, $trusted_proxies );
		$ok     = 'ok' === $result['status'];

		return array(
			'ok'    => $ok,
			'error' => $ok ? '' : $result['error'],
			'sync'  => $result,
			'state' => $result['state'],
		);
	}

	/**
	 * Disable server integration and remove only the managed section.
	 *
	 * @param object|null $manager         Optional manager override.
	 * @param array|null  $capability      Optional capability override.
	 * @return array
	 */
	public static function disable( $manager = null, $capability = null ) {
		$state = self::get_state();

		if ( null === $capability ) {
			$capability = Aouwal_IP_Blocker_Server_Capability::inspect();
		}

		$state['enabled'] = false;
		self::save_state( $state );

		$manage = self::can_manage_files( $capability );

		if ( ! $manage['ok'] ) {
			$result = array(
				'status'      => 'refused',
				'changed'     => false,
				'backup'      => '',
				'rolled_back' => false,
				'error'       => $manage['reason'],
			);
		} else {
			if ( null === $manager ) {
				if ( ! self::ensure_backup_protection( self::backup_dir() ) ) {
					$result = array(
						'status'      => 'refused',
						'changed'     => false,
						'backup'      => '',
						'rolled_back' => false,
						'error'       => __( 'The backup directory could not be prepared or protected from web access. The managed .htaccess section could not be removed automatically.', 'aouwal-ip-blocker' ),
					);
				} else {
					$manager = new Aouwal_IP_Blocker_Htaccess_Manager( ABSPATH, self::backup_dir(), 10 );
				}
			}

			if ( isset( $manager ) && null !== $manager ) {
				$result = $manager->sync( '' );
			}
		}

		$state = self::state_from_result( $state, $result, $capability, 0 );
		self::save_state( $state );

		return array_merge( $result, array( 'state' => $state ) );
	}
}
