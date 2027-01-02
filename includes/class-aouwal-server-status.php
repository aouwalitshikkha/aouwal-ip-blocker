<?php
/**
 * Read-only server integration status view.
 *
 * Builds and renders the admin status summary for server detection and
 * .htaccess management prerequisites. This class never writes server
 * configuration and never exposes absolute filesystem paths.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Server integration status view builder and renderer.
 */
final class Aouwal_IP_Blocker_Server_Status {

	/**
	 * Normalize a capability inspection result into display-safe rows.
	 *
	 * @param mixed      $capability Result from Aouwal_IP_Blocker_Server_Capability::inspect().
	 * @param array|null $sync_state Optional server integration sync state.
	 * @return array
	 */
	public static function build( $capability, $sync_state = null ) {
		$defaults = array(
			'server'               => 'unknown',
			'confidence'           => 'none',
			'source'               => 'unavailable',
			'status'               => 'unavailable',
			'file_exists'          => false,
			'file_readable'        => false,
			'file_writable'        => false,
			'management_candidate' => false,
			'enforcement_verified' => false,
			'reason'               => '',
		);

		if ( is_array( $capability ) ) {
			$defaults = array_merge( $defaults, $capability );
		}

		$server = is_string( $defaults['server'] ) ? strtolower( $defaults['server'] ) : 'unknown';
		if ( ! array_key_exists( $server, self::server_labels() ) ) {
			$server = 'unknown';
		}

		$confidence        = is_string( $defaults['confidence'] ) ? strtolower( $defaults['confidence'] ) : 'none';
		$confidence_labels = self::confidence_labels();
		if ( ! array_key_exists( $confidence, $confidence_labels ) ) {
			$confidence = 'none';
		}

		$source        = is_string( $defaults['source'] ) ? $defaults['source'] : '';
		$source_labels = self::source_labels();
		if ( ! array_key_exists( $source, $source_labels ) ) {
			$source = 'unavailable';
		}

		$status = is_string( $defaults['status'] ) ? $defaults['status'] : 'unavailable';
		if ( ! in_array( $status, array( 'candidate', 'unsupported', 'unsafe', 'unavailable' ), true ) ) {
			$status = 'unavailable';
		}

		$file_exists = ! empty( $defaults['file_exists'] );
		$readable    = ! empty( $defaults['file_readable'] );
		$writable    = ! empty( $defaults['file_writable'] );
		$enforcement = ! empty( $defaults['enforcement_verified'] );
		$reason      = is_string( $defaults['reason'] ) ? $defaults['reason'] : '';

		$sync_defaults = array(
			'enabled'         => false,
			'last_result'     => '',
			'last_synced_at'  => 0,
			'last_rule_count' => 0,
			'last_error'      => '',
		);
		$sync          = is_array( $sync_state ) ? array_merge( $sync_defaults, $sync_state ) : $sync_defaults;

		$integration_enabled = ! empty( $sync['enabled'] );
		$last_result         = is_string( $sync['last_result'] ) ? $sync['last_result'] : '';
		$last_synced_at      = (int) $sync['last_synced_at'];
		$last_rule_count     = max( 0, (int) $sync['last_rule_count'] );
		$last_error          = is_string( $sync['last_error'] ) ? $sync['last_error'] : '';

		$server_label = self::server_labels()[ $server ];
		$rows         = array();

		$rows['server_detected'] = array(
			'label' => __( 'Detected server', 'aouwal-ip-blocker' ),
			'value' => sprintf(
				/* translators: 1: server name, 2: confidence label, 3: detection source. */
				__( '%1$s (confidence: %2$s; source: %3$s)', 'aouwal-ip-blocker' ),
				$server_label,
				$confidence_labels[ $confidence ],
				$source_labels[ $source ]
			),
		);

		$rows['integration_supported'] = array(
			'label' => __( 'Integration supported', 'aouwal-ip-blocker' ),
			'value' => self::integration_supported_text( $server, $status ),
		);

		$rows['integration_state'] = array(
			'label' => __( 'Server integration', 'aouwal-ip-blocker' ),
			'value' => $integration_enabled
				? __( 'Enabled (opt-in)', 'aouwal-ip-blocker' )
				: __( 'Disabled (PHP blocking only)', 'aouwal-ip-blocker' ),
		);

		if ( 'unsupported' === $status ) {
			$rows['file_exists']   = array(
				'label' => __( '.htaccess file exists', 'aouwal-ip-blocker' ),
				'value' => __( 'Not checked (server not supported for automatic .htaccess management)', 'aouwal-ip-blocker' ),
			);
			$rows['file_readable'] = array(
				'label' => __( '.htaccess readable', 'aouwal-ip-blocker' ),
				'value' => __( 'Not checked', 'aouwal-ip-blocker' ),
			);
			$rows['file_writable'] = array(
				'label' => __( '.htaccess writable', 'aouwal-ip-blocker' ),
				'value' => __( 'Not checked', 'aouwal-ip-blocker' ),
			);
		} elseif ( $file_exists ) {
			$rows['file_exists']   = array(
				'label' => __( '.htaccess file exists', 'aouwal-ip-blocker' ),
				'value' => __( 'Yes', 'aouwal-ip-blocker' ),
			);
			$rows['file_readable'] = array(
				'label' => __( '.htaccess readable', 'aouwal-ip-blocker' ),
				'value' => $readable ? __( 'Yes', 'aouwal-ip-blocker' ) : __( 'No', 'aouwal-ip-blocker' ),
			);
			$rows['file_writable'] = array(
				'label' => __( '.htaccess writable', 'aouwal-ip-blocker' ),
				'value' => $writable ? __( 'Yes', 'aouwal-ip-blocker' ) : __( 'No', 'aouwal-ip-blocker' ),
			);
		} else {
			$rows['file_exists']   = array(
				'label' => __( '.htaccess file exists', 'aouwal-ip-blocker' ),
				'value' => __( 'No', 'aouwal-ip-blocker' ),
			);
			$rows['file_readable'] = array(
				'label' => __( 'WordPress root directory readable', 'aouwal-ip-blocker' ),
				'value' => $readable ? __( 'Yes', 'aouwal-ip-blocker' ) : __( 'No', 'aouwal-ip-blocker' ),
			);
			$rows['file_writable'] = array(
				'label' => __( 'WordPress root directory writable', 'aouwal-ip-blocker' ),
				'value' => $writable ? __( 'Yes', 'aouwal-ip-blocker' ) : __( 'No', 'aouwal-ip-blocker' ),
			);
		}

		$rows['configuration_written'] = array(
			'label' => __( 'Configuration written', 'aouwal-ip-blocker' ),
			'value' => self::configuration_written_text( $integration_enabled, $last_result, $last_rule_count ),
		);

		$rows['enforcement_verified'] = array(
			'label' => __( 'Enforcement verified', 'aouwal-ip-blocker' ),
			'value' => $enforcement
				? __( 'Yes', 'aouwal-ip-blocker' )
				: __( 'No - PHP cannot confirm that server-level rules would be enforced.', 'aouwal-ip-blocker' ),
		);

		$rows['last_sync_result'] = array(
			'label' => __( 'Last sync result', 'aouwal-ip-blocker' ),
			'value' => self::last_result_text( $last_result ),
		);

		$rows['last_synced_at'] = array(
			'label' => __( 'Last synchronized', 'aouwal-ip-blocker' ),
			'value' => $last_synced_at > 0
				/* translators: %s: UTC date and time. */
				? sprintf( __( '%s UTC', 'aouwal-ip-blocker' ), gmdate( 'Y-m-d H:i:s', $last_synced_at ) )
				: __( 'Never', 'aouwal-ip-blocker' ),
		);

		$rows['synced_rule_count'] = array(
			'label' => __( 'Synchronized rules', 'aouwal-ip-blocker' ),
			'value' => (string) $last_rule_count,
		);

		$rows['last_sync_error'] = array(
			'label' => __( 'Last sync error', 'aouwal-ip-blocker' ),
			'value' => '' !== $last_error ? $last_error : __( 'None', 'aouwal-ip-blocker' ),
		);

		return array(
			'rows'   => $rows,
			'reason' => $reason,
		);
	}

	/**
	 * Describe the Configuration written state.
	 *
	 * @param bool   $enabled         Whether integration is enabled.
	 * @param string $last_result     Last sync result key.
	 * @param int    $rule_count      Synchronized rule count.
	 * @return string
	 */
	private static function configuration_written_text( $enabled, $last_result, $rule_count ) {
		if ( ! $enabled ) {
			return __( 'No - server integration is disabled.', 'aouwal-ip-blocker' );
		}

		if ( '' === $last_result ) {
			return __( 'No - not synchronized yet.', 'aouwal-ip-blocker' );
		}

		if ( 'ok' === $last_result ) {
			return $rule_count > 0
				? __( 'Yes - managed section written; enforcement is not verified.', 'aouwal-ip-blocker' )
				: __( 'No - no enabled rules; the managed section was removed.', 'aouwal-ip-blocker' );
		}

		return __( 'No - the last synchronization did not complete successfully.', 'aouwal-ip-blocker' );
	}

	/**
	 * Describe the last sync result key.
	 *
	 * @param string $last_result Last sync result key.
	 * @return string
	 */
	private static function last_result_text( $last_result ) {
		if ( '' === $last_result ) {
			return __( 'Never synchronized', 'aouwal-ip-blocker' );
		}

		$labels = array(
			'ok'       => __( 'Success', 'aouwal-ip-blocker' ),
			'refused'  => __( 'Refused', 'aouwal-ip-blocker' ),
			'failed'   => __( 'Failed', 'aouwal-ip-blocker' ),
			'disabled' => __( 'Disabled', 'aouwal-ip-blocker' ),
		);

		return isset( $labels[ $last_result ] ) ? $labels[ $last_result ] : __( 'Unknown', 'aouwal-ip-blocker' );
	}

	/**
	 * Render the status section as escaped HTML.
	 *
	 * @param mixed      $capability Result from Aouwal_IP_Blocker_Server_Capability::inspect().
	 * @param array|null $sync_state Optional server integration sync state.
	 * @return string
	 */
	public static function render( $capability, $sync_state = null ) {
		$status = self::build( $capability, $sync_state );
		$html   = '<div class="aouwal-ip-blocker-server-integration">';
		$html  .= '<h2>' . esc_html__( 'Server integration', 'aouwal-ip-blocker' ) . '</h2>';
		$html  .= '<p>' . esc_html__( 'This summary is indicative only. PHP cannot verify Apache or LiteSpeed directive support or enforcement, and PHP blocking remains the fallback.', 'aouwal-ip-blocker' ) . '</p>';
		$html  .= '<table class="widefat striped"><thead><tr>';
		$html  .= '<th scope="col">' . esc_html__( 'Check', 'aouwal-ip-blocker' ) . '</th>';
		$html  .= '<th scope="col">' . esc_html__( 'Status', 'aouwal-ip-blocker' ) . '</th>';
		$html  .= '</tr></thead><tbody>';

		foreach ( $status['rows'] as $row ) {
			$html .= '<tr><th scope="row">' . esc_html( $row['label'] ) . '</th><td>' . esc_html( $row['value'] ) . '</td></tr>';
		}

		$html .= '</tbody></table>';

		if ( '' !== $status['reason'] ) {
			$html .= '<p class="description">' . esc_html( $status['reason'] ) . '</p>';
		}

		$html .= '</div>';

		return $html;
	}

	/**
	 * Build manual Nginx deny lines from current settings for the guidance panel.
	 *
	 * Returns an empty array when global blocking is disabled or no enabled
	 * valid rules exist.
	 *
	 * @param mixed $settings Settings array with enabled and rules keys.
	 * @return array
	 */
	public static function nginx_guidance_lines( $settings ) {
		if ( ! is_array( $settings ) || empty( $settings['enabled'] ) ) {
			return array();
		}

		$rules   = isset( $settings['rules'] ) && is_array( $settings['rules'] ) ? $settings['rules'] : array();
		$entries = Aouwal_IP_Blocker_Apache_Rules_Generator::entries( $rules );

		if ( empty( $entries ) ) {
			return array();
		}

		$lines = array( '# Aouwal IP Blocker manual Nginx rules' );

		foreach ( $entries as $entry ) {
			$lines[] = 'deny ' . $entry . ';';
		}

		return $lines;
	}

	/**
	 * Explain whether automatic .htaccess management is supported.
	 *
	 * @param string $server Normalized server identifier.
	 * @param string $status Normalized capability status.
	 * @return string
	 */
	private static function integration_supported_text( $server, $status ) {
		if ( 'apache' !== $server && 'litespeed' !== $server ) {
			return __( 'No - automatic .htaccess management is only considered for Apache and LiteSpeed.', 'aouwal-ip-blocker' );
		}

		if ( 'candidate' === $status ) {
			return __( 'Yes - filesystem candidate only; directive support and enforcement are not verified.', 'aouwal-ip-blocker' );
		}

		if ( 'unsafe' === $status ) {
			return __( 'No - the .htaccess path failed safety checks.', 'aouwal-ip-blocker' );
		}

		if ( 'unavailable' === $status ) {
			return __( 'No - filesystem prerequisites are not met.', 'aouwal-ip-blocker' );
		}

		return __( 'No', 'aouwal-ip-blocker' );
	}

	/**
	 * Supported server labels.
	 *
	 * @return array
	 */
	private static function server_labels() {
		return array(
			'apache'    => __( 'Apache', 'aouwal-ip-blocker' ),
			'litespeed' => __( 'LiteSpeed', 'aouwal-ip-blocker' ),
			'nginx'     => __( 'Nginx', 'aouwal-ip-blocker' ),
			'unknown'   => __( 'Unknown', 'aouwal-ip-blocker' ),
		);
	}

	/**
	 * Supported confidence labels.
	 *
	 * @return array
	 */
	private static function confidence_labels() {
		return array(
			'high'   => __( 'High', 'aouwal-ip-blocker' ),
			'medium' => __( 'Medium', 'aouwal-ip-blocker' ),
			'low'    => __( 'Low', 'aouwal-ip-blocker' ),
			'none'   => __( 'None', 'aouwal-ip-blocker' ),
		);
	}

	/**
	 * Supported detection source labels.
	 *
	 * @return array
	 */
	private static function source_labels() {
		return array(
			'SERVER_SOFTWARE' => __( 'SERVER_SOFTWARE', 'aouwal-ip-blocker' ),
			'unavailable'     => __( 'Unavailable', 'aouwal-ip-blocker' ),
		);
	}
}
