<?php
/**
 * Persistent rule storage.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Aouwal_IP_Blocker_Rules_Repository {

	const OPTION_NAME = 'aouwal_ip_blocker_settings';

	/**
	 * Default settings.
	 *
	 * @return array
	 */
	public static function defaults() {
		return array(
			'version' => AOUWAL_IP_BLOCKER_VERSION,
			'enabled' => true,
			'rules'   => array(),
		);
	}

	/**
	 * Create defaults only when the option does not exist.
	 *
	 * @return void
	 */
	public static function maybe_create_defaults() {
		if ( false === get_option( self::OPTION_NAME, false ) ) {
			add_option( self::OPTION_NAME, self::defaults(), '', false );
		}
	}

	/**
	 * Get settings while discarding malformed stored rules.
	 *
	 * @return array
	 */
	public static function get_settings() {
		$settings = get_option( self::OPTION_NAME, self::defaults() );

		if ( ! is_array( $settings ) ) {
			return self::defaults();
		}

		$settings = wp_parse_args( $settings, self::defaults() );
		$settings['enabled'] = ! empty( $settings['enabled'] );
		$stored_rules = is_array( $settings['rules'] ) ? $settings['rules'] : array();
		$settings['rules'] = array();

		foreach ( $stored_rules as $rule ) {
			if ( ! is_array( $rule ) || empty( $rule['id'] ) || ! is_string( $rule['id'] ) || empty( $rule['type'] ) || ! is_string( $rule['type'] ) || ! isset( $rule['value'] ) || ! is_string( $rule['value'] ) ) {
				continue;
			}

			if ( 'single' === $rule['type'] ) {
				$value = Aouwal_IP_Blocker_IP_Validator::normalize_ip( $rule['value'] );
			} elseif ( 'cidr' === $rule['type'] ) {
				$value = Aouwal_IP_Blocker_IP_Validator::normalize_cidr( $rule['value'] );
			} else {
				continue;
			}

			if ( false === $value ) {
				continue;
			}

			$settings['rules'][] = array(
				'id'      => $rule['id'],
				'type'    => $rule['type'],
				'value'   => $value,
				'enabled' => ! empty( $rule['enabled'] ),
			);
		}

		return $settings;
	}

	/**
	 * Save settings with autoload disabled.
	 *
	 * @param array $settings Settings.
	 * @return bool
	 */
	private static function save_settings( $settings ) {
		$settings['version'] = AOUWAL_IP_BLOCKER_VERSION;

		if ( false === get_option( self::OPTION_NAME, false ) ) {
			return add_option( self::OPTION_NAME, $settings, '', false );
		}

		return update_option( self::OPTION_NAME, $settings, false );
	}

	/**
	 * Add a validated rule.
	 *
	 * @param string $type  single|cidr.
	 * @param string $value Address or CIDR.
	 * @return true|WP_Error
	 */
	public static function add_rule( $type, $value ) {
		if ( 'single' === $type ) {
			$normalized = Aouwal_IP_Blocker_IP_Validator::normalize_ip( $value );
		} elseif ( 'cidr' === $type ) {
			$normalized = Aouwal_IP_Blocker_IP_Validator::normalize_cidr( $value );
		} else {
			return new WP_Error( 'invalid_type', __( 'Choose a valid rule type.', 'aouwal-ip-blocker' ) );
		}

		if ( false === $normalized ) {
			return new WP_Error( 'invalid_address', __( 'Enter a valid IP address or CIDR network.', 'aouwal-ip-blocker' ) );
		}

		$settings = self::get_settings();

		foreach ( $settings['rules'] as $rule ) {
			if ( $type === $rule['type'] && $normalized === $rule['value'] ) {
				return new WP_Error( 'duplicate_rule', __( 'This rule already exists.', 'aouwal-ip-blocker' ) );
			}
		}

		$settings['rules'][] = array(
			'id'      => wp_generate_uuid4(),
			'type'    => $type,
			'value'   => $normalized,
			'enabled' => true,
		);

		if ( ! self::save_settings( $settings ) ) {
			return new WP_Error( 'save_failed', __( 'The blocking rule could not be saved. Please try again.', 'aouwal-ip-blocker' ) );
		}

		return true;
	}

	/**
	 * Delete a rule by ID.
	 *
	 * @param string $rule_id Rule ID.
	 * @return true|false|WP_Error
	 */
	public static function delete_rule( $rule_id ) {
		$settings = self::get_settings();
		$before = count( $settings['rules'] );

		$settings['rules'] = array_values(
			array_filter(
				$settings['rules'],
				static function ( $rule ) use ( $rule_id ) {
					return ! hash_equals( (string) $rule['id'], (string) $rule_id );
				}
			)
		);

		if ( $before === count( $settings['rules'] ) ) {
			return false;
		}

		if ( ! self::save_settings( $settings ) ) {
			return new WP_Error( 'save_failed', __( 'The blocking rule could not be deleted. Please try again.', 'aouwal-ip-blocker' ) );
		}

		return true;
	}

	/**
	 * Toggle one rule.
	 *
	 * @param string  $rule_id Rule ID.
	 * @param boolean $enabled New state.
	 * @return true|false|WP_Error
	 */
	public static function set_rule_enabled( $rule_id, $enabled ) {
		$settings = self::get_settings();
		$found = false;

		foreach ( $settings['rules'] as &$rule ) {
			if ( hash_equals( (string) $rule['id'], (string) $rule_id ) ) {
				$rule['enabled'] = (bool) $enabled;
				$found = true;
				break;
			}
		}
		unset( $rule );

		if ( ! $found ) {
			return false;
		}

		if ( ! self::save_settings( $settings ) ) {
			return new WP_Error( 'save_failed', __( 'The blocking rule could not be updated. Please try again.', 'aouwal-ip-blocker' ) );
		}

		return true;
	}

	/**
	 * Toggle the blocking engine.
	 *
	 * @param boolean $enabled New state.
	 * @return bool
	 */
	public static function set_global_enabled( $enabled ) {
		$settings = self::get_settings();
		$settings['enabled'] = (bool) $enabled;
		return self::save_settings( $settings );
	}
}
