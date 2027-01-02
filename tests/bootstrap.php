<?php

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}

if ( ! defined( 'AOUWAL_IP_BLOCKER_VERSION' ) ) {
	define( 'AOUWAL_IP_BLOCKER_VERSION', '1.0.0-test' );
}

if ( ! defined( 'AOUWAL_IP_BLOCKER_TRUSTED_PROXIES' ) ) {
	define( 'AOUWAL_IP_BLOCKER_TRUSTED_PROXIES', array( '192.0.2.10', '2001:db8:ffff::/48' ) );
}

$GLOBALS['aouwal_test_options'] = array();
$GLOBALS['aouwal_test_fail_option_writes'] = false;

if ( ! class_exists( 'WP_Error' ) ) {
	class WP_Error {
		private $code;
		private $message;

		public function __construct( $code = '', $message = '' ) {
			$this->code = $code;
			$this->message = $message;
		}

		public function get_error_code() {
			return $this->code;
		}

		public function get_error_message() {
			return $this->message;
		}
	}
}

if ( ! function_exists( 'is_wp_error' ) ) {
	function is_wp_error( $thing ) {
		return $thing instanceof WP_Error;
	}
}

if ( ! function_exists( 'get_option' ) ) {
	function get_option( $name, $default = false ) {
		return array_key_exists( $name, $GLOBALS['aouwal_test_options'] ) ? $GLOBALS['aouwal_test_options'][ $name ] : $default;
	}
}

if ( ! function_exists( 'add_option' ) ) {
	function add_option( $name, $value, $deprecated = '', $autoload = true ) {
		if ( $GLOBALS['aouwal_test_fail_option_writes'] || array_key_exists( $name, $GLOBALS['aouwal_test_options'] ) ) {
			return false;
		}
		$GLOBALS['aouwal_test_options'][ $name ] = $value;
		return true;
	}
}

if ( ! function_exists( 'update_option' ) ) {
	function update_option( $name, $value, $autoload = null ) {
		if ( $GLOBALS['aouwal_test_fail_option_writes'] ) {
			return false;
		}
		$GLOBALS['aouwal_test_options'][ $name ] = $value;
		return true;
	}
}

if ( ! function_exists( 'wp_parse_args' ) ) {
	function wp_parse_args( $args, $defaults = array() ) {
		return array_merge( $defaults, $args );
	}
}

if ( ! function_exists( 'sanitize_text_field' ) ) {
	function sanitize_text_field( $value ) {
		return is_string( $value ) ? trim( strip_tags( $value ) ) : '';
	}
}

if ( ! function_exists( 'wp_unslash' ) ) {
	function wp_unslash( $value ) {
		return is_array( $value ) ? array_map( 'wp_unslash', $value ) : ( is_string( $value ) ? stripslashes( $value ) : $value );
	}
}

if ( ! function_exists( 'wp_is_writable' ) ) {
	function wp_is_writable( $path ) {
		return is_writable( $path );
	}
}

if ( ! function_exists( 'wp_delete_file' ) ) {
	function wp_delete_file( $file ) {
		return @unlink( $file );
	}
}

if ( ! function_exists( '__' ) ) {
	function __( $text, $domain = 'default' ) {
		return $text;
	}
}

if ( ! function_exists( 'esc_html' ) ) {
	function esc_html( $text ) {
		return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
	}
}

if ( ! function_exists( 'esc_html__' ) ) {
	function esc_html__( $text, $domain = 'default' ) {
		return esc_html( $text );
	}
}

if ( ! function_exists( 'wp_generate_uuid4' ) ) {
	function wp_generate_uuid4() {
		return uniqid( 'aouwal-', true );
	}
}

function aouwal_test_reset_options() {
	$GLOBALS['aouwal_test_options'] = array();
	$GLOBALS['aouwal_test_fail_option_writes'] = false;
}

require_once dirname( __DIR__ ) . '/includes/class-aouwal-ip-validator.php';
require_once dirname( __DIR__ ) . '/includes/class-aouwal-cidr-matcher.php';
require_once dirname( __DIR__ ) . '/includes/class-aouwal-compiled-rules.php';
require_once dirname( __DIR__ ) . '/includes/class-aouwal-rules-repository.php';
require_once dirname( __DIR__ ) . '/includes/class-aouwal-ip-resolver.php';
require_once dirname( __DIR__ ) . '/includes/class-aouwal-server-capability.php';
require_once dirname( __DIR__ ) . '/includes/class-aouwal-server-status.php';
require_once dirname( __DIR__ ) . '/includes/class-aouwal-managed-section.php';
require_once dirname( __DIR__ ) . '/includes/class-aouwal-apache-rules-generator.php';
require_once dirname( __DIR__ ) . '/includes/class-aouwal-htaccess-manager.php';
require_once dirname( __DIR__ ) . '/includes/class-aouwal-server-sync.php';
require_once dirname( __DIR__ ) . '/includes/class-aouwal-request-handler.php';

if ( ! function_exists( 'wp_json_encode' ) ) {
	function wp_json_encode( $data, $options = 0, $depth = 512 ) {
		return json_encode( $data, $options, $depth );
	}
}
