<?php
/**
 * Detect the web server and inspect .htaccess management prerequisites.
 *
 * This class is read-only. It never creates, edits, renames, or deletes files.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Read-only server detection and .htaccess capability inspection.
 */
final class Aouwal_IP_Blocker_Server_Capability {

	/**
	 * Detect the likely web server from SERVER_SOFTWARE.
	 *
	 * @param string|null $server_software Optional server software value for testing.
	 * @return array
	 */
	public static function detect_server( $server_software = null ) {
		if ( null === $server_software ) {
			$server_software = isset( $_SERVER['SERVER_SOFTWARE'] ) && is_string( $_SERVER['SERVER_SOFTWARE'] )
				? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) )
				: '';
		}

		if ( ! is_string( $server_software ) ) {
			$server_software = '';
		}

		$server_software = trim( preg_replace( '/[\x00-\x1F\x7F]/', '', $server_software ) );

		if ( '' !== $server_software && preg_match( '/(?:^|[\s\/])(?:Open)?LiteSpeed(?:[\s\/]|$)/i', $server_software ) ) {
			return array(
				'server'       => 'litespeed',
				'confidence'   => 'high',
				'source'       => 'SERVER_SOFTWARE',
				'raw_software' => $server_software,
			);
		}

		if ( '' !== $server_software && preg_match( '/(?:^|[\s\/])Apache(?:[\s\/]|$)/i', $server_software ) ) {
			return array(
				'server'       => 'apache',
				'confidence'   => 'high',
				'source'       => 'SERVER_SOFTWARE',
				'raw_software' => $server_software,
			);
		}

		if ( '' !== $server_software && preg_match( '/(?:^|[\s\/])nginx(?:[\s\/]|$)/i', $server_software ) ) {
			return array(
				'server'       => 'nginx',
				'confidence'   => 'high',
				'source'       => 'SERVER_SOFTWARE',
				'raw_software' => $server_software,
			);
		}

		return array(
			'server'       => 'unknown',
			'confidence'   => 'none',
			'source'       => '' === $server_software ? 'unavailable' : 'SERVER_SOFTWARE',
			'raw_software' => $server_software,
		);
	}

	/**
	 * Inspect whether .htaccess management may be possible.
	 *
	 * This is a prerequisite check only. It cannot verify AllowOverride,
	 * Apache authorization modules, or actual enforcement. It performs no writes.
	 *
	 * @param string|null $server_software Optional server software value for testing.
	 * @param string|null $wordpress_root Optional WordPress root for testing.
	 * @return array
	 */
	public static function inspect( $server_software = null, $wordpress_root = null ) {
		$server = self::detect_server( $server_software );

		if ( 'apache' !== $server['server'] && 'litespeed' !== $server['server'] ) {
			return array_merge(
				$server,
				array(
					'status'               => 'unsupported',
					'htaccess_path'        => '',
					'file_exists'          => false,
					'is_regular_file'      => false,
					'is_symlink'           => false,
					'file_readable'        => false,
					'file_writable'        => false,
					'management_candidate' => false,
					'enforcement_verified' => false,
					'reason'               => 'Automatic .htaccess management is only considered for Apache and LiteSpeed. PHP blocking remains the fallback.',
				)
			);
		}

		if ( null === $wordpress_root ) {
			$wordpress_root = defined( 'ABSPATH' ) ? ABSPATH : '';
		}

		if ( ! is_string( $wordpress_root ) || '' === $wordpress_root ) {
			return self::unavailable_result( $server, 'The WordPress root directory could not be determined.' );
		}

		$real_root = realpath( $wordpress_root );
		if ( false === $real_root || ! is_dir( $real_root ) ) {
			return self::unavailable_result( $server, 'The WordPress root directory is not accessible.' );
		}

		$htaccess_path = rtrim( $real_root, DIRECTORY_SEPARATOR ) . DIRECTORY_SEPARATOR . '.htaccess';
		$is_symlink    = is_link( $htaccess_path );
		$file_exists   = file_exists( $htaccess_path ) || $is_symlink;

		if ( $is_symlink ) {
			return self::path_result(
				$server,
				$htaccess_path,
				'unsafe',
				true,
				false,
				true,
				false,
				false,
				false,
				'The .htaccess path is a symbolic link. Automatic management is disabled for safety.'
			);
		}

		if ( $file_exists && ! is_file( $htaccess_path ) ) {
			return self::path_result(
				$server,
				$htaccess_path,
				'unsafe',
				true,
				false,
				false,
				false,
				false,
				false,
				'The .htaccess path exists but is not a regular file.'
			);
		}

		if ( $file_exists ) {
			$readable = is_readable( $htaccess_path );
			$writable = wp_is_writable( $htaccess_path );

			if ( ! $readable || ! $writable ) {
				return self::path_result(
					$server,
					$htaccess_path,
					'unavailable',
					true,
					true,
					false,
					$readable,
					$writable,
					false,
					'The existing .htaccess file must be readable and writable by PHP before management can be considered.'
				);
			}
		} else {
			$readable = is_readable( $real_root );
			$writable = wp_is_writable( $real_root );

			if ( ! $readable || ! $writable ) {
				return self::path_result(
					$server,
					$htaccess_path,
					'unavailable',
					false,
					false,
					false,
					$readable,
					$writable,
					false,
					'The WordPress root directory must be readable and writable to create .htaccess later.'
				);
			}
		}

		return self::path_result(
			$server,
			$htaccess_path,
			'candidate',
			$file_exists,
			$file_exists,
			false,
			$readable,
			$writable,
			true,
			'The server and filesystem look like a candidate for .htaccess management. PHP cannot confirm AllowOverride, authorization modules, or actual server enforcement. No file changes have been made.'
		);
	}

	/**
	 * Build a consistent unavailable result.
	 *
	 * @param array  $server Server detection result.
	 * @param string $reason Explanation.
	 * @return array
	 */
	private static function unavailable_result( $server, $reason ) {
		return array_merge(
			$server,
			array(
				'status'               => 'unavailable',
				'htaccess_path'        => '',
				'file_exists'          => false,
				'is_regular_file'      => false,
				'is_symlink'           => false,
				'file_readable'        => false,
				'file_writable'        => false,
				'management_candidate' => false,
				'enforcement_verified' => false,
				'reason'               => $reason,
			)
		);
	}

	/**
	 * Build a consistent path inspection result.
	 *
	 * @param array   $server       Server detection result.
	 * @param string  $path         Inspected path.
	 * @param string  $status       Capability status.
	 * @param boolean $exists       Whether path exists.
	 * @param boolean $regular     Whether path is a regular file.
	 * @param boolean $symlink     Whether path is a symlink.
	 * @param boolean $readable    Whether target/directory is readable.
	 * @param boolean $writable    Whether target/directory is writable.
	 * @param boolean $candidate   Whether it is a management candidate.
	 * @param string  $reason      Explanation.
	 * @return array
	 */
	private static function path_result( $server, $path, $status, $exists, $regular, $symlink, $readable, $writable, $candidate, $reason ) {
		return array_merge(
			$server,
			array(
				'status'               => $status,
				'htaccess_path'        => $path,
				'file_exists'          => (bool) $exists,
				'is_regular_file'      => (bool) $regular,
				'is_symlink'           => (bool) $symlink,
				'file_readable'        => (bool) $readable,
				'file_writable'        => (bool) $writable,
				'management_candidate' => (bool) $candidate,
				'enforcement_verified' => false,
				'reason'               => $reason,
			)
		);
	}
}
