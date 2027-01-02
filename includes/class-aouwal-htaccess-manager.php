<?php
/**
 * Safe .htaccess file manager with mandatory verified backups.
 *
 * Performs locked, backup-first, atomic replacements of the plugin-owned
 * managed section. Never writes server configuration for unsupported
 * servers; callers are responsible for capability checks before calling.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Safe .htaccess file manager with mandatory verified backups.
 */
class Aouwal_IP_Blocker_Htaccess_Manager {

	const LOCK_FILE         = '.aouwal-ip-blocker.lock';
	const DEFAULT_RETENTION = 10;
	const NEW_FILE_MODE     = 0644;

	/**
	 * WordPress root directory path.
	 *
	 * @var string
	 */
	private $root;

	/**
	 * Backup directory path (must be outside the WordPress root).
	 *
	 * @var string
	 */
	private $backup_dir;

	/**
	 * Maximum number of backups to keep.
	 *
	 * @var int
	 */
	private $retention;

	/**
	 * Constructor.
	 *
	 * @param string $wordpress_root WordPress root directory.
	 * @param string $backup_dir     Backup directory outside the WordPress root.
	 * @param int    $retention      Maximum number of backups to keep.
	 */
	public function __construct( $wordpress_root, $backup_dir, $retention = self::DEFAULT_RETENTION ) {
		$this->root       = is_string( $wordpress_root ) ? rtrim( $wordpress_root, '/\\' ) : '';
		$this->backup_dir = is_string( $backup_dir ) ? rtrim( $backup_dir, '/\\' ) : '';
		$retention        = (int) $retention;
		$this->retention  = $retention >= 1 ? $retention : self::DEFAULT_RETENTION;
	}

	/**
	 * Synchronize the managed section into the .htaccess file.
	 *
	 * @param string $block Generated managed block, or empty string to remove the section.
	 * @return array Result with status (ok|refused|failed), changed, backup, rolled_back, error.
	 */
	public function sync( $block ) {
		$result = array(
			'status'      => 'refused',
			'changed'     => false,
			'backup'      => '',
			'rolled_back' => false,
			'error'       => '',
		);

		if ( ! is_string( $block ) ) {
			$result['error'] = 'Managed block must be a string.';
			return $result;
		}

		$paths = $this->prepare_paths();
		if ( ! $paths['ok'] ) {
			$result['error'] = $paths['error'];
			return $result;
		}

		$lock = $this->acquire_lock( $paths['backup_dir'] );
		if ( false === $lock ) {
			$result['error'] = 'Another synchronization is already in progress, or the lock file could not be created.';
			return $result;
		}

		try {
			return $this->sync_locked( $paths, $block, $result );
		} finally {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Releasing the lock handle must not emit warnings during request shutdown.
			@flock( $lock, LOCK_UN );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose, WordPress.PHP.NoSilencedErrors.Discouraged -- Exclusive flock handle must be released directly; WP_Filesystem does not provide flock locking.
			@fclose( $lock );
		}
	}

	/**
	 * Restore a verified backup over the current .htaccess file.
	 *
	 * Creates and verifies a new safety backup of the current state before
	 * modifying the file. Never deletes backups on failure.
	 *
	 * @param string $backup_file Backup file name (basename only).
	 * @return array Result with status (ok|refused|failed), changed, backup, restored_from, rolled_back, error.
	 */
	public function restore_backup( $backup_file ) {
		$result = array(
			'status'        => 'refused',
			'changed'       => false,
			'backup'        => '',
			'restored_from' => '',
			'rolled_back'   => false,
			'error'         => '',
		);

		if ( ! is_string( $backup_file ) || '' === $backup_file ) {
			$result['error'] = 'Invalid backup file name.';
			return $result;
		}

		$backup_basename = basename( $backup_file );

		if ( $backup_basename !== $backup_file || 1 !== preg_match( '/^htaccess-[0-9]{15,17}-[a-f0-9]{6}\.bak$/', $backup_file ) ) {
			$result['error'] = 'Invalid backup file name.';
			return $result;
		}

		$paths = $this->prepare_paths();
		if ( ! $paths['ok'] ) {
			$result['error'] = $paths['error'];
			return $result;
		}

		$lock = $this->acquire_lock( $paths['backup_dir'] );
		if ( false === $lock ) {
			$result['error'] = 'Another synchronization is already in progress, or the lock file could not be created.';
			return $result;
		}

		try {
			return $this->restore_locked( $paths, $backup_file, $result );
		} finally {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Releasing the lock handle must not emit warnings during request shutdown.
			@flock( $lock, LOCK_UN );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose, WordPress.PHP.NoSilencedErrors.Discouraged -- Exclusive flock handle must be released directly; WP_Filesystem does not provide flock locking.
			@fclose( $lock );
		}
	}

	/**
	 * Perform the locked restore sequence.
	 *
	 * @param array  $paths       Prepared paths.
	 * @param string $backup_file Backup file name.
	 * @param array  $result      Result template.
	 * @return array
	 */
	private function restore_locked( $paths, $backup_file, $result ) {
		$backup_path = $paths['backup_dir'] . DIRECTORY_SEPARATOR . $backup_file;
		$meta_path   = $backup_path . '.json';
		$meta_raw    = $this->read_contents( $meta_path );
		$meta        = is_string( $meta_raw ) ? json_decode( $meta_raw, true ) : null;

		if ( ! is_array( $meta ) || ! isset( $meta['sha256'], $meta['size'], $meta['existed'] ) || ! is_string( $meta['sha256'] ) ) {
			$result['error'] = 'Backup metadata is missing or invalid.';
			return $result;
		}

		$sha     = $meta['sha256'];
		$size    = (int) $meta['size'];
		$existed = ! empty( $meta['existed'] );

		if ( ! $this->verify_backup_meta( $meta_path, $sha, $size, $existed ) || ! $this->verify_backup_file( $backup_path, $sha, $size ) ) {
			$result['error'] = 'Backup failed integrity verification. The .htaccess file was not modified.';
			return $result;
		}

		$restore_content = $this->read_contents( $backup_path );
		if ( false === $restore_content ) {
			$result['error'] = 'The backup file could not be read. The .htaccess file was not modified.';
			return $result;
		}

		$target         = $paths['target'];
		$target_existed = file_exists( $target );

		if ( $target_existed ) {
			$current = $this->read_contents( $target );
			if ( false === $current ) {
				$result['status'] = 'failed';
				$result['error']  = 'The existing .htaccess file could not be read.';
				return $result;
			}
			$mode = fileperms( $target ) & 0777;
		} else {
			$current = '';
			$mode    = self::NEW_FILE_MODE;
		}

		if ( ( $existed && $target_existed && $restore_content === $current ) || ( ! $existed && ! $target_existed ) ) {
			$result['status']        = 'ok';
			$result['restored_from'] = $backup_file;
			return $result;
		}

		$safety = $this->create_backup( $paths['backup_dir'], $current, $target_existed );
		if ( ! $safety['ok'] ) {
			$result['status'] = 'failed';
			$result['error']  = $safety['error'];
			return $result;
		}

		$result['backup'] = $safety['file'];

		if ( $existed ) {
			$temp           = $paths['root'] . DIRECTORY_SEPARATOR . '.htaccess.aouwal-ip-blocker-' . bin2hex( random_bytes( 4 ) ) . '.tmp';
			$written        = $this->write_contents( $temp, $restore_content );
			$restore_length = strlen( $restore_content );

			if ( $written !== $restore_length ) {
				$this->safe_unlink( $temp );
				$result['status'] = 'failed';
				$result['error']  = 'The temporary .htaccess file could not be written. The original file was not modified.';
				return $result;
			}

			if ( $this->read_contents( $temp ) !== $restore_content ) {
				$this->safe_unlink( $temp );
				$result['status'] = 'failed';
				$result['error']  = 'The temporary .htaccess file failed validation. The original file was not modified.';
				return $result;
			}

			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- Restore must preserve the original file permissions on the replacement temp file.
			if ( ! @chmod( $temp, $mode ) || ! $this->replace( $temp, $target ) ) {
				$this->safe_unlink( $temp );
				$result['status'] = 'failed';
				$result['error']  = 'The .htaccess file could not be replaced. The original file was not modified.';
				return $result;
			}

			clearstatcache( true, $target );

			if ( $this->read_contents( $target ) !== $restore_content ) {
				$rollback = $this->rollback( $target, $target_existed, $current, $mode, $safety );

				$result['status']      = 'failed';
				$result['rolled_back'] = $rollback['ok'];

				if ( $rollback['ok'] ) {
					$result['error'] = 'Restore verification failed. The previous .htaccess state was restored from the verified safety backup.';
				} else {
					$result['error'] = 'Restore verification failed and automatic rollback did not succeed. Restore from the verified safety backup.';
				}

				return $result;
			}
		} else {
			if ( $target_existed ) {
				wp_delete_file( $target );
			}

			clearstatcache( true, $target );

			if ( file_exists( $target ) ) {
				$rollback = $this->rollback( $target, $target_existed, $current, $mode, $safety );

				$result['status']      = 'failed';
				$result['rolled_back'] = $rollback['ok'];

				if ( $rollback['ok'] ) {
					$result['error'] = 'Restore could not remove the created .htaccess file. The previous state was restored from the verified safety backup.';
				} else {
					$result['error'] = 'Restore could not remove the created .htaccess file and automatic rollback did not succeed.';
				}

				return $result;
			}
		}

		$this->cleanup_backups( $paths['backup_dir'], $safety['file'] );

		$result['status']        = 'ok';
		$result['changed']       = true;
		$result['restored_from'] = $backup_file;

		return $result;
	}

	/**
	 * List backups found in the backup directory, newest first.
	 *
	 * @return array
	 */
	public function list_backups() {
		$dir = realpath( $this->backup_dir );
		if ( false === $dir || ! is_dir( $dir ) ) {
			return array();
		}

		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Directory scan failures are handled through the false return check.
		$entries = @scandir( $dir );
		if ( ! is_array( $entries ) ) {
			return array();
		}

		$backups = array();

		foreach ( $entries as $name ) {
			if ( 1 !== preg_match( '/^htaccess-[0-9]{15,17}-[a-f0-9]{6}\.bak$/', $name ) ) {
				continue;
			}

			$path      = $dir . DIRECTORY_SEPARATOR . $name;
			$meta_path = $path . '.json';
			// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Metadata is read only from the plugin-managed backup directory; failures are handled.
			$meta_raw = @file_get_contents( $meta_path );
			$meta     = is_string( $meta_raw ) ? json_decode( $meta_raw, true ) : null;

			$sha     = is_array( $meta ) && isset( $meta['sha256'] ) && is_string( $meta['sha256'] ) ? $meta['sha256'] : '';
			$size    = is_array( $meta ) && isset( $meta['size'] ) ? (int) $meta['size'] : -1;
			$existed = is_array( $meta ) && ! empty( $meta['existed'] );
			$created = is_array( $meta ) && isset( $meta['created_at'] ) && is_string( $meta['created_at'] ) ? $meta['created_at'] : '';

			$verified = '' !== $sha && $size >= 0
				&& $this->verify_backup_file( $path, $sha, $size )
				&& $this->verify_backup_meta( $meta_path, $sha, $size, $existed );

			$backups[] = array(
				'file'       => $name,
				'size'       => $size,
				'sha256'     => $sha,
				'created_at' => $created,
				'existed'    => $existed,
				'verified'   => $verified,
			);
		}

		usort(
			$backups,
			static function ( $a, $b ) {
				return strcmp( $b['file'], $a['file'] );
			}
		);

		return $backups;
	}

	/**
	 * Perform the locked read-modify-backup-replace-verify sequence.
	 *
	 * @param array  $paths  Prepared paths.
	 * @param string $block  Generated managed block or empty string.
	 * @param array  $result Result template.
	 * @return array
	 */
	private function sync_locked( $paths, $block, $result ) {
		$target  = $paths['target'];
		$existed = file_exists( $target );

		if ( $existed ) {
			$original = $this->read_contents( $target );
			if ( false === $original ) {
				$result['status'] = 'failed';
				$result['error']  = 'The existing .htaccess file could not be read.';
				return $result;
			}
			$mode = fileperms( $target ) & 0777;
		} else {
			$original = '';
			$mode     = self::NEW_FILE_MODE;
		}

		$applied = Aouwal_IP_Blocker_Managed_Section::apply( $original, $block );
		if ( 'ok' !== $applied['status'] ) {
			$result['error'] = $applied['error'];
			return $result;
		}

		if ( ! $applied['changed'] ) {
			$result['status'] = 'ok';
			return $result;
		}

		$backup = $this->create_backup( $paths['backup_dir'], $original, $existed );
		if ( ! $backup['ok'] ) {
			$result['status'] = 'failed';
			$result['error']  = $backup['error'];
			return $result;
		}

		$result['backup'] = $backup['file'];
		$new_content      = $applied['content'];
		$temp             = $paths['root'] . DIRECTORY_SEPARATOR . '.htaccess.aouwal-ip-blocker-' . bin2hex( random_bytes( 4 ) ) . '.tmp';

		$written = $this->write_contents( $temp, $new_content );
		if ( strlen( $new_content ) !== $written ) {
			$this->safe_unlink( $temp );
			$result['status'] = 'failed';
			$result['error']  = 'The temporary .htaccess file could not be written. The original file was not modified.';
			return $result;
		}

		$temp_content = $this->read_contents( $temp );
		if ( $temp_content !== $new_content ) {
			$this->safe_unlink( $temp );
			$result['status'] = 'failed';
			$result['error']  = 'The temporary .htaccess file failed validation. The original file was not modified.';
			return $result;
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- The atomic-replace workflow must preserve the exact original file permissions on the temporary file.
		if ( ! @chmod( $temp, $mode ) ) {
			$this->safe_unlink( $temp );
			$result['status'] = 'failed';
			$result['error']  = 'File permissions could not be applied to the temporary .htaccess file. The original file was not modified.';
			return $result;
		}

		if ( ! $this->replace( $temp, $target ) ) {
			$this->safe_unlink( $temp );
			$result['status'] = 'failed';
			$result['error']  = 'The .htaccess file could not be replaced. The original file was not modified.';
			return $result;
		}

		clearstatcache( true, $target );

		if ( ! $this->verify_written( $target, $new_content, $block ) ) {
			$rollback = $this->rollback( $target, $existed, $original, $mode, $backup );

			$result['status']      = 'failed';
			$result['rolled_back'] = $rollback['ok'];
			$result['changed']     = ! $rollback['ok'];
			$result['error']       = $rollback['ok']
				? 'Post-write verification failed. The original .htaccess file was restored from the verified backup.'
				: 'Post-write verification failed and automatic rollback did not succeed. Restore the .htaccess file from the verified backup.';

			return $result;
		}

		$this->cleanup_backups( $paths['backup_dir'], $backup['file'] );

		$result['status']  = 'ok';
		$result['changed'] = true;

		return $result;
	}

	/**
	 * Validate the WordPress root, target, and backup directory.
	 *
	 * @return array
	 */
	private function prepare_paths() {
		$result = array(
			'ok'         => false,
			'error'      => '',
			'root'       => '',
			'backup_dir' => '',
			'target'     => '',
		);

		if ( '' === $this->root ) {
			$result['error'] = 'The WordPress root directory is not configured.';
			return $result;
		}

		$root = realpath( $this->root );
		if ( false === $root || ! is_dir( $root ) ) {
			$result['error'] = 'The WordPress root directory is not accessible.';
			return $result;
		}

		if ( '' === $this->backup_dir ) {
			$result['error'] = 'The backup directory is not configured.';
			return $result;
		}

		$backup_parent = realpath( dirname( $this->backup_dir ) );
		if ( false !== $backup_parent ) {
			$candidate = $backup_parent . DIRECTORY_SEPARATOR . basename( $this->backup_dir );
			if ( $this->is_within( $candidate, $root ) ) {
				$result['error'] = 'The backup directory must be outside the WordPress root directory.';
				return $result;
			}
		} elseif ( $this->is_within( $this->backup_dir, $root ) ) {
			$result['error'] = 'The backup directory must be outside the WordPress root directory.';
			return $result;
		}

		if ( ! file_exists( $this->backup_dir ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir, WordPress.PHP.NoSilencedErrors.Discouraged -- The backup directory is outside the WordPress root and must be created with private 0700 permissions; failures are handled through the false return check.
			if ( ! @mkdir( $this->backup_dir, 0700, true ) && ! is_dir( $this->backup_dir ) ) {
				$result['error'] = 'The backup directory could not be created.';
				return $result;
			}
		}

		if ( is_link( $this->backup_dir ) ) {
			$result['error'] = 'The backup directory must not be a symbolic link.';
			return $result;
		}

		$backup_dir = realpath( $this->backup_dir );
		if ( false === $backup_dir || ! is_dir( $backup_dir ) ) {
			$result['error'] = 'The backup directory is not accessible.';
			return $result;
		}

		if ( $this->is_within( $backup_dir, $root ) ) {
			$result['error'] = 'The backup directory must be outside the WordPress root directory.';
			return $result;
		}

		if ( ! wp_is_writable( $backup_dir ) ) {
			$result['error'] = 'The backup directory is not writable.';
			return $result;
		}

		$target = rtrim( $root, '/\\' ) . DIRECTORY_SEPARATOR . '.htaccess';

		if ( is_link( $target ) ) {
			$result['error'] = 'The .htaccess path is a symbolic link; automatic management is refused.';
			return $result;
		}

		if ( file_exists( $target ) ) {
			if ( ! is_file( $target ) ) {
				$result['error'] = 'The .htaccess path exists but is not a regular file.';
				return $result;
			}

			if ( ! is_readable( $target ) || ! wp_is_writable( $target ) ) {
				$result['error'] = 'The existing .htaccess file must be readable and writable.';
				return $result;
			}
		} elseif ( ! wp_is_writable( $root ) ) {
			$result['error'] = 'The WordPress root directory is not writable to create .htaccess.';
			return $result;
		}

		$result['ok']         = true;
		$result['root']       = $root;
		$result['backup_dir'] = $backup_dir;
		$result['target']     = $target;

		return $result;
	}

	/**
	 * Acquire a non-blocking exclusive lock in the backup directory.
	 *
	 * @param string $backup_dir Backup directory.
	 * @return resource|false
	 */
	private function acquire_lock( $backup_dir ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged -- An exclusive flock lock requires a raw file handle; WP_Filesystem does not provide flock locking.
		$handle = @fopen( $backup_dir . DIRECTORY_SEPARATOR . self::LOCK_FILE, 'c' );
		if ( false === $handle ) {
			return false;
		}

		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Lock contention is detected through the boolean return value.
		if ( ! @flock( $handle, LOCK_EX | LOCK_NB ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose, WordPress.PHP.NoSilencedErrors.Discouraged -- Exclusive flock handle must be released directly; WP_Filesystem does not provide flock locking.
			@fclose( $handle );
			return false;
		}

		return $handle;
	}

	/**
	 * Create and verify a timestamped backup before modification.
	 *
	 * @param string  $backup_dir Backup directory.
	 * @param string  $content    Original content.
	 * @param boolean $existed    Whether the target existed originally.
	 * @return array
	 */
	private function create_backup( $backup_dir, $content, $existed ) {
		$filename = 'htaccess-' . sprintf( '%015d', (int) round( microtime( true ) * 1000000 ) ) . '-' . bin2hex( random_bytes( 3 ) ) . '.bak';
		$final    = $backup_dir . DIRECTORY_SEPARATOR . $filename;
		$temp     = $final . '.tmp';
		$meta     = $final . '.json';
		$meta_tmp = $meta . '.tmp';
		$sha      = hash( 'sha256', $content );
		$size     = strlen( $content );
		$result   = array(
			'ok'      => false,
			'error'   => '',
			'file'    => '',
			'path'    => '',
			'sha256'  => $sha,
			'size'    => $size,
			'existed' => (bool) $existed,
		);

		if ( $this->write_contents( $temp, $content ) !== $size ) {
			$this->safe_unlink( $temp );
			$result['error'] = 'The backup file could not be written; the .htaccess file was not modified.';
			return $result;
		}

		$meta_data = array(
			'sha256'     => $sha,
			'size'       => $size,
			'existed'    => (bool) $existed,
			'created_at' => gmdate( 'c' ),
		);
		$meta_json = wp_json_encode( $meta_data );

		if ( ! is_string( $meta_json ) || $this->write_contents( $meta_tmp, $meta_json ) !== strlen( $meta_json ) ) {
			$this->safe_unlink( $temp );
			$this->safe_unlink( $meta_tmp );
			$result['error'] = 'The backup metadata could not be written; the .htaccess file was not modified.';
			return $result;
		}

		if ( ! $this->verify_backup_file( $temp, $sha, $size ) ) {
			$this->safe_unlink( $temp );
			$this->safe_unlink( $meta_tmp );
			$result['error'] = 'Backup verification failed; the .htaccess file was not modified.';
			return $result;
		}

		if ( ! $this->replace( $temp, $final ) ) {
			$this->safe_unlink( $temp );
			$this->safe_unlink( $meta_tmp );
			$result['error'] = 'The backup file could not be finalized; the .htaccess file was not modified.';
			return $result;
		}

		if ( ! $this->replace( $meta_tmp, $meta ) ) {
			$this->safe_unlink( $meta_tmp );
			$result['error'] = 'The backup metadata could not be finalized; the .htaccess file was not modified.';
			return $result;
		}

		if ( ! $this->verify_backup_file( $final, $sha, $size ) || ! $this->verify_backup_meta( $meta, $sha, $size, $existed ) ) {
			$result['error'] = 'Backup verification failed after writing; the .htaccess file was not modified.';
			return $result;
		}

		$result['ok']   = true;
		$result['file'] = $filename;
		$result['path'] = $final;

		return $result;
	}

	/**
	 * Restore the original content after post-write verification fails.
	 *
	 * @param string  $target   Target path.
	 * @param boolean $existed  Whether the target existed originally.
	 * @param string  $original Original content.
	 * @param int     $mode     Original file mode.
	 * @param array   $backup   Backup reference.
	 * @return array
	 */
	private function rollback( $target, $existed, $original, $mode, $backup ) {
		if ( ! $this->verify_backup_file( $backup['path'], $backup['sha256'], $backup['size'] ) ) {
			return array( 'ok' => false );
		}

		if ( ! $existed ) {
			if ( file_exists( $target ) ) {
				wp_delete_file( $target );
			}
			clearstatcache( true, $target );
			return array( 'ok' => ! file_exists( $target ) );
		}

		$temp    = dirname( $target ) . DIRECTORY_SEPARATOR . '.htaccess.aouwal-rollback-' . bin2hex( random_bytes( 4 ) ) . '.tmp';
		$written = $this->write_contents( $temp, $original );

		if ( strlen( $original ) !== $written ) {
			$this->safe_unlink( $temp );
			return array( 'ok' => false );
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- Rollback must restore the original file permissions on the replacement temp file.
		if ( ! @chmod( $temp, $mode ) || ! $this->replace( $temp, $target ) ) {
			$this->safe_unlink( $temp );
			return array( 'ok' => false );
		}

		clearstatcache( true, $target );
		$restored  = $this->read_contents( $target ) === $original;
		$backup_ok = $this->verify_backup_file( $backup['path'], $backup['sha256'], $backup['size'] );

		return array( 'ok' => $restored && $backup_ok );
	}

	/**
	 * Delete old backups beyond the retention limit.
	 *
	 * The most recent backup is never deleted.
	 *
	 * @param string $backup_dir Backup directory.
	 * @param string $keep_file  Backup created by the current operation.
	 * @return void
	 */
	private function cleanup_backups( $backup_dir, $keep_file ) {
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Directory scan failures are handled through the false return check.
		$entries = @scandir( $backup_dir );
		if ( ! is_array( $entries ) ) {
			return;
		}

		$backups = array();

		foreach ( $entries as $name ) {
			if ( 1 === preg_match( '/^htaccess-[0-9]{15,17}-[a-f0-9]{6}\.bak$/', $name ) ) {
				$backups[] = $name;
			}
		}

		sort( $backups );
		$excess = count( $backups ) - $this->retention;

		for ( $i = 0; $i < $excess; $i++ ) {
			if ( $backups[ $i ] === $keep_file ) {
				continue;
			}

			$this->safe_unlink( $backup_dir . DIRECTORY_SEPARATOR . $backups[ $i ] );
			$this->safe_unlink( $backup_dir . DIRECTORY_SEPARATOR . $backups[ $i ] . '.json' );
		}
	}

	/**
	 * Verify a backup file size and SHA-256 hash.
	 *
	 * @param string $path   Backup file path.
	 * @param string $sha256 Expected SHA-256 hash.
	 * @param int    $size   Expected size in bytes.
	 * @return bool
	 */
	protected function verify_backup_file( $path, $sha256, $size ) {
		clearstatcache( true, $path );

		if ( ! is_file( $path ) || filesize( $path ) !== $size ) {
			return false;
		}

		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- File existence is checked before hashing; a concurrent removal is handled by the false return.
		$hash = @hash_file( 'sha256', $path );

		return is_string( $hash ) && hash_equals( $sha256, $hash );
	}

	/**
	 * Verify backup metadata matches the backup content.
	 *
	 * @param string  $meta_path Metadata path.
	 * @param string  $sha256    Expected SHA-256 hash.
	 * @param int     $size      Expected size.
	 * @param boolean $existed   Expected original existence flag.
	 * @return bool
	 */
	private function verify_backup_meta( $meta_path, $sha256, $size, $existed ) {
		$raw = $this->read_contents( $meta_path );
		if ( ! is_string( $raw ) ) {
			return false;
		}

		$meta = json_decode( $raw, true );
		if ( ! is_array( $meta ) || ! isset( $meta['sha256'], $meta['size'], $meta['existed'] ) ) {
			return false;
		}

		return is_string( $meta['sha256'] )
			&& hash_equals( $sha256, $meta['sha256'] )
			&& (int) $meta['size'] === $size
			&& (bool) $meta['existed'] === (bool) $existed;
	}

	/**
	 * Read back the target and verify the resulting managed section.
	 *
	 * @param string $target   Target path.
	 * @param string $expected Full expected content.
	 * @param string $block    Generated block (empty string for removal).
	 * @return bool
	 */
	protected function verify_written( $target, $expected, $block ) {
		$readback = $this->read_contents( $target );
		if ( $readback !== $expected ) {
			return false;
		}

		$analysis = Aouwal_IP_Blocker_Managed_Section::analyze( $readback );
		if ( 'ok' !== $analysis['status'] ) {
			return false;
		}

		if ( '' === $block ) {
			return ! $analysis['has_section'];
		}

		if ( ! $analysis['has_section'] ) {
			return false;
		}

		$expected_block = str_replace( array( "\r\n", "\r" ), "\n", $block );
		$actual_block   = str_replace( array( "\r\n", "\r" ), "\n", rtrim( $analysis['section'], "\r\n" ) );

		return $expected_block === $actual_block;
	}

	/**
	 * Read file contents.
	 *
	 * @param string $path File path.
	 * @return string|false
	 */
	protected function read_contents( $path ) {
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Raw byte reads are required for backup/section verification; failures are handled through the false return.
		return @file_get_contents( $path );
	}

	/**
	 * Write file contents.
	 *
	 * @param string $path    File path.
	 * @param string $content Content.
	 * @return int|false Bytes written or false.
	 */
	protected function write_contents( $path, $content ) {
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Raw byte writes to atomic temporary files are required for the backup/replace workflow; failures are handled through the byte-count return.
		return @file_put_contents( $path, $content );
	}

	/**
	 * Replace a file path (atomic rename where supported).
	 *
	 * @param string $from Temporary file.
	 * @param string $to   Destination path.
	 * @return bool
	 */
	protected function replace( $from, $to ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename, WordPress.PHP.NoSilencedErrors.Discouraged -- Atomic rename in the same directory is required for safe replacement; WP_Filesystem::move() is not guaranteed atomic.
		return @rename( $from, $to );
	}

	/**
	 * Delete a file without throwing.
	 *
	 * @param string $path File path.
	 * @return void
	 */
	protected function safe_unlink( $path ) {
		if ( file_exists( $path ) || is_link( $path ) ) {
			wp_delete_file( $path );
		}
	}

	/**
	 * Whether a path is inside a root directory.
	 *
	 * @param string $path Candidate path.
	 * @param string $root Root directory.
	 * @return bool
	 */
	private function is_within( $path, $root ) {
		$path = str_replace( '\\', '/', rtrim( $path, '/\\' ) );
		$root = str_replace( '\\', '/', rtrim( $root, '/\\' ) );

		if ( '\\' === DIRECTORY_SEPARATOR ) {
			$path = strtolower( $path );
			$root = strtolower( $root );
		}

		return $path === $root || 0 === strpos( $path, $root . '/' );
	}
}
