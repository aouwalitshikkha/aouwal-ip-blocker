<?php

use PHPUnit\Framework\TestCase;

class Aouwal_Test_Htaccess_Manager extends Aouwal_IP_Blocker_Htaccess_Manager {

	public $fail_backup_verify     = false;
	public $fail_write_pattern     = '';
	public $fail_replace_call_numbers = array();
	public $corrupt_replace_call_numbers = array();
	public $fail_verify_written    = false;
	public $replace_calls          = 0;

	protected function verify_backup_file( $path, $sha256, $size ) {
		if ( $this->fail_backup_verify ) {
			return false;
		}

		return parent::verify_backup_file( $path, $sha256, $size );
	}

	protected function write_contents( $path, $content ) {
		if ( '' !== $this->fail_write_pattern && false !== strpos( $path, $this->fail_write_pattern ) ) {
			return false;
		}

		return parent::write_contents( $path, $content );
	}

	protected function replace( $from, $to ) {
		$this->replace_calls++;

		if ( in_array( $this->replace_calls, $this->fail_replace_call_numbers, true ) ) {
			return false;
		}

		$replaced = parent::replace( $from, $to );

		if ( $replaced && in_array( $this->replace_calls, $this->corrupt_replace_call_numbers, true ) ) {
			@file_put_contents( $to, 'CORRUPTED-CONTENT' );
		}

		return $replaced;
	}

	protected function verify_written( $target, $expected, $block ) {
		if ( $this->fail_verify_written ) {
			return false;
		}

		return parent::verify_written( $target, $expected, $block );
	}
}

final class Aouwal_IP_Blocker_Htaccess_Manager_Test extends TestCase {

	private $base;
	private $root;
	private $backups;

	protected function setUp(): void {
		$this->base    = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'aouwal-htaccess-manager-' . uniqid( '', true );
		$this->root    = $this->base . DIRECTORY_SEPARATOR . 'root';
		$this->backups = $this->base . DIRECTORY_SEPARATOR . 'backups';
		mkdir( $this->root, 0700, true );
	}

	protected function tearDown(): void {
		if ( is_dir( $this->base ) ) {
			$this->remove_directory( $this->base );
		}
	}

	private function remove_directory( $directory ) {
		$items = scandir( $directory );
		if ( false === $items ) {
			return;
		}

		foreach ( $items as $item ) {
			if ( '.' === $item || '..' === $item ) {
				continue;
			}

			$path = $directory . DIRECTORY_SEPARATOR . $item;
			if ( is_dir( $path ) && ! is_link( $path ) ) {
				$this->remove_directory( $path );
			} else {
				@unlink( $path );
			}
		}

		@rmdir( $directory );
	}

	private function block( $entries = array( '192.0.2.10', '203.0.113.0/24' ) ) {
		$rules = array();

		foreach ( $entries as $index => $entry ) {
			$rules[] = array(
				'id'      => 'id-' . $index,
				'type'    => false === strpos( $entry, '/' ) ? 'single' : 'cidr',
				'value'   => $entry,
				'enabled' => true,
			);
		}

		return Aouwal_IP_Blocker_Apache_Rules_Generator::generate(
			array(
				'enabled' => true,
				'rules'   => $rules,
			)
		);
	}

	private function target_path() {
		return $this->root . DIRECTORY_SEPARATOR . '.htaccess';
	}

	public function test_creates_new_htaccess_with_verified_backup() {
		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
		$block   = $this->block();
		$result  = $manager->sync( $block );

		$this->assertSame( 'ok', $result['status'] );
		$this->assertTrue( $result['changed'] );
		$this->assertSame( '', $result['error'] );
		$this->assertFalse( $result['rolled_back'] );
		$this->assertMatchesRegularExpression( '/^htaccess-[0-9]{15,17}-[a-f0-9]{6}\.bak$/', $result['backup'] );
		$this->assertSame( $block . "\n", file_get_contents( $this->target_path() ) );

		$backup_path = $this->backups . DIRECTORY_SEPARATOR . $result['backup'];
		$this->assertFileExists( $backup_path );
		$this->assertSame( '', file_get_contents( $backup_path ) );
		$this->assertFileExists( $backup_path . '.json' );

		$meta = json_decode( file_get_contents( $backup_path . '.json' ), true );
		$this->assertSame( hash( 'sha256', '' ), $meta['sha256'] );
		$this->assertSame( 0, $meta['size'] );
		$this->assertFalse( $meta['existed'] );

		$list = $manager->list_backups();
		$this->assertCount( 1, $list );
		$this->assertTrue( $list[0]['verified'] );
		$this->assertFalse( $list[0]['existed'] );
		$this->assertSame( $result['backup'], $list[0]['file'] );
	}

	public function test_replaces_existing_and_preserves_unrelated_content() {
		$original = "# existing comment\nOptions -Indexes\n";
		file_put_contents( $this->target_path(), $original );

		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
		$block   = $this->block();
		$result  = $manager->sync( $block );

		$this->assertSame( 'ok', $result['status'] );
		$this->assertTrue( $result['changed'] );
		$this->assertSame( $original . $block . "\n", file_get_contents( $this->target_path() ) );

		$backup_path = $this->backups . DIRECTORY_SEPARATOR . $result['backup'];
		$this->assertSame( $original, file_get_contents( $backup_path ) );

		$meta = json_decode( file_get_contents( $backup_path . '.json' ), true );
		$this->assertSame( hash( 'sha256', $original ), $meta['sha256'] );
		$this->assertSame( strlen( $original ), $meta['size'] );
		$this->assertTrue( $meta['existed'] );

		$list = $manager->list_backups();
		$this->assertCount( 1, $list );
		$this->assertTrue( $list[0]['verified'] );
	}

	public function test_idempotent_sync_creates_no_new_backup() {
		file_put_contents( $this->target_path(), "# keep\n" );

		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
		$block   = $this->block();
		$first   = $manager->sync( $block );
		$content = file_get_contents( $this->target_path() );

		$second = $manager->sync( $block );

		$this->assertSame( 'ok', $first['status'] );
		$this->assertSame( 'ok', $second['status'] );
		$this->assertFalse( $second['changed'] );
		$this->assertSame( '', $second['backup'] );
		$this->assertSame( $content, file_get_contents( $this->target_path() ) );
		$this->assertCount( 1, $manager->list_backups() );
	}

	public function test_removes_managed_section_when_block_is_empty() {
		$original = "# keep\n# keep again\n";
		file_put_contents( $this->target_path(), $original );

		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
		$block   = $this->block();

		$added        = $manager->sync( $block );
		$with_section = file_get_contents( $this->target_path() );
		$removed      = $manager->sync( '' );

		$this->assertSame( 'ok', $added['status'] );
		$this->assertSame( 'ok', $removed['status'] );
		$this->assertTrue( $removed['changed'] );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );

		$newest = $manager->list_backups()[0];
		$this->assertSame( $removed['backup'], $newest['file'] );
		$this->assertSame( $with_section, file_get_contents( $this->backups . DIRECTORY_SEPARATOR . $newest['file'] ) );
	}

	public function test_refuses_malformed_markers_without_modification_or_backup() {
		$block   = $this->block();
		$content = $block . "\n" . $block . "\n";
		file_put_contents( $this->target_path(), $content );

		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
		$result  = $manager->sync( $block );

		$this->assertSame( 'refused', $result['status'] );
		$this->assertFalse( $result['changed'] );
		$this->assertSame( '', $result['backup'] );
		$this->assertNotSame( '', $result['error'] );
		$this->assertSame( $content, file_get_contents( $this->target_path() ) );
		$this->assertCount( 0, $manager->list_backups() );
	}

	public function test_refuses_invalid_block_without_modification_or_backup() {
		$content = "# keep\n";
		file_put_contents( $this->target_path(), $content );

		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
		$result  = $manager->sync( "Require all denied\n" );

		$this->assertSame( 'refused', $result['status'] );
		$this->assertFalse( $result['changed'] );
		$this->assertNotSame( '', $result['error'] );
		$this->assertSame( $content, file_get_contents( $this->target_path() ) );
		$this->assertCount( 0, $manager->list_backups() );
	}

	public function test_refuses_backup_directory_inside_wordpress_root() {
		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->root . DIRECTORY_SEPARATOR . '.backups', 5 );
		$result  = $manager->sync( $this->block() );

		$this->assertSame( 'refused', $result['status'] );
		$this->assertFalse( $result['changed'] );
		$this->assertStringContainsString( 'outside the WordPress root', $result['error'] );
		$this->assertFileDoesNotExist( $this->target_path() );
		$this->assertDirectoryDoesNotExist( $this->root . DIRECTORY_SEPARATOR . '.backups' );
	}

	public function test_refuses_backup_directory_that_is_a_file() {
		$backup_file = $this->base . DIRECTORY_SEPARATOR . 'not-a-dir';
		file_put_contents( $backup_file, 'x' );

		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $backup_file, 5 );
		$result  = $manager->sync( $this->block() );

		$this->assertSame( 'refused', $result['status'] );
		$this->assertFalse( $result['changed'] );
		$this->assertNotSame( '', $result['error'] );
		$this->assertFileDoesNotExist( $this->target_path() );
	}

	public function test_refuses_inaccessible_wordpress_root() {
		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->base . DIRECTORY_SEPARATOR . 'missing-root', $this->backups, 5 );
		$result  = $manager->sync( $this->block() );

		$this->assertSame( 'refused', $result['status'] );
		$this->assertNotSame( '', $result['error'] );
	}

	public function test_refuses_symbolic_link_target() {
		$link = $this->root . DIRECTORY_SEPARATOR . '.htaccess';
		$real = $this->root . DIRECTORY_SEPARATOR . 'real-config.txt';
		file_put_contents( $real, 'keep me' );

		if ( ! function_exists( 'symlink' ) || ! @symlink( $real, $link ) ) {
			$this->markTestSkipped( 'Symbolic links are not available in this environment.' );
		}

		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
		$result  = $manager->sync( $this->block() );

		$this->assertSame( 'refused', $result['status'] );
		$this->assertStringContainsString( 'symbolic link', $result['error'] );
		$this->assertSame( 'keep me', file_get_contents( $real ) );
		$this->assertCount( 0, $manager->list_backups() );
	}

	public function test_refuses_directory_as_htaccess_target() {
		mkdir( $this->root . DIRECTORY_SEPARATOR . '.htaccess' );

		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
		$result  = $manager->sync( $this->block() );

		$this->assertSame( 'refused', $result['status'] );
		$this->assertStringContainsString( 'not a regular file', $result['error'] );
		$this->assertCount( 0, $manager->list_backups() );
	}

	public function test_refuses_concurrent_sync_while_lock_held() {
		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );
		mkdir( $this->backups, 0700, true );

		$lock = fopen( $this->backups . DIRECTORY_SEPARATOR . Aouwal_IP_Blocker_Htaccess_Manager::LOCK_FILE, 'c' );
		$this->assertTrue( flock( $lock, LOCK_EX | LOCK_NB ) );

		try {
			$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
			$result  = $manager->sync( $this->block() );
		} finally {
			flock( $lock, LOCK_UN );
			fclose( $lock );
		}

		$this->assertSame( 'refused', $result['status'] );
		$this->assertFalse( $result['changed'] );
		$this->assertStringContainsString( 'in progress', $result['error'] );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );
		$this->assertCount( 0, $manager->list_backups() );
	}

	public function test_backup_verification_failure_aborts_before_modification() {
		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );

		$manager = new Aouwal_Test_Htaccess_Manager( $this->root, $this->backups, 5 );
		$manager->fail_backup_verify = true;

		$result = $manager->sync( $this->block() );

		$this->assertSame( 'failed', $result['status'] );
		$this->assertFalse( $result['changed'] );
		$this->assertStringContainsString( 'Backup verification failed', $result['error'] );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );
		$this->assertCount( 0, $manager->list_backups() );
	}

	public function test_temporary_write_failure_aborts_without_modifying_target() {
		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );

		$manager = new Aouwal_Test_Htaccess_Manager( $this->root, $this->backups, 5 );
		$manager->fail_write_pattern = '.htaccess.aouwal-ip-blocker-';

		$result = $manager->sync( $this->block() );

		$this->assertSame( 'failed', $result['status'] );
		$this->assertFalse( $result['changed'] );
		$this->assertStringContainsString( 'temporary .htaccess file could not be written', $result['error'] );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );

		$list = $manager->list_backups();
		$this->assertCount( 1, $list );
		$this->assertTrue( $list[0]['verified'] );
	}

	public function test_target_replace_failure_aborts_without_modifying_target() {
		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );

		$manager = new Aouwal_Test_Htaccess_Manager( $this->root, $this->backups, 5 );
		$manager->fail_replace_call_numbers = array( 3 );

		$result = $manager->sync( $this->block() );

		$this->assertSame( 'failed', $result['status'] );
		$this->assertFalse( $result['changed'] );
		$this->assertStringContainsString( 'could not be replaced', $result['error'] );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );
		$leftover_tmp = array_filter(
			scandir( $this->root ),
			static function ( $name ) {
				return '.tmp' === substr( $name, -4 );
			}
		);
		$this->assertSame( array(), array_values( $leftover_tmp ) );

		$list = $manager->list_backups();
		$this->assertCount( 1, $list );
		$this->assertTrue( $list[0]['verified'] );
	}

	public function test_post_write_verification_failure_rolls_back_from_backup() {
		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );

		$manager = new Aouwal_Test_Htaccess_Manager( $this->root, $this->backups, 5 );
		$manager->fail_verify_written = true;

		$result = $manager->sync( $this->block() );

		$this->assertSame( 'failed', $result['status'] );
		$this->assertTrue( $result['rolled_back'] );
		$this->assertFalse( $result['changed'] );
		$this->assertStringContainsString( 'restored from the verified backup', $result['error'] );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );
		$this->assertNotSame( '', $result['backup'] );

		$list = $manager->list_backups();
		$this->assertCount( 1, $list );
		$this->assertTrue( $list[0]['verified'] );
		$this->assertSame( $original, file_get_contents( $this->backups . DIRECTORY_SEPARATOR . $list[0]['file'] ) );
	}

	public function test_rollback_failure_is_reported_and_backup_is_kept() {
		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );

		$manager = new Aouwal_Test_Htaccess_Manager( $this->root, $this->backups, 5 );
		$manager->fail_verify_written      = true;
		$manager->fail_replace_call_numbers = array( 4 );

		$result = $manager->sync( $this->block() );

		$this->assertSame( 'failed', $result['status'] );
		$this->assertFalse( $result['rolled_back'] );
		$this->assertTrue( $result['changed'] );
		$this->assertStringContainsString( 'rollback did not succeed', $result['error'] );

		$list = $manager->list_backups();
		$this->assertCount( 1, $list );
		$this->assertTrue( $list[0]['verified'] );
		$this->assertSame( $original, file_get_contents( $this->backups . DIRECTORY_SEPARATOR . $list[0]['file'] ) );
	}

	public function test_retention_limits_backups_and_keeps_newest() {
		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 2 );

		$results = array();
		for ( $i = 1; $i <= 4; $i++ ) {
			$results[] = $manager->sync( $this->block( array( '192.0.2.' . $i, '203.0.113.0/24' ) ) );
		}

		foreach ( $results as $result ) {
			$this->assertSame( 'ok', $result['status'] );
			$this->assertTrue( $result['changed'] );
		}

		$list = $manager->list_backups();
		$this->assertCount( 2, $list );
		$this->assertSame( end( $results )['backup'], $list[0]['file'] );
		$this->assertTrue( $list[0]['verified'] );
		$this->assertTrue( $list[1]['verified'] );

		$before_last = $this->block( array( '192.0.2.3', '203.0.113.0/24' ) ) . "\n";
		$this->assertSame( $before_last, file_get_contents( $this->backups . DIRECTORY_SEPARATOR . $list[0]['file'] ) );
	}

	public function test_permissions_preserved_for_existing_file() {
		if ( '\\' === DIRECTORY_SEPARATOR ) {
			$this->markTestSkipped( 'chmod permission bits are not enforced on this platform.' );
		}

		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );
		chmod( $this->target_path(), 0640 );
		clearstatcache( true, $this->target_path() );
		$this->assertSame( 0640, fileperms( $this->target_path() ) & 0777 );

		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
		$result  = $manager->sync( $this->block() );

		$this->assertSame( 'ok', $result['status'] );
		clearstatcache( true, $this->target_path() );
		$this->assertSame( 0640, fileperms( $this->target_path() ) & 0777 );
	}

	public function test_crlf_htaccess_is_preserved_and_section_uses_crlf() {
		$original = "# header\r\nOptions -Indexes\r\n";
		file_put_contents( $this->target_path(), $original );

		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
		$block   = $this->block();
		$result  = $manager->sync( $block );

		$this->assertSame( 'ok', $result['status'] );
		$content = file_get_contents( $this->target_path() );
		$this->assertStringStartsWith( $original, $content );
		$this->assertStringContainsString( "# BEGIN AOUWAL IP BLOCKER\r\n<RequireAll>\r\n", $content );
		$this->assertSame( substr_count( $content, "\n" ), substr_count( $content, "\r\n" ) );
		$this->assertSame( $original, file_get_contents( $this->backups . DIRECTORY_SEPARATOR . $result['backup'] ) );
	}

	public function test_restore_backup_round_trip_creates_safety_backup() {
		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );

		$manager  = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
		$added    = $manager->sync( $this->block() );
		$modified = file_get_contents( $this->target_path() );

		$restored = $manager->restore_backup( $added['backup'] );

		$this->assertSame( 'ok', $restored['status'] );
		$this->assertTrue( $restored['changed'] );
		$this->assertFalse( $restored['rolled_back'] );
		$this->assertSame( $added['backup'], $restored['restored_from'] );
		$this->assertNotSame( '', $restored['backup'] );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );

		$list = $manager->list_backups();
		$this->assertCount( 2, $list );
		$this->assertSame( $restored['backup'], $list[0]['file'] );
		$this->assertTrue( $list[0]['verified'] );
		$this->assertSame( $modified, file_get_contents( $this->backups . DIRECTORY_SEPARATOR . $list[0]['file'] ) );

		$again = $manager->restore_backup( $added['backup'] );
		$this->assertSame( 'ok', $again['status'] );
		$this->assertFalse( $again['changed'] );
		$this->assertSame( '', $again['backup'] );
		$this->assertCount( 2, $manager->list_backups() );
	}

	public function test_restore_backup_refuses_invalid_names_and_path_traversal() {
		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );

		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
		$invalid = array(
			'',
			'../htaccess-1798388780927911-d4dba4.bak',
			'subdir/htaccess-1798388780927911-d4dba4.bak',
			'evil.bak',
			'htaccess-123.bak',
			null,
			array(),
		);

		foreach ( $invalid as $name ) {
			$result = $manager->restore_backup( $name );
			$this->assertSame( 'refused', $result['status'] );
			$this->assertNotSame( '', $result['error'] );
			$this->assertFalse( $result['changed'] );
			$this->assertSame( $original, file_get_contents( $this->target_path() ) );
		}

		$this->assertCount( 0, $manager->list_backups() );
	}

	public function test_restore_backup_refuses_tampered_or_missing_backup() {
		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );

		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
		$added   = $manager->sync( $this->block() );
		$current = file_get_contents( $this->target_path() );
		$path    = $this->backups . DIRECTORY_SEPARATOR . $added['backup'];

		file_put_contents( $path, 'tampered' );

		$result = $manager->restore_backup( $added['backup'] );

		$this->assertSame( 'refused', $result['status'] );
		$this->assertStringContainsString( 'integrity', $result['error'] );
		$this->assertFalse( $result['changed'] );
		$this->assertSame( $current, file_get_contents( $this->target_path() ) );
		$this->assertFileExists( $path );
		$this->assertSame( 'tampered', file_get_contents( $path ) );

		$missing = $manager->restore_backup( 'htaccess-000000000000000-abcdef.bak' );
		$this->assertSame( 'refused', $missing['status'] );
		$this->assertFalse( $missing['changed'] );
		$this->assertSame( $current, file_get_contents( $this->target_path() ) );
	}

	public function test_restore_backup_removes_target_when_backup_recorded_as_absent() {
		$manager = new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, 5 );
		$added   = $manager->sync( $this->block() );
		$current = file_get_contents( $this->target_path() );

		$this->assertFileExists( $this->target_path() );

		$result = $manager->restore_backup( $added['backup'] );

		$this->assertSame( 'ok', $result['status'] );
		$this->assertTrue( $result['changed'] );
		$this->assertFileDoesNotExist( $this->target_path() );

		$list = $manager->list_backups();
		$this->assertCount( 2, $list );
		$this->assertTrue( $list[0]['verified'] );
		$this->assertTrue( $list[0]['existed'] );
		$this->assertSame( $current, file_get_contents( $this->backups . DIRECTORY_SEPARATOR . $list[0]['file'] ) );
	}

	public function test_restore_backup_replace_failure_leaves_target_unchanged() {
		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );

		$manager = new Aouwal_Test_Htaccess_Manager( $this->root, $this->backups, 5 );
		$added   = $manager->sync( $this->block() );
		$current = file_get_contents( $this->target_path() );

		$manager->fail_replace_call_numbers = array( 6 );

		$result = $manager->restore_backup( $added['backup'] );

		$this->assertSame( 'failed', $result['status'] );
		$this->assertFalse( $result['changed'] );
		$this->assertFalse( $result['rolled_back'] );
		$this->assertStringContainsString( 'could not be replaced', $result['error'] );
		$this->assertSame( $current, file_get_contents( $this->target_path() ) );

		$list = $manager->list_backups();
		$this->assertCount( 2, $list );
		$this->assertSame( $result['backup'], $list[0]['file'] );
		$this->assertTrue( $list[0]['verified'] );
		$this->assertSame( $current, file_get_contents( $this->backups . DIRECTORY_SEPARATOR . $list[0]['file'] ) );
	}

	public function test_restore_backup_readback_failure_rolls_back_from_safety_backup() {
		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );

		$manager = new Aouwal_Test_Htaccess_Manager( $this->root, $this->backups, 5 );
		$added   = $manager->sync( $this->block() );
		$current = file_get_contents( $this->target_path() );

		$manager->corrupt_replace_call_numbers = array( 6 );

		$result = $manager->restore_backup( $added['backup'] );

		$this->assertSame( 'failed', $result['status'] );
		$this->assertTrue( $result['rolled_back'] );
		$this->assertFalse( $result['changed'] );
		$this->assertStringContainsString( 'previous .htaccess state was restored', $result['error'] );
		$this->assertSame( $current, file_get_contents( $this->target_path() ) );

		$list = $manager->list_backups();
		$this->assertCount( 2, $list );
		$this->assertTrue( $list[0]['verified'] );
		$this->assertSame( $current, file_get_contents( $this->backups . DIRECTORY_SEPARATOR . $list[0]['file'] ) );
	}
}
