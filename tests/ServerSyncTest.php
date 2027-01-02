<?php

use PHPUnit\Framework\TestCase;

final class Aouwal_IP_Blocker_Server_Sync_Test extends TestCase {

	private $base;
	private $root;
	private $backups;

	protected function setUp(): void {
		aouwal_test_reset_options();

		$this->base    = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'aouwal-server-sync-' . uniqid( '', true );
		$this->root    = $this->base . DIRECTORY_SEPARATOR . 'root';
		$this->backups = $this->base . DIRECTORY_SEPARATOR . 'backups';
		mkdir( $this->root, 0700, true );
	}

	protected function tearDown(): void {
		aouwal_test_reset_options();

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

	private function candidate( $overrides = array() ) {
		return array_merge(
			array(
				'server'               => 'apache',
				'confidence'           => 'high',
				'source'               => 'SERVER_SOFTWARE',
				'raw_software'         => 'Apache/2.4.58',
				'status'               => 'candidate',
				'htaccess_path'        => $this->root . DIRECTORY_SEPARATOR . '.htaccess',
				'file_exists'          => true,
				'is_regular_file'      => true,
				'is_symlink'           => false,
				'file_readable'        => true,
				'file_writable'        => true,
				'management_candidate' => true,
				'enforcement_verified' => false,
				'reason'               => 'Candidate only.',
			),
			$overrides
		);
	}

	private function settings( $enabled = true, $entries = array( '192.0.2.10' ) ) {
		$rules = array();

		foreach ( $entries as $index => $entry ) {
			$rules[] = array(
				'id'      => 'rule-' . $index,
				'type'    => false === strpos( $entry, '/' ) ? 'single' : 'cidr',
				'value'   => $entry,
				'enabled' => true,
			);
		}

		return array(
			'version' => '1.0.0-test',
			'enabled' => $enabled,
			'rules'   => $rules,
		);
	}

	private function manager( $retention = 5 ) {
		return new Aouwal_IP_Blocker_Htaccess_Manager( $this->root, $this->backups, $retention );
	}

	private function target_path() {
		return $this->root . DIRECTORY_SEPARATOR . '.htaccess';
	}

	public function test_defaults_and_state_normalization() {
		$state = Aouwal_IP_Blocker_Server_Sync::get_state();

		$this->assertFalse( $state['enabled'] );
		$this->assertSame( '', $state['last_result'] );
		$this->assertSame( 0, $state['last_attempt_at'] );
		$this->assertSame( 0, $state['last_synced_at'] );
		$this->assertSame( 0, $state['last_rule_count'] );
		$this->assertFalse( $state['enforcement_verified'] );

		Aouwal_IP_Blocker_Server_Sync::save_state(
			array(
				'enabled'              => '1',
				'last_result'          => 'ok',
				'last_synced_at'       => '123',
				'last_rule_count'      => '2',
				'enforcement_verified' => true,
			)
		);

		$saved = Aouwal_IP_Blocker_Server_Sync::get_state();

		$this->assertTrue( $saved['enabled'] );
		$this->assertTrue( Aouwal_IP_Blocker_Server_Sync::is_enabled() );
		$this->assertSame( 'ok', $saved['last_result'] );
		$this->assertSame( 123, $saved['last_synced_at'] );
		$this->assertSame( 2, $saved['last_rule_count'] );
		$this->assertFalse( $saved['enforcement_verified'] );
	}

	public function test_proxy_gate() {
		$open = Aouwal_IP_Blocker_Server_Sync::proxy_gate( array() );
		$this->assertTrue( $open['ok'] );
		$this->assertSame( '', $open['reason'] );

		$blocked = Aouwal_IP_Blocker_Server_Sync::proxy_gate( array( '192.0.2.10' ) );
		$this->assertFalse( $blocked['ok'] );
		$this->assertStringContainsString( 'proxy', strtolower( $blocked['reason'] ) );
	}

	public function test_can_manage_files_and_can_sync() {
		$nginx = Aouwal_IP_Blocker_Server_Sync::can_manage_files( $this->candidate( array( 'server' => 'nginx', 'status' => 'unsupported' ) ) );
		$this->assertFalse( $nginx['ok'] );
		$this->assertStringContainsString( 'Apache and LiteSpeed', $nginx['reason'] );

		$unknown = Aouwal_IP_Blocker_Server_Sync::can_manage_files( $this->candidate( array( 'server' => 'unknown', 'status' => 'unsupported' ) ) );
		$this->assertFalse( $unknown['ok'] );

		$unavailable = Aouwal_IP_Blocker_Server_Sync::can_manage_files( $this->candidate( array( 'status' => 'unavailable', 'reason' => 'Not writable.' ) ) );
		$this->assertFalse( $unavailable['ok'] );
		$this->assertSame( 'Not writable.', $unavailable['reason'] );

		$unsafe = Aouwal_IP_Blocker_Server_Sync::can_manage_files( $this->candidate( array( 'status' => 'unsafe', 'reason' => 'Symlink.' ) ) );
		$this->assertFalse( $unsafe['ok'] );

		$candidate = $this->candidate();
		$this->assertTrue( Aouwal_IP_Blocker_Server_Sync::can_manage_files( $candidate )['ok'] );
		$this->assertTrue( Aouwal_IP_Blocker_Server_Sync::can_sync( $candidate, array() )['ok'] );

		$proxy = Aouwal_IP_Blocker_Server_Sync::can_sync( $candidate, array( '192.0.2.10' ) );
		$this->assertFalse( $proxy['ok'] );
		$this->assertStringContainsString( 'proxy', strtolower( $proxy['reason'] ) );

		$this->assertFalse( Aouwal_IP_Blocker_Server_Sync::can_sync( null, array() )['ok'] );
	}

	public function test_sync_rules_disabled_does_not_touch_file() {
		$original = "# existing\n";
		file_put_contents( $this->target_path(), $original );

		$result = Aouwal_IP_Blocker_Server_Sync::sync_rules( $this->settings(), $this->candidate(), $this->manager(), array() );

		$this->assertSame( 'disabled', $result['status'] );
		$this->assertFalse( $result['changed'] );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );
		$this->assertSame( '', Aouwal_IP_Blocker_Server_Sync::get_state()['last_result'] );
	}

	public function test_sync_rules_writes_section_and_records_state() {
		$original = "# existing\n";
		file_put_contents( $this->target_path(), $original );
		Aouwal_IP_Blocker_Server_Sync::save_state( array( 'enabled' => true ) );

		$settings = $this->settings(
			true,
			array( '192.0.2.10', '203.0.113.0/24' )
		);

		$result = Aouwal_IP_Blocker_Server_Sync::sync_rules( $settings, $this->candidate(), $this->manager(), array() );

		$this->assertSame( 'ok', $result['status'] );
		$this->assertTrue( $result['changed'] );
		$this->assertNotSame( '', $result['backup'] );

		$content = file_get_contents( $this->target_path() );
		$this->assertStringStartsWith( $original, $content );
		$this->assertStringContainsString( '    Require not ip 192.0.2.10' . "\n", $content );
		$this->assertStringContainsString( '    Require not ip 203.0.113.0/24' . "\n", $content );

		$state = Aouwal_IP_Blocker_Server_Sync::get_state();
		$this->assertTrue( $state['enabled'] );
		$this->assertSame( 'ok', $state['last_result'] );
		$this->assertSame( 2, $state['last_rule_count'] );
		$this->assertSame( 'apache', $state['last_server'] );
		$this->assertSame( $result['backup'], $state['last_backup'] );
		$this->assertSame( '', $state['last_error'] );
		$this->assertGreaterThan( 0, $state['last_synced_at'] );
		$this->assertFalse( $state['enforcement_verified'] );
	}

	public function test_sync_rules_removes_section_when_no_enabled_rules() {
		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );
		Aouwal_IP_Blocker_Server_Sync::save_state( array( 'enabled' => true ) );
		$manager = $this->manager();

		$added   = Aouwal_IP_Blocker_Server_Sync::sync_rules( $this->settings( true, array( '192.0.2.10' ) ), $this->candidate(), $manager, array() );
		$removed = Aouwal_IP_Blocker_Server_Sync::sync_rules( $this->settings( true, array() ), $this->candidate(), $manager, array() );

		$this->assertSame( 'ok', $added['status'] );
		$this->assertSame( 'ok', $removed['status'] );
		$this->assertTrue( $removed['changed'] );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );
		$this->assertSame( 0, Aouwal_IP_Blocker_Server_Sync::get_state()['last_rule_count'] );
	}

	public function test_sync_rules_refuses_when_proxy_configured() {
		$original = "# existing\n";
		file_put_contents( $this->target_path(), $original );
		Aouwal_IP_Blocker_Server_Sync::save_state( array( 'enabled' => true ) );

		$result = Aouwal_IP_Blocker_Server_Sync::sync_rules( $this->settings(), $this->candidate(), $this->manager(), array( '192.0.2.10' ) );

		$this->assertSame( 'refused', $result['status'] );
		$this->assertFalse( $result['changed'] );
		$this->assertNotSame( '', $result['error'] );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );

		$state = Aouwal_IP_Blocker_Server_Sync::get_state();
		$this->assertSame( 'refused', $state['last_result'] );
		$this->assertNotSame( '', $state['last_error'] );
		$this->assertSame( 0, $state['last_synced_at'] );
	}

	public function test_sync_rules_refuses_for_unsupported_server() {
		$original = "# existing\n";
		file_put_contents( $this->target_path(), $original );
		Aouwal_IP_Blocker_Server_Sync::save_state( array( 'enabled' => true ) );

		$result = Aouwal_IP_Blocker_Server_Sync::sync_rules(
			$this->settings(),
			$this->candidate( array( 'server' => 'nginx', 'status' => 'unsupported' ) ),
			$this->manager(),
			array()
		);

		$this->assertSame( 'refused', $result['status'] );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );
		$this->assertStringContainsString( 'Apache and LiteSpeed', $result['error'] );
	}

	public function test_enable_refuses_when_preconditions_not_met() {
		$original = "# existing\n";
		file_put_contents( $this->target_path(), $original );

		$nginx = Aouwal_IP_Blocker_Server_Sync::enable(
			$this->manager(),
			$this->candidate( array( 'server' => 'nginx', 'status' => 'unsupported' ) ),
			array()
		);
		$this->assertFalse( $nginx['ok'] );
		$this->assertNotSame( '', $nginx['error'] );
		$this->assertFalse( Aouwal_IP_Blocker_Server_Sync::get_state()['enabled'] );

		$proxy = Aouwal_IP_Blocker_Server_Sync::enable( $this->manager(), $this->candidate(), array( '192.0.2.10' ) );
		$this->assertFalse( $proxy['ok'] );
		$this->assertStringContainsString( 'proxy', strtolower( $proxy['error'] ) );
		$this->assertFalse( Aouwal_IP_Blocker_Server_Sync::get_state()['enabled'] );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );
	}

	public function test_enable_and_disable_round_trip() {
		$original = "# existing\n";
		file_put_contents( $this->target_path(), $original );
		$GLOBALS['aouwal_test_options'][ Aouwal_IP_Blocker_Rules_Repository::OPTION_NAME ] = $this->settings( true, array( '192.0.2.10' ) );
		$manager = $this->manager();

		$enabled = Aouwal_IP_Blocker_Server_Sync::enable( $manager, $this->candidate(), array() );

		$this->assertTrue( $enabled['ok'] );
		$this->assertSame( '', $enabled['error'] );
		$this->assertSame( 'ok', $enabled['sync']['status'] );
		$this->assertTrue( Aouwal_IP_Blocker_Server_Sync::is_enabled() );
		$this->assertStringContainsString( 'Require not ip 192.0.2.10', file_get_contents( $this->target_path() ) );
		$this->assertSame( 1, Aouwal_IP_Blocker_Server_Sync::get_state()['last_rule_count'] );

		$disabled = Aouwal_IP_Blocker_Server_Sync::disable( $manager, $this->candidate() );

		$this->assertSame( 'ok', $disabled['status'] );
		$this->assertTrue( $disabled['changed'] );
		$this->assertFalse( Aouwal_IP_Blocker_Server_Sync::is_enabled() );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );

		$state = Aouwal_IP_Blocker_Server_Sync::get_state();
		$this->assertFalse( $state['enabled'] );
		$this->assertSame( 'ok', $state['last_result'] );
		$this->assertSame( 0, $state['last_rule_count'] );
	}

	public function test_disable_with_unavailable_capability_still_disables_without_touching_file() {
		$original = "# existing\n";
		file_put_contents( $this->target_path(), $original );
		Aouwal_IP_Blocker_Server_Sync::save_state( array( 'enabled' => true ) );

		$result = Aouwal_IP_Blocker_Server_Sync::disable(
			$this->manager(),
			$this->candidate( array( 'server' => 'nginx', 'status' => 'unsupported' ) )
		);

		$this->assertSame( 'refused', $result['status'] );
		$this->assertFalse( Aouwal_IP_Blocker_Server_Sync::is_enabled() );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );
		$this->assertNotSame( '', Aouwal_IP_Blocker_Server_Sync::get_state()['last_error'] );
	}

	public function test_rule_change_triggers_sync_and_failure_does_not_roll_back_rule() {
		Aouwal_IP_Blocker_Server_Sync::save_state( array( 'enabled' => true ) );
		$GLOBALS['aouwal_test_options'][ Aouwal_IP_Blocker_Rules_Repository::OPTION_NAME ] = $this->settings( true, array() );

		$added = Aouwal_IP_Blocker_Rules_Repository::add_rule( 'single', '192.0.2.25' );

		$this->assertTrue( $added );
		$this->assertCount( 1, Aouwal_IP_Blocker_Rules_Repository::get_settings()['rules'] );

		$state = Aouwal_IP_Blocker_Server_Sync::get_state();
		$this->assertSame( 'refused', $state['last_result'] );
		$this->assertNotSame( '', $state['last_error'] );
		$this->assertTrue( $state['enabled'] );
	}

	public function test_restore_backup_refuses_invalid_name_and_records_state() {
		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );

		$result = Aouwal_IP_Blocker_Server_Sync::restore_backup( '../evil.bak', $this->manager(), $this->candidate() );

		$this->assertSame( 'refused', $result['status'] );
		$this->assertNotSame( '', $result['error'] );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );
		$this->assertSame( 'refused', Aouwal_IP_Blocker_Server_Sync::get_state()['last_result'] );
	}

	public function test_restore_backup_wrapper_restores_verified_backup() {
		$original = "# keep\n";
		file_put_contents( $this->target_path(), $original );
		$manager = $this->manager();

		Aouwal_IP_Blocker_Server_Sync::save_state( array( 'enabled' => true ) );
		$added = Aouwal_IP_Blocker_Server_Sync::sync_rules( $this->settings( true, array( '192.0.2.10' ) ), $this->candidate(), $manager, array() );

		$this->assertSame( 'ok', $added['status'] );
		$this->assertStringContainsString( 'Require not ip 192.0.2.10', file_get_contents( $this->target_path() ) );

		$restored = Aouwal_IP_Blocker_Server_Sync::restore_backup( $added['backup'], $manager, $this->candidate() );

		$this->assertSame( 'ok', $restored['status'] );
		$this->assertTrue( $restored['changed'] );
		$this->assertSame( $added['backup'], $restored['restored_from'] );
		$this->assertSame( $original, file_get_contents( $this->target_path() ) );
		$this->assertSame( 'ok', Aouwal_IP_Blocker_Server_Sync::get_state()['last_result'] );
	}

	public function test_rule_change_with_integration_disabled_records_no_sync_attempt() {
		$GLOBALS['aouwal_test_options'][ Aouwal_IP_Blocker_Rules_Repository::OPTION_NAME ] = $this->settings( true, array() );

		$added = Aouwal_IP_Blocker_Rules_Repository::add_rule( 'single', '192.0.2.25' );

		$this->assertTrue( $added );
		$this->assertSame( '', Aouwal_IP_Blocker_Server_Sync::get_state()['last_result'] );
		$this->assertArrayNotHasKey( Aouwal_IP_Blocker_Server_Sync::OPTION_NAME, $GLOBALS['aouwal_test_options'] );
	}
}
