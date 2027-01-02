<?php

use PHPUnit\Framework\TestCase;

final class Aouwal_IP_Blocker_Server_Status_Test extends TestCase {

	private function candidate( $overrides = array() ) {
		return array_merge(
			array(
				'server'               => 'apache',
				'confidence'           => 'high',
				'source'               => 'SERVER_SOFTWARE',
				'raw_software'         => 'Apache/2.4.58',
				'status'               => 'candidate',
				'htaccess_path'        => '/var/www/private-root/.htaccess',
				'file_exists'          => true,
				'is_regular_file'      => true,
				'is_symlink'           => false,
				'file_readable'        => true,
				'file_writable'        => true,
				'management_candidate' => true,
				'enforcement_verified' => false,
				'reason'               => 'Candidate only. No file changes have been made.',
			),
			$overrides
		);
	}

	public function test_candidate_apache_distinguishes_all_states() {
		$status = Aouwal_IP_Blocker_Server_Status::build( $this->candidate() );
		$rows   = $status['rows'];

		$this->assertStringContainsString( 'Apache', $rows['server_detected']['value'] );
		$this->assertStringContainsString( 'High', $rows['server_detected']['value'] );
		$this->assertStringContainsString( 'SERVER_SOFTWARE', $rows['server_detected']['value'] );
		$this->assertStringStartsWith( 'Yes', $rows['integration_supported']['value'] );
		$this->assertStringContainsString( 'not verified', $rows['integration_supported']['value'] );
		$this->assertSame( 'Yes', $rows['file_exists']['value'] );
		$this->assertSame( 'Yes', $rows['file_readable']['value'] );
		$this->assertSame( 'Yes', $rows['file_writable']['value'] );
		$this->assertStringStartsWith( 'No', $rows['configuration_written']['value'] );
		$this->assertStringStartsWith( 'No', $rows['enforcement_verified']['value'] );
	}

	public function test_candidate_without_existing_file_reports_root_directory_checks() {
		$status = Aouwal_IP_Blocker_Server_Status::build(
			$this->candidate(
				array(
					'file_exists'     => false,
					'is_regular_file' => false,
					'file_readable'   => true,
					'file_writable'   => false,
				)
			)
		);
		$rows   = $status['rows'];

		$this->assertSame( 'No', $rows['file_exists']['value'] );
		$this->assertSame( 'WordPress root directory readable', $rows['file_readable']['label'] );
		$this->assertSame( 'Yes', $rows['file_readable']['value'] );
		$this->assertSame( 'WordPress root directory writable', $rows['file_writable']['label'] );
		$this->assertSame( 'No', $rows['file_writable']['value'] );
		$this->assertStringStartsWith( 'No', $rows['configuration_written']['value'] );
		$this->assertStringStartsWith( 'No', $rows['enforcement_verified']['value'] );
	}

	public function test_nginx_is_reported_as_unsupported_and_not_checked() {
		$status = Aouwal_IP_Blocker_Server_Status::build(
			array(
				'server'               => 'nginx',
				'confidence'           => 'high',
				'source'               => 'SERVER_SOFTWARE',
				'status'               => 'unsupported',
				'htaccess_path'        => '',
				'file_exists'          => false,
				'file_readable'        => false,
				'file_writable'        => false,
				'management_candidate' => false,
				'enforcement_verified' => false,
				'reason'               => 'Only Apache and LiteSpeed are considered.',
			)
		);
		$rows   = $status['rows'];

		$this->assertStringContainsString( 'Nginx', $rows['server_detected']['value'] );
		$this->assertStringStartsWith( 'No', $rows['integration_supported']['value'] );
		$this->assertStringContainsString( 'Not checked', $rows['file_exists']['value'] );
		$this->assertSame( 'Not checked', $rows['file_readable']['value'] );
		$this->assertSame( 'Not checked', $rows['file_writable']['value'] );
		$this->assertStringStartsWith( 'No', $rows['configuration_written']['value'] );
		$this->assertStringStartsWith( 'No', $rows['enforcement_verified']['value'] );
	}

	public function test_unknown_server_without_server_software_is_reported_safely() {
		$status = Aouwal_IP_Blocker_Server_Status::build(
			array(
				'server'     => 'unknown',
				'confidence' => 'none',
				'source'     => 'unavailable',
				'status'     => 'unsupported',
				'reason'     => 'The server could not be detected.',
			)
		);
		$rows   = $status['rows'];

		$this->assertStringStartsWith( 'Unknown', $rows['server_detected']['value'] );
		$this->assertStringContainsString( 'None', $rows['server_detected']['value'] );
		$this->assertStringContainsString( 'Unavailable', $rows['server_detected']['value'] );
		$this->assertStringStartsWith( 'No', $rows['integration_supported']['value'] );
		$this->assertSame( 'The server could not be detected.', $status['reason'] );
	}

	public function test_unsafe_htaccess_status_is_not_supported() {
		$status = Aouwal_IP_Blocker_Server_Status::build(
			$this->candidate(
				array(
					'status'               => 'unsafe',
					'file_exists'          => false,
					'is_regular_file'      => false,
					'is_symlink'           => true,
					'file_readable'        => false,
					'file_writable'        => false,
					'management_candidate' => false,
				)
			)
		);
		$rows   = $status['rows'];

		$this->assertSame( 'No', $rows['file_exists']['value'] );
		$this->assertStringStartsWith( 'No', $rows['integration_supported']['value'] );
		$this->assertStringContainsString( 'safety checks', $rows['integration_supported']['value'] );
	}

	public function test_unsafe_htaccess_with_existing_file_keeps_file_status() {
		$status = Aouwal_IP_Blocker_Server_Status::build(
			$this->candidate(
				array(
					'status'               => 'unsafe',
					'file_exists'          => true,
					'is_symlink'           => true,
					'file_readable'        => false,
					'file_writable'        => false,
					'management_candidate' => false,
				)
			)
		);
		$rows   = $status['rows'];

		$this->assertSame( 'Yes', $rows['file_exists']['value'] );
		$this->assertSame( 'No', $rows['file_readable']['value'] );
		$this->assertSame( 'No', $rows['file_writable']['value'] );
		$this->assertStringStartsWith( 'No', $rows['integration_supported']['value'] );
	}

	public function test_unavailable_status_explains_missing_prerequisites() {
		$status = Aouwal_IP_Blocker_Server_Status::build(
			$this->candidate(
				array(
					'status'               => 'unavailable',
					'file_readable'        => false,
					'file_writable'        => false,
					'management_candidate' => false,
				)
			)
		);
		$rows   = $status['rows'];

		$this->assertStringStartsWith( 'No', $rows['integration_supported']['value'] );
		$this->assertStringContainsString( 'prerequisites', $rows['integration_supported']['value'] );
		$this->assertSame( 'No', $rows['file_readable']['value'] );
		$this->assertSame( 'No', $rows['file_writable']['value'] );
	}

	public function test_build_accepts_missing_or_malformed_input() {
		$inputs = array(
			null,
			'not-an-array',
			123,
			array(),
			array(
				'server'        => array( 'apache' ),
				'confidence'    => 99,
				'source'        => array(),
				'status'        => 123,
				'file_exists'   => 'yes',
				'reason'        => array( 'bad' ),
				'htaccess_path' => '/secret/path/.htaccess',
			),
		);

		foreach ( $inputs as $input ) {
			$status = Aouwal_IP_Blocker_Server_Status::build( $input );
			$rows   = $status['rows'];

			$this->assertArrayHasKey( 'server_detected', $rows );
			$this->assertArrayHasKey( 'integration_supported', $rows );
			$this->assertArrayHasKey( 'file_exists', $rows );
			$this->assertArrayHasKey( 'configuration_written', $rows );
			$this->assertArrayHasKey( 'enforcement_verified', $rows );
			$this->assertStringStartsWith( 'Unknown', $rows['server_detected']['value'] );
			$this->assertStringStartsWith( 'No', $rows['configuration_written']['value'] );
			$this->assertStringStartsWith( 'No', $rows['enforcement_verified']['value'] );
			$this->assertIsString( $status['reason'] );
			$this->assertStringNotContainsString( 'secret', $status['reason'] );
		}
	}

	public function test_render_outputs_escaped_rows_and_never_exposes_htaccess_path() {
		$secret_path = 'C:\\secret-root\\site\\.htaccess';
		$html        = Aouwal_IP_Blocker_Server_Status::render(
			$this->candidate(
				array(
					'htaccess_path' => $secret_path,
					'reason'        => '<script>alert("x")</script>',
					'raw_software'  => '<b>Apache</b>',
				)
			)
		);

		$this->assertStringNotContainsString( $secret_path, $html );
		$this->assertStringNotContainsString( 'secret-root', $html );
		$this->assertStringNotContainsString( '<script>', $html );
		$this->assertStringContainsString( '&lt;script&gt;', $html );
		$this->assertStringContainsString( 'PHP blocking remains the fallback', $html );
		$this->assertStringContainsString( 'Detected server', $html );
		$this->assertStringContainsString( 'Integration supported', $html );
		$this->assertStringContainsString( '.htaccess file exists', $html );
		$this->assertStringContainsString( 'Configuration written', $html );
		$this->assertStringContainsString( 'Enforcement verified', $html );
	}

	public function test_render_with_non_array_input_outputs_safe_defaults() {
		$html = Aouwal_IP_Blocker_Server_Status::render( null );

		$this->assertStringContainsString( 'Unknown', $html );
		$this->assertStringContainsString( 'Configuration written', $html );
		$this->assertStringContainsString( 'Enforcement verified', $html );
		$this->assertStringNotContainsString( '<script', $html );
	}

	public function test_build_with_disabled_state_reports_configuration_not_written() {
		$status = Aouwal_IP_Blocker_Server_Status::build( $this->candidate(), null );
		$rows   = $status['rows'];

		$this->assertStringContainsString( 'Disabled', $rows['integration_state']['value'] );
		$this->assertStringContainsString( 'disabled', $rows['configuration_written']['value'] );
		$this->assertStringStartsWith( 'No', $rows['configuration_written']['value'] );
		$this->assertSame( 'Never synchronized', $rows['last_sync_result']['value'] );
		$this->assertSame( 'Never', $rows['last_synced_at']['value'] );
		$this->assertSame( '0', $rows['synced_rule_count']['value'] );
		$this->assertSame( 'None', $rows['last_sync_error']['value'] );
		$this->assertStringStartsWith( 'No', $rows['enforcement_verified']['value'] );
	}

	public function test_build_with_enabled_synced_state_distinguishes_written_and_unverified() {
		$state = array(
			'enabled'         => true,
			'last_result'     => 'ok',
			'last_synced_at'  => 1700000000,
			'last_rule_count' => 3,
			'last_error'      => '',
		);
		$status = Aouwal_IP_Blocker_Server_Status::build( $this->candidate(), $state );
		$rows   = $status['rows'];

		$this->assertSame( 'Enabled (opt-in)', $rows['integration_state']['value'] );
		$this->assertStringStartsWith( 'Yes', $rows['configuration_written']['value'] );
		$this->assertStringContainsString( 'not verified', $rows['configuration_written']['value'] );
		$this->assertSame( 'Success', $rows['last_sync_result']['value'] );
		$this->assertStringContainsString( '2023-11-14', $rows['last_synced_at']['value'] );
		$this->assertStringContainsString( 'UTC', $rows['last_synced_at']['value'] );
		$this->assertSame( '3', $rows['synced_rule_count']['value'] );
		$this->assertStringStartsWith( 'No', $rows['enforcement_verified']['value'] );
	}

	public function test_build_when_enabled_with_no_rules_reports_section_removed() {
		$state = array(
			'enabled'         => true,
			'last_result'     => 'ok',
			'last_synced_at'  => 1700000000,
			'last_rule_count' => 0,
			'last_error'      => '',
		);
		$status = Aouwal_IP_Blocker_Server_Status::build( $this->candidate(), $state );
		$rows   = $status['rows'];

		$this->assertStringStartsWith( 'No', $rows['configuration_written']['value'] );
		$this->assertStringContainsString( 'removed', $rows['configuration_written']['value'] );
	}

	public function test_build_when_enabled_with_failed_sync_reports_and_escapes_error() {
		$state = array(
			'enabled'         => true,
			'last_result'     => 'failed',
			'last_synced_at'  => 1700000000,
			'last_rule_count' => 2,
			'last_error'      => '<b>Boom</b>',
		);
		$status = Aouwal_IP_Blocker_Server_Status::build( $this->candidate(), $state );
		$rows   = $status['rows'];
		$html   = Aouwal_IP_Blocker_Server_Status::render( $this->candidate(), $state );

		$this->assertStringStartsWith( 'No', $rows['configuration_written']['value'] );
		$this->assertSame( 'Failed', $rows['last_sync_result']['value'] );
		$this->assertSame( '<b>Boom</b>', $rows['last_sync_error']['value'] );
		$this->assertStringContainsString( '&lt;b&gt;Boom&lt;/b&gt;', $html );
		$this->assertStringNotContainsString( '<b>Boom</b>', $html );
	}

	public function test_nginx_guidance_lines_return_deny_directives_for_enabled_rules() {
		$settings = array(
			'enabled' => true,
			'rules'   => array(
				array( 'id' => '1', 'type' => 'single', 'value' => '192.0.2.10', 'enabled' => true ),
				array( 'id' => '2', 'type' => 'cidr', 'value' => '203.0.113.77/24', 'enabled' => true ),
				array( 'id' => '3', 'type' => 'single', 'value' => '198.51.100.7', 'enabled' => false ),
				array( 'id' => '4', 'type' => 'single', 'value' => "192.0.2.2\nallow all;", 'enabled' => true ),
				'not-an-array',
			),
		);

		$lines = Aouwal_IP_Blocker_Server_Status::nginx_guidance_lines( $settings );

		$this->assertSame(
			array(
				'# Aouwal IP Blocker manual Nginx rules',
				'deny 192.0.2.10;',
				'deny 203.0.113.0/24;',
			),
			$lines
		);
	}

	public function test_nginx_guidance_lines_are_empty_when_disabled_or_without_valid_rules() {
		$cases = array(
			null,
			'bad',
			array( 'enabled' => false, 'rules' => array( array( 'id' => '1', 'type' => 'single', 'value' => '192.0.2.10', 'enabled' => true ) ) ),
			array( 'enabled' => true, 'rules' => array() ),
			array( 'enabled' => true, 'rules' => array( array( 'id' => '1', 'type' => 'single', 'value' => 'not-an-ip', 'enabled' => true ) ) ),
			array( 'enabled' => true, 'rules' => array( array( 'id' => '1', 'type' => 'single', 'value' => '192.0.2.10', 'enabled' => false ) ) ),
		);

		foreach ( $cases as $settings ) {
			$this->assertSame( array(), Aouwal_IP_Blocker_Server_Status::nginx_guidance_lines( $settings ) );
		}
	}

	public function test_build_handles_malformed_sync_state() {
		$status = Aouwal_IP_Blocker_Server_Status::build(
			$this->candidate(),
			array(
				'enabled'         => '1',
				'last_result'     => array( 'ok' ),
				'last_synced_at'  => 'not-a-number',
				'last_rule_count' => -5,
				'last_error'      => 123,
			)
		);
		$rows   = $status['rows'];

		$this->assertSame( 'Enabled (opt-in)', $rows['integration_state']['value'] );
		$this->assertSame( 'Never synchronized', $rows['last_sync_result']['value'] );
		$this->assertSame( 'Never', $rows['last_synced_at']['value'] );
		$this->assertSame( '0', $rows['synced_rule_count']['value'] );
		$this->assertSame( 'None', $rows['last_sync_error']['value'] );
		$this->assertSame( 'Never synchronized', Aouwal_IP_Blocker_Server_Status::build( $this->candidate(), 'bad' )['rows']['last_sync_result']['value'] );
	}
}
