<?php

use PHPUnit\Framework\TestCase;

final class Aouwal_Allowlist_Test extends TestCase {

	protected function setUp(): void {
		aouwal_test_reset_options();
	}

	public function test_add_allowlist_rule_normalizes_ipv4_and_ipv6_cidr() {
		$this->assertTrue( Aouwal_IP_Blocker_Rules_Repository::add_allowlist_rule( 'single', '192.0.2.25' ) );
		$this->assertTrue( Aouwal_IP_Blocker_Rules_Repository::add_allowlist_rule( 'cidr', '2001:0db8:0000:0000::/32' ) );

		$settings = Aouwal_IP_Blocker_Rules_Repository::get_settings();
		$this->assertCount( 2, $settings['allowlist'] );
		$this->assertSame( '192.0.2.25', $settings['allowlist'][0]['value'] );
		$this->assertSame( '2001:db8::/32', $settings['allowlist'][1]['value'] );
		$this->assertTrue( $settings['allowlist'][0]['enabled'] );
	}

	public function test_duplicate_and_invalid_allowlist_entries_are_rejected() {
		Aouwal_IP_Blocker_Rules_Repository::add_allowlist_rule( 'single', '192.0.2.25' );
		$duplicate = Aouwal_IP_Blocker_Rules_Repository::add_allowlist_rule( 'single', '192.0.2.25' );
		$invalid = Aouwal_IP_Blocker_Rules_Repository::add_allowlist_rule( 'cidr', '192.0.2.1/99' );

		$this->assertInstanceOf( WP_Error::class, $duplicate );
		$this->assertSame( 'duplicate_rule', $duplicate->get_error_code() );
		$this->assertInstanceOf( WP_Error::class, $invalid );
		$this->assertSame( 'invalid_address', $invalid->get_error_code() );
	}

	public function test_allowlist_entries_can_be_disabled_and_deleted() {
		$this->assertTrue( Aouwal_IP_Blocker_Rules_Repository::add_allowlist_rule( 'single', '192.0.2.25' ) );
		$entry = Aouwal_IP_Blocker_Rules_Repository::get_settings()['allowlist'][0];

		$this->assertTrue( Aouwal_IP_Blocker_Rules_Repository::set_allowlist_rule_enabled( $entry['id'], false ) );
		$this->assertFalse( Aouwal_IP_Blocker_Rules_Repository::get_settings()['allowlist'][0]['enabled'] );
		$this->assertTrue( Aouwal_IP_Blocker_Rules_Repository::delete_allowlist_rule( $entry['id'] ) );
		$this->assertCount( 0, Aouwal_IP_Blocker_Rules_Repository::get_settings()['allowlist'] );
	}

	public function test_allowlist_write_failures_are_reported() {
		$GLOBALS['aouwal_test_fail_option_writes'] = true;
		$result = Aouwal_IP_Blocker_Rules_Repository::add_allowlist_rule( 'single', '192.0.2.25' );

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'save_failed', $result->get_error_code() );
	}

	public function test_malformed_stored_allowlist_entries_are_ignored() {
		$GLOBALS['aouwal_test_options'][ Aouwal_IP_Blocker_Rules_Repository::OPTION_NAME ] = array(
			'enabled' => true,
			'rules' => array(),
			'allowlist' => array(
				'not-an-array',
				array( 'id' => 'unknown', 'type' => 'other', 'value' => '192.0.2.1', 'enabled' => true ),
				array( 'id' => 'invalid', 'type' => 'single', 'value' => 'not-an-ip', 'enabled' => true ),
				array( 'id' => 'valid', 'type' => 'single', 'value' => '192.0.2.25', 'enabled' => true ),
			),
		);

		$settings = Aouwal_IP_Blocker_Rules_Repository::get_settings();
		$this->assertCount( 1, $settings['allowlist'] );
		$this->assertSame( 'valid', $settings['allowlist'][0]['id'] );
	}

	public function test_allowlist_match_takes_precedence_for_single_ipv4() {
		$settings = array(
			'allowlist' => array(
				array( 'id' => 'allowed', 'type' => 'single', 'value' => '192.0.2.25', 'enabled' => true ),
			),
		);

		$this->assertTrue( Aouwal_IP_Blocker_Request_Handler::is_allowlisted( '192.0.2.25', $settings ) );
	}

	public function test_allowlist_matches_ipv6_cidr() {
		$settings = array(
			'allowlist' => array(
				array( 'id' => 'allowed-network', 'type' => 'cidr', 'value' => '2001:db8::/32', 'enabled' => true ),
			),
		);

		$this->assertTrue( Aouwal_IP_Blocker_Request_Handler::is_allowlisted( '2001:db8:abcd::1', $settings ) );
	}

	public function test_disabled_or_nonmatching_allowlist_entry_does_not_allow_ip() {
		$settings = array(
			'allowlist' => array(
				array( 'id' => 'disabled', 'type' => 'single', 'value' => '192.0.2.25', 'enabled' => false ),
				array( 'id' => 'different', 'type' => 'cidr', 'value' => '198.51.100.0/24', 'enabled' => true ),
			),
		);

		$this->assertFalse( Aouwal_IP_Blocker_Request_Handler::is_allowlisted( '192.0.2.25', $settings ) );
		$this->assertFalse( Aouwal_IP_Blocker_Request_Handler::is_allowlisted( '203.0.113.10', $settings ) );
	}
}
