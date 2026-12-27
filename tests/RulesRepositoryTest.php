<?php

use PHPUnit\Framework\TestCase;

final class Aouwal_IP_Blocker_Rules_Repository_Test extends TestCase {

	protected function setUp(): void {
		aouwal_test_reset_options();
	}

	public function test_add_rule_persists_normalized_single_ip() {
		$result = Aouwal_IP_Blocker_Rules_Repository::add_rule( 'single', '192.0.2.25' );

		$this->assertTrue( $result );
		$settings = Aouwal_IP_Blocker_Rules_Repository::get_settings();
		$this->assertCount( 1, $settings['rules'] );
		$this->assertSame( '192.0.2.25', $settings['rules'][0]['value'] );
		$this->assertTrue( $settings['rules'][0]['enabled'] );
	}

	public function test_duplicate_rule_is_rejected() {
		Aouwal_IP_Blocker_Rules_Repository::add_rule( 'single', '192.0.2.25' );
		$result = Aouwal_IP_Blocker_Rules_Repository::add_rule( 'single', '192.0.2.25' );

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'duplicate_rule', $result->get_error_code() );
	}

	public function test_invalid_rule_is_rejected() {
		$result = Aouwal_IP_Blocker_Rules_Repository::add_rule( 'cidr', '192.0.2.1/99' );

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'invalid_address', $result->get_error_code() );
	}

	public function test_failed_option_write_is_reported() {
		$GLOBALS['aouwal_test_fail_option_writes'] = true;
		$result = Aouwal_IP_Blocker_Rules_Repository::add_rule( 'single', '192.0.2.25' );

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'save_failed', $result->get_error_code() );
	}

	public function test_malformed_stored_rules_are_ignored() {
		$GLOBALS['aouwal_test_options'][ Aouwal_IP_Blocker_Rules_Repository::OPTION_NAME ] = array(
			'enabled' => true,
			'rules'   => array(
				'not-an-array',
				array( 'id' => 'bad-type', 'type' => 'unknown', 'value' => '192.0.2.1', 'enabled' => true ),
				array( 'id' => 'bad-ip', 'type' => 'single', 'value' => 'not-an-ip', 'enabled' => true ),
				array( 'id' => 'good', 'type' => 'single', 'value' => '192.0.2.25', 'enabled' => true ),
			),
		);

		$settings = Aouwal_IP_Blocker_Rules_Repository::get_settings();

		$this->assertCount( 1, $settings['rules'] );
		$this->assertSame( 'good', $settings['rules'][0]['id'] );
	}

	public function test_delete_and_toggle_rule() {
		Aouwal_IP_Blocker_Rules_Repository::add_rule( 'single', '192.0.2.25' );
		$settings = Aouwal_IP_Blocker_Rules_Repository::get_settings();
		$rule_id = $settings['rules'][0]['id'];

		$this->assertTrue( Aouwal_IP_Blocker_Rules_Repository::set_rule_enabled( $rule_id, false ) );
		$this->assertFalse( Aouwal_IP_Blocker_Rules_Repository::get_settings()['rules'][0]['enabled'] );
		$this->assertTrue( Aouwal_IP_Blocker_Rules_Repository::delete_rule( $rule_id ) );
		$this->assertCount( 0, Aouwal_IP_Blocker_Rules_Repository::get_settings()['rules'] );
	}
	public function test_failed_rule_toggle_is_reported() {
		Aouwal_IP_Blocker_Rules_Repository::add_rule( 'single', '192.0.2.25' );
		$rule_id = Aouwal_IP_Blocker_Rules_Repository::get_settings()['rules'][0]['id'];
		$GLOBALS['aouwal_test_fail_option_writes'] = true;

		$result = Aouwal_IP_Blocker_Rules_Repository::set_rule_enabled( $rule_id, false );

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'save_failed', $result->get_error_code() );
	}

	public function test_failed_rule_delete_is_reported() {
		Aouwal_IP_Blocker_Rules_Repository::add_rule( 'single', '192.0.2.25' );
		$rule_id = Aouwal_IP_Blocker_Rules_Repository::get_settings()['rules'][0]['id'];
		$GLOBALS['aouwal_test_fail_option_writes'] = true;

		$result = Aouwal_IP_Blocker_Rules_Repository::delete_rule( $rule_id );

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'save_failed', $result->get_error_code() );
	}

}
