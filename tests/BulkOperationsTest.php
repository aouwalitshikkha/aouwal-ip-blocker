<?php

use PHPUnit\Framework\TestCase;

final class Aouwal_IP_Blocker_Bulk_Operations_Test extends TestCase {

	protected function setUp(): void {
		aouwal_test_reset_options();
	}

	protected function tearDown(): void {
		aouwal_test_reset_options();
	}

	public function test_bulk_add_toggle_delete_and_matching_at_scale() {
		$count = 200;

		for ( $i = 0; $i < $count; $i++ ) {
			$ip = '198.18.' . (int) floor( $i / 256 ) . '.' . ( $i % 256 );
			$this->assertTrue( Aouwal_IP_Blocker_Rules_Repository::add_rule( 'single', $ip ) );
		}

		$settings = Aouwal_IP_Blocker_Rules_Repository::get_settings();
		$this->assertCount( $count, $settings['rules'] );

		$duplicate = Aouwal_IP_Blocker_Rules_Repository::add_rule( 'single', '198.18.0.10' );
		$this->assertInstanceOf( WP_Error::class, $duplicate );
		$this->assertSame( 'duplicate_rule', $duplicate->get_error_code() );

		$ids = array_column( $settings['rules'], 'id' );

		for ( $i = 0; $i < 50; $i++ ) {
			$this->assertTrue( Aouwal_IP_Blocker_Rules_Repository::set_rule_enabled( $ids[ $i ], false ) );
		}

		$settings = Aouwal_IP_Blocker_Rules_Repository::get_settings();
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( '198.18.0.0', $settings['rules'] ) );
		$this->assertTrue( Aouwal_IP_Blocker_Compiled_Rules::matches( '198.18.0.50', $settings['rules'] ) );

		$enabled_count = 0;
		foreach ( $settings['rules'] as $rule ) {
			if ( ! empty( $rule['enabled'] ) ) {
				$enabled_count++;
			}
		}
		$this->assertSame( 150, $enabled_count );

		for ( $i = 0; $i < 50; $i++ ) {
			$this->assertTrue( Aouwal_IP_Blocker_Rules_Repository::delete_rule( $ids[ $i ] ) );
		}

		$settings = Aouwal_IP_Blocker_Rules_Repository::get_settings();
		$this->assertCount( 150, $settings['rules'] );
		$this->assertFalse( Aouwal_IP_Blocker_Rules_Repository::delete_rule( $ids[0] ) );
	}

	public function test_failed_write_during_bulk_sequence_preserves_existing_rules() {
		$this->assertTrue( Aouwal_IP_Blocker_Rules_Repository::add_rule( 'single', '192.0.2.10' ) );
		$this->assertTrue( Aouwal_IP_Blocker_Rules_Repository::add_rule( 'single', '192.0.2.11' ) );

		$GLOBALS['aouwal_test_fail_option_writes'] = true;

		$result = Aouwal_IP_Blocker_Rules_Repository::add_rule( 'single', '192.0.2.12' );
		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'save_failed', $result->get_error_code() );

		$toggle = Aouwal_IP_Blocker_Rules_Repository::set_global_enabled( false );
		$this->assertFalse( $toggle );

		$settings = Aouwal_IP_Blocker_Rules_Repository::get_settings();
		$this->assertCount( 2, $settings['rules'] );
		$this->assertTrue( $settings['enabled'] );
	}
}
