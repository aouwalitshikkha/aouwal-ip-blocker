<?php

use PHPUnit\Framework\TestCase;

final class Aouwal_IP_Blocker_Apache_Rules_Generator_Test extends TestCase {

	private function rule( $type, $value, $enabled = true ) {
		return array(
			'id'      => 'rule-' . md5( $type . '|' . ( is_string( $value ) ? $value : 'non-string' ) ),
			'type'    => $type,
			'value'   => $value,
			'enabled' => $enabled,
		);
	}

	private function expected_block( $lines ) {
		return implode(
			"\n",
			array_merge(
				array(
					'# BEGIN AOUWAL IP BLOCKER',
					'<RequireAll>',
					'    Require all granted',
				),
				$lines,
				array(
					'</RequireAll>',
					'# END AOUWAL IP BLOCKER',
				)
			)
		);
	}

	public function test_generates_expected_block_for_mixed_rules() {
		$settings = array(
			'enabled' => true,
			'rules'   => array(
				$this->rule( 'single', '192.0.2.10' ),
				$this->rule( 'cidr', '203.0.113.0/24' ),
				$this->rule( 'cidr', '2001:db8::/32' ),
			),
		);

		$expected = $this->expected_block(
			array(
				'    Require not ip 192.0.2.10',
				'    Require not ip 203.0.113.0/24',
				'    Require not ip 2001:db8::/32',
			)
		);

		$this->assertSame( $expected, Aouwal_IP_Blocker_Apache_Rules_Generator::generate( $settings ) );
	}

	public function test_returns_empty_string_when_global_blocking_disabled() {
		$settings = array(
			'enabled' => false,
			'rules'   => array( $this->rule( 'single', '192.0.2.10' ) ),
		);

		$this->assertSame( '', Aouwal_IP_Blocker_Apache_Rules_Generator::generate( $settings ) );
	}

	public function test_returns_empty_string_with_no_enabled_rules() {
		$cases = array(
			array( 'enabled' => true, 'rules' => array() ),
			array( 'enabled' => true, 'rules' => array( $this->rule( 'single', '192.0.2.10', false ) ) ),
			array( 'enabled' => true, 'rules' => array( $this->rule( 'single', 'not-an-ip' ) ) ),
			array( 'enabled' => false, 'rules' => array() ),
			array( 'rules' => array( $this->rule( 'single', '192.0.2.10' ) ) ),
			array(),
			null,
			'not-an-array',
		);

		foreach ( $cases as $settings ) {
			$this->assertSame( '', Aouwal_IP_Blocker_Apache_Rules_Generator::generate( $settings ) );
		}
	}

	public function test_normalizes_ip_and_cidr_values() {
		$settings = array(
			'enabled' => true,
			'rules'   => array(
				$this->rule( 'single', '2001:0DB8:0000:0000:0000:0000:0000:0001' ),
				$this->rule( 'cidr', '203.0.113.77/24' ),
				$this->rule( 'cidr', '2001:DB8:0000:0000::/32' ),
			),
		);

		$output = Aouwal_IP_Blocker_Apache_Rules_Generator::generate( $settings );

		$this->assertStringContainsString( '    Require not ip 2001:db8::1' . "\n", $output );
		$this->assertStringContainsString( '    Require not ip 203.0.113.0/24' . "\n", $output );
		$this->assertStringContainsString( '    Require not ip 2001:db8::/32' . "\n", $output );
	}

	public function test_skips_malformed_rules_and_raw_directive_injection_attempts() {
		$settings = array(
			'enabled' => true,
			'rules'   => array(
				$this->rule( 'single', "192.0.2.1\nRequire all denied" ),
				$this->rule( 'single', '192.0.2.1; Require all denied' ),
				$this->rule( 'single', 'Require all denied' ),
				$this->rule( 'cidr', "203.0.113.0/24\n# END AOUWAL IP BLOCKER" ),
				$this->rule( 'other', '192.0.2.2' ),
				$this->rule( 'single', array( '192.0.2.3' ) ),
				array(
					'id'      => 'missing-value',
					'type'    => 'single',
					'enabled' => true,
				),
				'not-an-array',
				null,
				123,
				$this->rule( 'single', '192.0.2.4' ),
			),
		);

		$output = Aouwal_IP_Blocker_Apache_Rules_Generator::generate( $settings );

		$expected = $this->expected_block( array( '    Require not ip 192.0.2.4' ) );
		$this->assertSame( $expected, $output );
		$this->assertStringNotContainsString( 'Require all denied', $output );
		$this->assertStringNotContainsString( '192.0.2.1', $output );
		$this->assertStringNotContainsString( '192.0.2.2', $output );
		$this->assertStringNotContainsString( '203.0.113.0', $output );
	}

	public function test_deduplicates_rules_preserving_order() {
		$settings = array(
			'enabled' => true,
			'rules'   => array(
				$this->rule( 'single', '192.0.2.10' ),
				$this->rule( 'single', '192.0.2.10' ),
				$this->rule( 'cidr', '203.0.113.77/24' ),
				$this->rule( 'cidr', '203.0.113.0/24' ),
				$this->rule( 'single', '2001:db8::1' ),
				$this->rule( 'single', '2001:0db8::1' ),
			),
		);

		$entries = Aouwal_IP_Blocker_Apache_Rules_Generator::entries( $settings['rules'] );

		$this->assertSame(
			array( '192.0.2.10', '203.0.113.0/24', '2001:db8::1' ),
			$entries
		);
	}

	public function test_entries_returns_empty_array_for_non_array_input() {
		$this->assertSame( array(), Aouwal_IP_Blocker_Apache_Rules_Generator::entries( null ) );
		$this->assertSame( array(), Aouwal_IP_Blocker_Apache_Rules_Generator::entries( 'bad' ) );
	}

	public function test_supported_server_check() {
		$this->assertTrue( Aouwal_IP_Blocker_Apache_Rules_Generator::is_supported_server( 'apache' ) );
		$this->assertTrue( Aouwal_IP_Blocker_Apache_Rules_Generator::is_supported_server( 'litespeed' ) );
		$this->assertTrue( Aouwal_IP_Blocker_Apache_Rules_Generator::is_supported_server( 'Apache' ) );
		$this->assertFalse( Aouwal_IP_Blocker_Apache_Rules_Generator::is_supported_server( 'nginx' ) );
		$this->assertFalse( Aouwal_IP_Blocker_Apache_Rules_Generator::is_supported_server( 'unknown' ) );
		$this->assertFalse( Aouwal_IP_Blocker_Apache_Rules_Generator::is_supported_server( '' ) );
		$this->assertFalse( Aouwal_IP_Blocker_Apache_Rules_Generator::is_supported_server( null ) );
		$this->assertFalse( Aouwal_IP_Blocker_Apache_Rules_Generator::is_supported_server( array( 'apache' ) ) );
	}
}
