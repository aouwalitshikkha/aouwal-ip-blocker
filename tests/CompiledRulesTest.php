<?php

use PHPUnit\Framework\TestCase;

final class Aouwal_IP_Blocker_Compiled_Rules_Test extends TestCase {

	private function rule( $type, $value, $enabled = true ) {
		return array(
			'id'      => 'rule-' . md5( $type . '|' . $value . '|' . ( $enabled ? '1' : '0' ) ),
			'type'    => $type,
			'value'   => $value,
			'enabled' => $enabled,
		);
	}

	private function baseline_matches( $client_ip, $rules ) {
		if ( ! is_array( $rules ) ) {
			return false;
		}

		foreach ( $rules as $rule ) {
			if ( ! is_array( $rule ) || empty( $rule['enabled'] ) || empty( $rule['type'] ) || empty( $rule['value'] ) ) {
				continue;
			}

			if ( ! is_string( $rule['type'] ) || ! is_string( $rule['value'] ) ) {
				continue;
			}

			if ( 'single' === $rule['type'] ) {
				$rule_ip = Aouwal_IP_Blocker_IP_Validator::normalize_ip( $rule['value'] );
				if ( false !== $rule_ip && hash_equals( $rule_ip, $client_ip ) ) {
					return true;
				}
			} elseif ( 'cidr' === $rule['type'] && Aouwal_IP_Blocker_CIDR_Matcher::matches( $client_ip, $rule['value'] ) ) {
				return true;
			}
		}

		return false;
	}

	public function test_compiled_matching_equals_baseline_for_ipv4_and_ipv6_cases() {
		$rules = array(
			$this->rule( 'single', '192.0.2.10' ),
			$this->rule( 'single', '2001:db8::1' ),
			$this->rule( 'cidr', '203.0.113.0/24' ),
			$this->rule( 'cidr', '198.51.100.77/24' ),
			$this->rule( 'cidr', '2001:db8:abcd::/48' ),
			$this->rule( 'cidr', '0.0.0.0/0' ),
			$this->rule( 'cidr', '::/0' ),
			$this->rule( 'single', '192.0.2.99', false ),
			$this->rule( 'cidr', '192.0.2.0/24', false ),
			array( 'id' => 'bad', 'type' => 'single', 'value' => 'not-an-ip', 'enabled' => true ),
			'not-an-array',
		);

		$candidates = array(
			'192.0.2.10',
			'192.0.2.11',
			'203.0.113.0',
			'203.0.113.1',
			'203.0.113.255',
			'203.0.114.0',
			'198.51.100.1',
			'198.51.100.200',
			'198.51.101.1',
			'2001:db8::1',
			'2001:db8::2',
			'2001:db8:abcd::1',
			'2001:db8:abcd:ffff::1',
			'2001:db8:abce::1',
			'2001:db8:0:0:ffff::1',
			'2001:db9::1',
			'8.8.8.8',
			'::1',
		);

		foreach ( $candidates as $candidate ) {
			$this->assertSame(
				$this->baseline_matches( $candidate, $rules ),
				Aouwal_IP_Blocker_Compiled_Rules::matches( $candidate, $rules ),
				'Mismatch for ' . $candidate
			);
		}
	}

	public function test_prefix_edge_cases_and_family_separation() {
		$ipv4_exact   = array( $this->rule( 'cidr', '192.0.2.10/32' ) );
		$ipv6_exact   = array( $this->rule( 'cidr', '2001:db8::1/128' ) );
		$ipv4_zero    = array( $this->rule( 'cidr', '0.0.0.0/0' ) );
		$ipv6_zero    = array( $this->rule( 'cidr', '::/0' ) );

		$this->assertTrue( Aouwal_IP_Blocker_Compiled_Rules::matches( '192.0.2.10', $ipv4_exact ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( '192.0.2.11', $ipv4_exact ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( '2001:db8::1', $ipv4_exact ) );

		$this->assertTrue( Aouwal_IP_Blocker_Compiled_Rules::matches( '2001:db8::1', $ipv6_exact ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( '2001:db8::2', $ipv6_exact ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( '192.0.2.10', $ipv6_exact ) );

		$this->assertTrue( Aouwal_IP_Blocker_Compiled_Rules::matches( '8.8.8.8', $ipv4_zero ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( '2001:db8::1', $ipv4_zero ) );

		$this->assertTrue( Aouwal_IP_Blocker_Compiled_Rules::matches( '2001:db8::1', $ipv6_zero ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( '8.8.8.8', $ipv6_zero ) );
	}

	public function test_compile_skips_malformed_disabled_and_unknown_rule_types() {
		$rules = array(
			$this->rule( 'single', '192.0.2.10' ),
			$this->rule( 'single', '192.0.2.11', false ),
			$this->rule( 'cidr', '203.0.113.0/24' ),
			$this->rule( 'cidr', '203.0.113.0/99' ),
			$this->rule( 'other', '192.0.2.12' ),
			array( 'id' => 'no-value', 'type' => 'single', 'enabled' => true ),
			array( 'id' => 'array-value', 'type' => 'single', 'value' => array( '192.0.2.13' ), 'enabled' => true ),
			array( 'id' => 'int-type', 'type' => 42, 'value' => '192.0.2.14', 'enabled' => true ),
			null,
			'not-an-array',
		);

		$compiled = Aouwal_IP_Blocker_Compiled_Rules::compile( $rules );

		$this->assertCount( 2, $compiled );
		$this->assertTrue( Aouwal_IP_Blocker_Compiled_Rules::matches( '192.0.2.10', $rules ) );
		$this->assertTrue( Aouwal_IP_Blocker_Compiled_Rules::matches( '203.0.113.55', $rules ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( '192.0.2.11', $rules ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( '192.0.2.12', $rules ) );
	}

	public function test_invalid_inputs_return_false_without_warnings() {
		$compiled = Aouwal_IP_Blocker_Compiled_Rules::compile( array( $this->rule( 'single', '192.0.2.10' ) ) );

		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( 'not-an-ip', array( $this->rule( 'single', '192.0.2.10' ) ) ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( null, array() ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( '192.0.2.10', null ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( '192.0.2.10', 'bad' ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::pack_client_ip( array( '192.0.2.10' ) ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches_packed( null, $compiled ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches_packed( inet_pton( '192.0.2.10' ), 'bad' ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches_packed( inet_pton( '192.0.2.10' ), array( 'bad', array( 'type' => 'unknown' ) ) ) );
		$this->assertSame( array(), Aouwal_IP_Blocker_Compiled_Rules::compile( null ) );
		$this->assertSame( array(), Aouwal_IP_Blocker_Compiled_Rules::compile( 'bad' ) );
	}

	public function test_matches_last_rule_in_large_rule_set_and_misses() {
		$rules = array();

		for ( $i = 0; $i < 1000; $i++ ) {
			$rules[] = $this->rule( 'cidr', '198.18.' . (int) floor( $i / 256 ) . '.' . ( $i % 256 ) . '/32' );
		}

		$this->assertTrue( Aouwal_IP_Blocker_Compiled_Rules::matches( '198.18.3.231', $rules ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( '198.19.0.1', $rules ) );
		$this->assertFalse( Aouwal_IP_Blocker_Compiled_Rules::matches( '2001:db8::1', $rules ) );
	}

	public function test_compiled_allowlist_matching_matches_baseline() {
		$allowlist = array(
			$this->rule( 'single', '192.0.2.25' ),
			$this->rule( 'cidr', '2001:db8::/32' ),
			$this->rule( 'single', '192.0.2.26', false ),
		);

		$settings = array(
			'allowlist' => $allowlist,
			'rules'     => array(
				$this->rule( 'single', '192.0.2.25' ),
				$this->rule( 'cidr', '2001:db8::/32' ),
				$this->rule( 'single', '203.0.113.10' ),
			),
		);

		$this->assertTrue( Aouwal_IP_Blocker_Request_Handler::is_allowlisted( '192.0.2.25', $settings ) );
		$this->assertTrue( Aouwal_IP_Blocker_Request_Handler::is_allowlisted( '2001:db8:abcd::1', $settings ) );
		$this->assertFalse( Aouwal_IP_Blocker_Request_Handler::is_allowlisted( '192.0.2.26', $settings ) );
		$this->assertFalse( Aouwal_IP_Blocker_Request_Handler::is_allowlisted( '203.0.113.10', $settings ) );
		$this->assertFalse( Aouwal_IP_Blocker_Request_Handler::is_allowlisted( 'not-an-ip', $settings ) );
	}
}
