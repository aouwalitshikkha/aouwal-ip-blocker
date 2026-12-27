<?php

use PHPUnit\Framework\TestCase;

final class Aouwal_IP_Blocker_CIDR_Matcher_Test extends TestCase {

	public function test_ipv4_address_matches_network() {
		$this->assertTrue( Aouwal_IP_Blocker_CIDR_Matcher::matches( '192.0.2.25', '192.0.2.0/24' ) );
	}

	public function test_ipv4_address_outside_network_does_not_match() {
		$this->assertFalse( Aouwal_IP_Blocker_CIDR_Matcher::matches( '192.0.3.25', '192.0.2.0/24' ) );
	}

	public function test_ipv4_boundary_addresses_match() {
		$this->assertTrue( Aouwal_IP_Blocker_CIDR_Matcher::matches( '192.0.2.0', '192.0.2.0/24' ) );
		$this->assertTrue( Aouwal_IP_Blocker_CIDR_Matcher::matches( '192.0.2.255', '192.0.2.0/24' ) );
	}

	public function test_ipv4_zero_prefix_matches_all_ipv4_addresses() {
		$this->assertTrue( Aouwal_IP_Blocker_CIDR_Matcher::matches( '203.0.113.10', '0.0.0.0/0' ) );
	}

	public function test_ipv4_full_prefix_matches_only_one_address() {
		$this->assertTrue( Aouwal_IP_Blocker_CIDR_Matcher::matches( '192.0.2.10', '192.0.2.10/32' ) );
		$this->assertFalse( Aouwal_IP_Blocker_CIDR_Matcher::matches( '192.0.2.11', '192.0.2.10/32' ) );
	}

	public function test_ipv6_network_matching() {
		$this->assertTrue( Aouwal_IP_Blocker_CIDR_Matcher::matches( '2001:db8:abcd::1', '2001:db8::/32' ) );
		$this->assertFalse( Aouwal_IP_Blocker_CIDR_Matcher::matches( '2001:db9::1', '2001:db8::/32' ) );
	}

	public function test_ipv6_full_prefix_matches_one_address() {
		$this->assertTrue( Aouwal_IP_Blocker_CIDR_Matcher::matches( '2001:db8::1', '2001:db8::1/128' ) );
		$this->assertFalse( Aouwal_IP_Blocker_CIDR_Matcher::matches( '2001:db8::2', '2001:db8::1/128' ) );
	}

	public function test_different_address_families_never_match() {
		$this->assertFalse( Aouwal_IP_Blocker_CIDR_Matcher::matches( '192.0.2.10', '2001:db8::/32' ) );
		$this->assertFalse( Aouwal_IP_Blocker_CIDR_Matcher::matches( '2001:db8::1', '192.0.2.0/24' ) );
	}

	public function test_invalid_inputs_never_match() {
		$this->assertFalse( Aouwal_IP_Blocker_CIDR_Matcher::matches( 'not-an-ip', '192.0.2.0/24' ) );
		$this->assertFalse( Aouwal_IP_Blocker_CIDR_Matcher::matches( '192.0.2.10', '192.0.2.0/99' ) );
	}
}
