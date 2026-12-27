<?php

use PHPUnit\Framework\TestCase;

final class Aouwal_IP_Blocker_IP_Validator_Test extends TestCase {

	public function test_valid_ipv4_is_normalized() {
		$this->assertSame( '192.0.2.10', Aouwal_IP_Blocker_IP_Validator::normalize_ip( '192.0.2.10' ) );
	}

	public function test_valid_ipv6_is_normalized() {
		$this->assertSame( '2001:db8::1', Aouwal_IP_Blocker_IP_Validator::normalize_ip( '2001:0db8:0:0:0:0:0:1' ) );
	}

	public function test_invalid_ip_is_rejected() {
		$this->assertFalse( Aouwal_IP_Blocker_IP_Validator::normalize_ip( '192.0.2.999' ) );
		$this->assertFalse( Aouwal_IP_Blocker_IP_Validator::normalize_ip( 'not-an-ip' ) );
	}

	public function test_ipv4_cidr_is_canonicalized() {
		$this->assertSame( '192.0.2.0/24', Aouwal_IP_Blocker_IP_Validator::normalize_cidr( '192.0.2.123/24' ) );
	}

	public function test_ipv6_cidr_is_canonicalized() {
		$this->assertSame( '2001:db8::/32', Aouwal_IP_Blocker_IP_Validator::normalize_cidr( '2001:db8:abcd::1/32' ) );
	}

	public function test_zero_and_full_length_prefixes_are_valid() {
		$this->assertSame( '0.0.0.0/0', Aouwal_IP_Blocker_IP_Validator::normalize_cidr( '192.0.2.1/0' ) );
		$this->assertSame( '192.0.2.10/32', Aouwal_IP_Blocker_IP_Validator::normalize_cidr( '192.0.2.10/32' ) );
		$this->assertSame( '2001:db8::1/128', Aouwal_IP_Blocker_IP_Validator::normalize_cidr( '2001:db8::1/128' ) );
	}

	public function test_invalid_prefixes_are_rejected() {
		$this->assertFalse( Aouwal_IP_Blocker_IP_Validator::normalize_cidr( '192.0.2.1/33' ) );
		$this->assertFalse( Aouwal_IP_Blocker_IP_Validator::normalize_cidr( '2001:db8::1/129' ) );
		$this->assertFalse( Aouwal_IP_Blocker_IP_Validator::normalize_cidr( '192.0.2.1/024' ) );
		$this->assertFalse( Aouwal_IP_Blocker_IP_Validator::normalize_cidr( '192.0.2.1/abc' ) );
	}

	public function test_cidr_requires_exactly_one_slash() {
		$this->assertFalse( Aouwal_IP_Blocker_IP_Validator::normalize_cidr( '192.0.2.1' ) );
		$this->assertFalse( Aouwal_IP_Blocker_IP_Validator::normalize_cidr( '192.0.2.1/24/1' ) );
	}
}
