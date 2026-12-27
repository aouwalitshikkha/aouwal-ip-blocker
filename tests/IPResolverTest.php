<?php

use PHPUnit\Framework\TestCase;

final class Aouwal_IP_Blocker_IP_Resolver_Test extends TestCase {

	protected function tearDown(): void {
		unset( $_SERVER['REMOTE_ADDR'], $_SERVER['HTTP_CF_CONNECTING_IP'] );
	}

	public function test_uses_remote_addr_by_default() {
		$_SERVER['REMOTE_ADDR'] = '192.0.2.44';
		$_SERVER['HTTP_CF_CONNECTING_IP'] = '198.51.100.20';

		$this->assertSame( '192.0.2.44', Aouwal_IP_Blocker_IP_Resolver::get_client_ip() );
	}

	public function test_rejects_non_string_remote_addr() {
		$_SERVER['REMOTE_ADDR'] = array( '192.0.2.44' );

		$this->assertFalse( Aouwal_IP_Blocker_IP_Resolver::get_client_ip() );
	}

	public function test_rejects_invalid_remote_addr() {
		$_SERVER['REMOTE_ADDR'] = 'not-an-ip';

		$this->assertFalse( Aouwal_IP_Blocker_IP_Resolver::get_client_ip() );
	}

	public function test_does_not_use_cloudflare_header_without_trusted_proxy_configuration() {
		$_SERVER['REMOTE_ADDR'] = '192.0.2.44';
		$_SERVER['HTTP_CF_CONNECTING_IP'] = '198.51.100.20';

		$this->assertSame( '192.0.2.44', Aouwal_IP_Blocker_IP_Resolver::get_client_ip() );
	}
	public function test_ignores_non_string_cloudflare_header_from_trusted_proxy() {
		$_SERVER['REMOTE_ADDR'] = '192.0.2.10';
		$_SERVER['HTTP_CF_CONNECTING_IP'] = array( '198.51.100.20' );

		$this->assertSame( '192.0.2.10', Aouwal_IP_Blocker_IP_Resolver::get_client_ip() );
	}

	public function test_uses_cloudflare_header_from_trusted_proxy() {
		$_SERVER['REMOTE_ADDR'] = '192.0.2.10';
		$_SERVER['HTTP_CF_CONNECTING_IP'] = '198.51.100.20';

		$this->assertSame( '198.51.100.20', Aouwal_IP_Blocker_IP_Resolver::get_client_ip() );
	}

	public function test_uses_cloudflare_header_from_trusted_ipv6_proxy_cidr() {
		$_SERVER['REMOTE_ADDR'] = '2001:db8:ffff::5';
		$_SERVER['HTTP_CF_CONNECTING_IP'] = '2001:db8:abcd::10';

		$this->assertSame( '2001:db8:abcd::10', Aouwal_IP_Blocker_IP_Resolver::get_client_ip() );
	}

	public function test_ignores_invalid_cloudflare_header_from_trusted_proxy() {
		$_SERVER['REMOTE_ADDR'] = '192.0.2.10';
		$_SERVER['HTTP_CF_CONNECTING_IP'] = 'spoofed-value';

		$this->assertSame( '192.0.2.10', Aouwal_IP_Blocker_IP_Resolver::get_client_ip() );
	}

}
