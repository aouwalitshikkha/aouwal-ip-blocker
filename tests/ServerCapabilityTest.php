<?php

use PHPUnit\Framework\TestCase;

final class Aouwal_IP_Blocker_Server_Capability_Test extends TestCase {

	private $temporary_directories = array();

	protected function tearDown(): void {
		foreach ( $this->temporary_directories as $directory ) {
			$this->remove_directory( $directory );
		}
	}

	public function test_detects_apache() {
		$result = Aouwal_IP_Blocker_Server_Capability::detect_server( 'Apache/2.4.58 (Ubuntu)' );

		$this->assertSame( 'apache', $result['server'] );
		$this->assertSame( 'high', $result['confidence'] );
		$this->assertSame( 'SERVER_SOFTWARE', $result['source'] );
	}

	public function test_detects_litespeed_before_apache_compatibility() {
		$result = Aouwal_IP_Blocker_Server_Capability::detect_server( 'LiteSpeed' );

		$this->assertSame( 'litespeed', $result['server'] );
	}

	public function test_detects_openlitespeed() {
		$result = Aouwal_IP_Blocker_Server_Capability::detect_server( 'OpenLiteSpeed' );

		$this->assertSame( 'litespeed', $result['server'] );
	}

	public function test_detects_nginx() {
		$result = Aouwal_IP_Blocker_Server_Capability::detect_server( 'nginx/1.24.0' );

		$this->assertSame( 'nginx', $result['server'] );
	}

	public function test_unknown_server_does_not_offer_htaccess_management() {
		$result = Aouwal_IP_Blocker_Server_Capability::inspect( 'Caddy', $this->make_directory() );

		$this->assertSame( 'unknown', $result['server'] );
		$this->assertSame( 'unsupported', $result['status'] );
		$this->assertFalse( $result['management_candidate'] );
		$this->assertFalse( $result['enforcement_verified'] );
	}

	public function test_nginx_does_not_offer_htaccess_management() {
		$result = Aouwal_IP_Blocker_Server_Capability::inspect( 'nginx/1.24.0', $this->make_directory() );

		$this->assertSame( 'nginx', $result['server'] );
		$this->assertSame( 'unsupported', $result['status'] );
		$this->assertFalse( $result['management_candidate'] );
	}

	public function test_apache_with_writable_root_is_only_a_candidate_and_does_not_create_file() {
		$root   = $this->make_directory();
		$result = Aouwal_IP_Blocker_Server_Capability::inspect( 'Apache/2.4.58', $root );

		$this->assertSame( 'candidate', $result['status'] );
		$this->assertTrue( $result['management_candidate'] );
		$this->assertFalse( $result['file_exists'] );
		$this->assertFalse( $result['enforcement_verified'] );
		$this->assertFileDoesNotExist( $root . DIRECTORY_SEPARATOR . '.htaccess' );
	}

	public function test_existing_regular_htaccess_is_inspected_without_modification() {
		$root = $this->make_directory();
		$path = $root . DIRECTORY_SEPARATOR . '.htaccess';
		$body = "# existing rules\nRequire all granted\n";
		file_put_contents( $path, $body );

		$result = Aouwal_IP_Blocker_Server_Capability::inspect( 'Apache/2.4.58', $root );

		$this->assertSame( 'candidate', $result['status'] );
		$this->assertTrue( $result['file_exists'] );
		$this->assertTrue( $result['is_regular_file'] );
		$this->assertSame( $body, file_get_contents( $path ) );
	}

	public function test_symlink_htaccess_is_rejected() {
		$root = $this->make_directory();
		$target = $root . DIRECTORY_SEPARATOR . 'real-config.txt';
		$path = $root . DIRECTORY_SEPARATOR . '.htaccess';
		file_put_contents( $target, 'keep me' );

		if ( ! function_exists( 'symlink' ) || ! @symlink( $target, $path ) ) {
			$this->markTestSkipped( 'Symbolic links are not available in this environment.' );
		}

		$result = Aouwal_IP_Blocker_Server_Capability::inspect( 'Apache/2.4.58', $root );

		$this->assertSame( 'unsafe', $result['status'] );
		$this->assertTrue( $result['is_symlink'] );
		$this->assertFalse( $result['management_candidate'] );
		$this->assertSame( 'keep me', file_get_contents( $target ) );
	}

	public function test_server_software_from_server_is_unslashed_and_sanitized() {
		$had_original = array_key_exists( 'SERVER_SOFTWARE', $_SERVER );
		$original     = $had_original ? $_SERVER['SERVER_SOFTWARE'] : null;
		$_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4.58' . chr( 92 );

		try {
			$result = Aouwal_IP_Blocker_Server_Capability::detect_server();
		} finally {
			if ( $had_original ) {
				$_SERVER['SERVER_SOFTWARE'] = $original;
			} else {
				unset( $_SERVER['SERVER_SOFTWARE'] );
			}
		}

		$this->assertSame( 'apache', $result['server'] );
		$this->assertSame( 'Apache/2.4.58', $result['raw_software'] );
	}

	public function test_non_string_server_software_is_treated_as_unknown() {
		$result = Aouwal_IP_Blocker_Server_Capability::detect_server( array( 'Apache/2.4' ) );

		$this->assertSame( 'unknown', $result['server'] );
		$this->assertSame( 'none', $result['confidence'] );
	}

	private function make_directory() {
		$directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'aouwal-ip-blocker-' . uniqid( '', true );
		mkdir( $directory, 0700 );
		$this->temporary_directories[] = $directory;

		return $directory;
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
				unlink( $path );
			}
		}

		rmdir( $directory );
	}
}
