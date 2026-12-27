<?php

use PHPUnit\Framework\TestCase;

final class Aouwal_IP_Blocker_Managed_Section_Test extends TestCase {

	private function block( $entries = array( '192.0.2.10', '203.0.113.0/24', '2001:db8::/32' ) ) {
		return Aouwal_IP_Blocker_Apache_Rules_Generator::generate(
			array(
				'enabled' => true,
				'rules'   => array_map(
					static function ( $entry ) {
						return array(
							'id'      => 'id-' . $entry,
							'type'    => false === strpos( $entry, '/' ) ? 'single' : 'cidr',
							'value'   => $entry,
							'enabled' => true,
						);
					},
					$entries
				),
			)
		);
	}

	public function test_analyze_reports_no_section_when_markers_absent() {
		$content  = "# existing rules\nRequire all granted\n";
		$analysis = Aouwal_IP_Blocker_Managed_Section::analyze( $content );

		$this->assertSame( 'ok', $analysis['status'] );
		$this->assertFalse( $analysis['has_section'] );
		$this->assertSame( $content, $analysis['before'] );
		$this->assertSame( '', $analysis['section'] );
		$this->assertSame( '', $analysis['after'] );
	}

	public function test_analyze_reports_before_section_after_and_suffix() {
		$block    = $this->block();
		$content  = "# header\n" . $block . "\n# footer\n";
		$analysis = Aouwal_IP_Blocker_Managed_Section::analyze( $content );

		$this->assertSame( 'ok', $analysis['status'] );
		$this->assertTrue( $analysis['has_section'] );
		$this->assertSame( "# header\n", $analysis['before'] );
		$this->assertSame( $block . "\n", $analysis['section'] );
		$this->assertSame( "# footer\n", $analysis['after'] );
		$this->assertSame( "\n", $analysis['suffix'] );
	}

	public function test_apply_adds_block_to_empty_content() {
		$block  = $this->block();
		$result = Aouwal_IP_Blocker_Managed_Section::apply( '', $block );

		$this->assertSame( 'ok', $result['status'] );
		$this->assertTrue( $result['changed'] );
		$this->assertSame( $block . "\n", $result['content'] );
		$this->assertTrue( Aouwal_IP_Blocker_Managed_Section::analyze( $result['content'] )['has_section'] );
	}

	public function test_apply_is_idempotent() {
		$block   = $this->block();
		$content = "# header\n" . $block . "\n# footer\n";

		$result = Aouwal_IP_Blocker_Managed_Section::apply( $content, $block );

		$this->assertSame( 'ok', $result['status'] );
		$this->assertFalse( $result['changed'] );
		$this->assertSame( $content, $result['content'] );
	}

	public function test_apply_preserves_unrelated_content_when_replacing_section() {
		$old_block = $this->block( array( '192.0.2.10' ) );
		$new_block = $this->block( array( '192.0.2.10', '2001:db8::/32' ) );
		$before    = "# header\nOptions -Indexes\n\n";
		$after     = "# footer\nRewriteEngine On\n";
		$content   = $before . $old_block . "\n" . $after;

		$result = Aouwal_IP_Blocker_Managed_Section::apply( $content, $new_block );

		$this->assertSame( 'ok', $result['status'] );
		$this->assertTrue( $result['changed'] );
		$this->assertSame( $before . $new_block . "\n" . $after, $result['content'] );
		$this->assertStringStartsWith( $before, $result['content'] );
		$this->assertStringEndsWith( $after, $result['content'] );

		$again = Aouwal_IP_Blocker_Managed_Section::apply( $result['content'], $new_block );
		$this->assertSame( 'ok', $again['status'] );
		$this->assertFalse( $again['changed'] );
		$this->assertSame( $result['content'], $again['content'] );
	}

	public function test_apply_appends_block_when_no_section_exists() {
		$existing = "# existing\nRequire all granted\n";
		$block    = $this->block();
		$result   = Aouwal_IP_Blocker_Managed_Section::apply( $existing, $block );

		$this->assertSame( 'ok', $result['status'] );
		$this->assertTrue( $result['changed'] );
		$this->assertSame( $existing . $block . "\n", $result['content'] );

		$removed = Aouwal_IP_Blocker_Managed_Section::apply( $result['content'], '' );
		$this->assertSame( 'ok', $removed['status'] );
		$this->assertTrue( $removed['changed'] );
		$this->assertSame( $existing, $removed['content'] );
	}

	public function test_apply_adds_separator_newline_when_content_lacks_trailing_newline() {
		$existing = '# existing';
		$block    = $this->block();
		$result   = Aouwal_IP_Blocker_Managed_Section::apply( $existing, $block );

		$this->assertSame( 'ok', $result['status'] );
		$this->assertTrue( $result['changed'] );
		$this->assertStringStartsWith( "# existing\n" . Aouwal_IP_Blocker_Managed_Section::BEGIN_MARKER . "\n", $result['content'] );
	}

	public function test_apply_uses_crlf_line_endings_for_crlf_content() {
		$existing = "# header\r\nRequire all granted\r\n";
		$block    = $this->block();
		$result   = Aouwal_IP_Blocker_Managed_Section::apply( $existing, $block );

		$this->assertSame( 'ok', $result['status'] );
		$this->assertStringContainsString( "# BEGIN AOUWAL IP BLOCKER\r\n<RequireAll>\r\n", $result['content'] );
		$this->assertSame( substr_count( $result['content'], "\n" ), substr_count( $result['content'], "\r\n" ) );

		$analysis = Aouwal_IP_Blocker_Managed_Section::analyze( $result['content'] );
		$this->assertSame( 'ok', $analysis['status'] );
		$this->assertSame( "\r\n", $analysis['suffix'] );
		$this->assertSame( $existing, $analysis['before'] );

		$again = Aouwal_IP_Blocker_Managed_Section::apply( $result['content'], $block );
		$this->assertSame( 'ok', $again['status'] );
		$this->assertFalse( $again['changed'] );

		$removed = Aouwal_IP_Blocker_Managed_Section::apply( $result['content'], '' );
		$this->assertSame( $existing, $removed['content'] );
	}

	public function test_apply_removes_only_managed_section() {
		$block   = $this->block();
		$content = "# keep\n" . $block . "\n# keep again\n";
		$result  = Aouwal_IP_Blocker_Managed_Section::apply( $content, '' );

		$this->assertSame( 'ok', $result['status'] );
		$this->assertTrue( $result['changed'] );
		$this->assertSame( "# keep\n# keep again\n", $result['content'] );

		$again = Aouwal_IP_Blocker_Managed_Section::apply( $result['content'], '' );
		$this->assertSame( 'ok', $again['status'] );
		$this->assertFalse( $again['changed'] );
		$this->assertSame( $result['content'], $again['content'] );
	}

	public function test_refuses_malformed_duplicate_missing_and_reversed_markers() {
		$block = $this->block();
		$cases = array(
			'duplicate begin'    => $block . "\n" . $block . "\n",
			'duplicate begin only' => "# BEGIN AOUWAL IP BLOCKER\n# BEGIN AOUWAL IP BLOCKER\n",
			'missing end'        => "# BEGIN AOUWAL IP BLOCKER\n<RequireAll>\n",
			'missing begin'      => "<RequireAll>\n# END AOUWAL IP BLOCKER\n",
			'only end'           => "# END AOUWAL IP BLOCKER\n",
			'reversed'           => "# END AOUWAL IP BLOCKER\n# BEGIN AOUWAL IP BLOCKER\n",
			'leading whitespace' => " # BEGIN AOUWAL IP BLOCKER\n" . $block . "\n",
			'trailing whitespace' => "# BEGIN AOUWAL IP BLOCKER \n<RequireAll>\n# END AOUWAL IP BLOCKER\n",
			'lowercase'          => "# begin aouwal ip blocker\n<RequireAll>\n# end aouwal ip blocker\n",
			'extra hash'         => "## BEGIN AOUWAL IP BLOCKER\n<RequireAll>\n## END AOUWAL IP BLOCKER\n",
			'trailing text'      => "# BEGIN AOUWAL IP BLOCKER v2\n<RequireAll>\n# END AOUWAL IP BLOCKER\n",
			'stray mention'      => "# Aouwal IP Blocker notes\n",
			'nested'             => "# BEGIN AOUWAL IP BLOCKER\n# BEGIN AOUWAL IP BLOCKER\n# END AOUWAL IP BLOCKER\n",
		);

		foreach ( $cases as $label => $content ) {
			$analysis = Aouwal_IP_Blocker_Managed_Section::analyze( $content );

			$this->assertSame( 'refused', $analysis['status'], $label );
			$this->assertNotSame( '', $analysis['error'], $label );

			$applied = Aouwal_IP_Blocker_Managed_Section::apply( $content, $block );
			$this->assertSame( 'refused', $applied['status'], $label );
			$this->assertFalse( $applied['changed'], $label );
			$this->assertSame( $content, $applied['content'], $label );

			$removed = Aouwal_IP_Blocker_Managed_Section::apply( $content, '' );
			$this->assertSame( 'refused', $removed['status'], $label );
			$this->assertSame( $content, $removed['content'], $label );
		}
	}

	public function test_refuses_invalid_managed_block() {
		$content = "# existing\n";
		$invalid_blocks = array(
			'raw directive'           => 'Require all denied',
			'no markers'              => "<RequireAll>\n    Require all granted\n    Require not ip 192.0.2.10\n</RequireAll>",
			'extra line'              => "# BEGIN AOUWAL IP BLOCKER\n<RequireAll>\n    Require all granted\n    Options +FollowSymLinks\n    Require not ip 192.0.2.10\n</RequireAll>\n# END AOUWAL IP BLOCKER",
			'missing end marker'      => "# BEGIN AOUWAL IP BLOCKER\n<RequireAll>\n    Require all granted\n    Require not ip 192.0.2.10\n</RequireAll>",
			'no rules'                => "# BEGIN AOUWAL IP BLOCKER\n<RequireAll>\n    Require all granted\n</RequireAll>\n# END AOUWAL IP BLOCKER",
			'invalid ip'              => "# BEGIN AOUWAL IP BLOCKER\n<RequireAll>\n    Require all granted\n    Require not ip 999.999.1.1\n</RequireAll>\n# END AOUWAL IP BLOCKER",
			'non canonical cidr'      => "# BEGIN AOUWAL IP BLOCKER\n<RequireAll>\n    Require all granted\n    Require not ip 203.0.113.5/24\n</RequireAll>\n# END AOUWAL IP BLOCKER",
			'trailing newline'        => $this->block() . "\n",
			'extra content after end' => $this->block() . "\n# trailing",
			'text before begin'       => "# leading\n" . $this->block(),
		);

		foreach ( $invalid_blocks as $label => $block ) {
			$result = Aouwal_IP_Blocker_Managed_Section::apply( $content, $block );

			$this->assertSame( 'refused', $result['status'], $label );
			$this->assertFalse( $result['changed'], $label );
			$this->assertSame( $content, $result['content'], $label );
		}
	}

	public function test_refuses_non_string_inputs() {
		$block = $this->block();

		$this->assertSame( 'refused', Aouwal_IP_Blocker_Managed_Section::analyze( null )['status'] );
		$this->assertSame( 'refused', Aouwal_IP_Blocker_Managed_Section::apply( null, $block )['status'] );
		$this->assertSame( 'refused', Aouwal_IP_Blocker_Managed_Section::apply( "# existing\n", null )['status'] );
		$this->assertSame( 'refused', Aouwal_IP_Blocker_Managed_Section::apply( "# existing\n", array() )['status'] );
	}

	public function test_apply_accepts_valid_block_with_various_canonical_entries() {
		$block = Aouwal_IP_Blocker_Apache_Rules_Generator::generate(
			array(
				'enabled' => true,
				'rules'   => array(
					array( 'id' => '1', 'type' => 'single', 'value' => '192.0.2.10', 'enabled' => true ),
					array( 'id' => '2', 'type' => 'single', 'value' => '2001:db8::1', 'enabled' => true ),
					array( 'id' => '3', 'type' => 'cidr', 'value' => '203.0.113.0/24', 'enabled' => true ),
					array( 'id' => '4', 'type' => 'cidr', 'value' => '2001:db8::/32', 'enabled' => true ),
				),
			)
		);
		$result = Aouwal_IP_Blocker_Managed_Section::apply( "# existing\n", $block );

		$this->assertSame( 'ok', $result['status'] );
		$this->assertTrue( $result['changed'] );
		$this->assertStringContainsString( '    Require not ip 192.0.2.10' . "\n", $result['content'] );
		$this->assertStringContainsString( '    Require not ip 2001:db8::1' . "\n", $result['content'] );
		$this->assertStringContainsString( '    Require not ip 203.0.113.0/24' . "\n", $result['content'] );
		$this->assertStringContainsString( '    Require not ip 2001:db8::/32' . "\n", $result['content'] );
	}
}
