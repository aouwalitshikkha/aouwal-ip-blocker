<?php
/**
 * Managed .htaccess section markers and content replacer.
 *
 * Pure string operations only. This class never reads or writes files.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Managed .htaccess section markers and content replacer.
 */
final class Aouwal_IP_Blocker_Managed_Section {

	const BEGIN_MARKER = '# BEGIN AOUWAL IP BLOCKER';
	const END_MARKER   = '# END AOUWAL IP BLOCKER';

	/**
	 * Inspect content for the managed section and validate marker safety.
	 *
	 * Refuses duplicate, missing, reversed, and malformed markers.
	 *
	 * @param string $content Existing file content.
	 * @return array
	 */
	public static function analyze( $content ) {
		$result = array(
			'status'      => 'refused',
			'error'       => '',
			'has_section' => false,
			'before'      => '',
			'section'     => '',
			'after'       => '',
			'suffix'      => '',
		);

		if ( ! is_string( $content ) ) {
			$result['error'] = 'File content must be a string.';
			return $result;
		}

		$begins    = array();
		$ends      = array();
		$malformed = array();
		$line_no   = 0;
		$length    = strlen( $content );
		$offset    = 0;

		while ( $offset < $length ) {
			++$line_no;
			$line_length = strcspn( $content, "\r\n", $offset );
			$line_text   = substr( $content, $offset, $line_length );
			$line_end    = $offset + $line_length;
			$delim       = '';

			if ( $line_end < $length ) {
				if ( "\r" === $content[ $line_end ] && $line_end + 1 < $length && "\n" === $content[ $line_end + 1 ] ) {
					$delim = "\r\n";
				} else {
					$delim = $content[ $line_end ];
				}
			}

			$next = $line_end + strlen( $delim );

			if ( self::BEGIN_MARKER === $line_text ) {
				$begins[] = array(
					'start' => $offset,
					'after' => $next,
					'delim' => $delim,
					'line'  => $line_no,
				);
			} elseif ( self::END_MARKER === $line_text ) {
				$ends[] = array(
					'start' => $offset,
					'after' => $next,
					'delim' => $delim,
					'line'  => $line_no,
				);
			} elseif ( false !== stripos( $line_text, 'AOUWAL IP BLOCKER' ) ) {
				$malformed[] = $line_no;
			}

			$offset = $next;
		}

		if ( ! empty( $malformed ) ) {
			$result['error'] = sprintf( 'Malformed managed marker line found at line %d.', $malformed[0] );
			return $result;
		}

		if ( count( $begins ) > 1 || count( $ends ) > 1 ) {
			$result['error'] = 'Duplicate managed section markers found.';
			return $result;
		}

		if ( 0 === count( $begins ) && 0 === count( $ends ) ) {
			$result['status'] = 'ok';
			$result['before'] = $content;
			return $result;
		}

		if ( 1 !== count( $begins ) || 1 !== count( $ends ) ) {
			$result['error'] = 'Managed section markers are incomplete.';
			return $result;
		}

		$begin = $begins[0];
		$end   = $ends[0];

		if ( $end['start'] < $begin['start'] ) {
			$result['error'] = 'Managed section markers are reversed.';
			return $result;
		}

		$result['status']      = 'ok';
		$result['has_section'] = true;
		$result['before']      = substr( $content, 0, $begin['start'] );
		$result['section']     = substr( $content, $begin['start'], $end['after'] - $begin['start'] );
		$result['after']       = substr( $content, $end['after'] );
		$result['suffix']      = $end['delim'];

		return $result;
	}

	/**
	 * Apply a generated managed block to existing content.
	 *
	 * An empty block removes only the plugin-owned section. Content outside
	 * the managed section is preserved byte-for-byte.
	 *
	 * @param string $content Existing file content.
	 * @param string $block   Generated managed block (or empty string to remove).
	 * @return array
	 */
	public static function apply( $content, $block ) {
		$response = array(
			'status'  => 'refused',
			'error'   => '',
			'content' => is_string( $content ) ? $content : '',
			'changed' => false,
		);

		if ( ! is_string( $content ) ) {
			$response['error'] = 'File content must be a string.';
			return $response;
		}

		if ( ! is_string( $block ) ) {
			$response['error'] = 'Managed block must be a string.';
			return $response;
		}

		$block = self::canonicalize_newlines( $block );

		if ( '' !== $block && ! self::is_valid_block( $block ) ) {
			$response['error'] = 'Managed block is not valid.';
			return $response;
		}

		$analysis = self::analyze( $content );
		if ( 'ok' !== $analysis['status'] ) {
			$response['error'] = $analysis['error'];
			return $response;
		}

		if ( '' === $block ) {
			if ( ! $analysis['has_section'] ) {
				$response['status'] = 'ok';
				return $response;
			}

			$new_content = $analysis['before'] . $analysis['after'];
		} elseif ( $analysis['has_section'] ) {
			$newline     = self::detect_newline( $content, $analysis['suffix'] );
			$new_content = $analysis['before'] . str_replace( "\n", $newline, $block ) . $analysis['suffix'] . $analysis['after'];
		} else {
			$newline   = self::detect_newline( $content );
			$converted = str_replace( "\n", $newline, $block );

			if ( '' === $content ) {
				$new_content = $converted . $newline;
			} else {
				$prefix = $content;
				if ( "\n" !== substr( $prefix, -1 ) && "\r" !== substr( $prefix, -1 ) ) {
					$prefix .= $newline;
				}
				$new_content = $prefix . $converted . $newline;
			}
		}

		$response['status']  = 'ok';
		$response['content'] = $new_content;
		$response['changed'] = ( $new_content !== $content );

		return $response;
	}

	/**
	 * Convert CRLF and CR line endings to LF.
	 *
	 * @param string $value Input string.
	 * @return string
	 */
	private static function canonicalize_newlines( $value ) {
		return str_replace( array( "\r\n", "\r" ), "\n", $value );
	}

	/**
	 * Pick the line ending to use for the managed section.
	 *
	 * @param string $content        Existing content.
	 * @param string $section_suffix Existing managed section trailing line ending.
	 * @return string
	 */
	private static function detect_newline( $content, $section_suffix = '' ) {
		if ( "\r\n" === $section_suffix ) {
			return "\r\n";
		}

		if ( "\r" === $section_suffix ) {
			return "\r";
		}

		if ( '' !== $content && substr_count( $content, "\r\n" ) > 0 && substr_count( $content, "\n" ) === substr_count( $content, "\r\n" ) ) {
			return "\r\n";
		}

		return "\n";
	}

	/**
	 * Strictly validate a generated managed block.
	 *
	 * Only the exact generator syntax is accepted; raw directives or arbitrary
	 * configuration text are refused.
	 *
	 * @param string $block Block with LF line endings and no trailing newline.
	 * @return bool
	 */
	private static function is_valid_block( $block ) {
		if ( "\n" === substr( $block, -1 ) ) {
			return false;
		}

		$lines = explode( "\n", $block );
		$count = count( $lines );

		if ( $count < 6 ) {
			return false;
		}

		if ( self::BEGIN_MARKER !== $lines[0] || '<RequireAll>' !== $lines[1] || '    Require all granted' !== $lines[2] ) {
			return false;
		}

		if ( '</RequireAll>' !== $lines[ $count - 2 ] || self::END_MARKER !== $lines[ $count - 1 ] ) {
			return false;
		}

		for ( $i = 3; $i < $count - 2; $i++ ) {
			if ( 1 !== preg_match( '/^    Require not ip (\S+)$/', $lines[ $i ], $matches ) ) {
				return false;
			}

			$value = $matches[1];
			$valid = Aouwal_IP_Blocker_IP_Validator::normalize_ip( $value );
			if ( false === $valid ) {
				$valid = Aouwal_IP_Blocker_IP_Validator::normalize_cidr( $value );
			}

			if ( false === $valid || $valid !== $value ) {
				return false;
			}
		}

		return true;
	}
}
