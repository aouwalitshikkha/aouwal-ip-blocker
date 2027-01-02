<?php
/**
 * Compiled IP rule matching for per-request evaluation.
 *
 * Compiles validated enabled rules into packed binary representations once per
 * request so matching does not repeat candidate or rule parsing per rule.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Compiled IP rule matching for per-request evaluation.
 */
final class Aouwal_IP_Blocker_Compiled_Rules {

	/**
	 * Cached binary prefix masks keyed by address length and prefix bits.
	 *
	 * @var array
	 */
	private static $mask_cache = array();

	/**
	 * Normalize and pack a client IP into binary form.
	 *
	 * @param mixed $client_ip Candidate IP address.
	 * @return string|false Packed binary address or false.
	 */
	public static function pack_client_ip( $client_ip ) {
		$normalized = Aouwal_IP_Blocker_IP_Validator::normalize_ip( $client_ip );

		if ( false === $normalized ) {
			return false;
		}

		$packed = inet_pton( $normalized );

		return false === $packed ? false : $packed;
	}

	/**
	 * Compile validated enabled rules into packed binary entries.
	 *
	 * Malformed, disabled, and unknown-type rules are skipped without warnings.
	 * Preserves the existing family separation and CIDR boundary semantics.
	 *
	 * @param mixed $rules           Stored rules array.
	 * @param bool  $assume_canonical Whether values were already validated and normalized by the repository.
	 * @return array Compiled entries.
	 */
	public static function compile( $rules, $assume_canonical = false ) {
		if ( ! is_array( $rules ) ) {
			return array();
		}

		$compiled = array();

		foreach ( $rules as $rule ) {
			if ( ! is_array( $rule ) || empty( $rule['enabled'] ) || empty( $rule['type'] ) || empty( $rule['value'] ) ) {
				continue;
			}

			if ( ! is_string( $rule['type'] ) || ! is_string( $rule['value'] ) ) {
				continue;
			}

			if ( 'single' === $rule['type'] ) {
				$normalized = $assume_canonical ? $rule['value'] : Aouwal_IP_Blocker_IP_Validator::normalize_ip( $rule['value'] );

				if ( false === $normalized ) {
					continue;
				}

				$packed = inet_pton( $normalized );

				if ( false === $packed ) {
					continue;
				}

				$compiled[] = array(
					'type'    => 'single',
					'address' => $packed,
				);
			} elseif ( 'cidr' === $rule['type'] ) {
				if ( $assume_canonical ) {
					$normalized = $rule['value'];
				} else {
					$normalized = Aouwal_IP_Blocker_IP_Validator::normalize_cidr( $rule['value'] );

					if ( false === $normalized ) {
						continue;
					}
				}

				if ( 1 !== substr_count( $normalized, '/' ) ) {
					continue;
				}

				list( $network_ip, $prefix_text ) = explode( '/', $normalized, 2 );

				if ( '' === $prefix_text || ! ctype_digit( $prefix_text ) ) {
					continue;
				}

				$network = inet_pton( $network_ip );

				if ( false === $network ) {
					continue;
				}

				$length = strlen( $network );
				$bits   = $length * 8;
				$prefix = (int) $prefix_text;

				if ( (string) $prefix !== $prefix_text || $prefix < 0 || $prefix > $bits ) {
					continue;
				}

				// Masking again is idempotent for canonical values and safe for direct callers.
				$network = $network & self::prefix_mask( $length, $prefix );

				$compiled[] = array(
					'type'    => 'cidr',
					'network' => $network,
					'prefix'  => $prefix,
					'length'  => $length,
				);
			}
		}

		return $compiled;
	}

	/**
	 * Determine whether a client IP matches any enabled valid rule.
	 *
	 * @param mixed $client_ip Candidate client IP.
	 * @param mixed $rules     Rules array.
	 * @param bool  $assume_canonical Whether rule values were already normalized by the repository.
	 * @return bool
	 */
	public static function matches( $client_ip, $rules, $assume_canonical = false ) {
		$packed = self::pack_client_ip( $client_ip );

		if ( false === $packed ) {
			return false;
		}

		return self::matches_packed( $packed, self::compile( $rules, $assume_canonical ) );
	}

	/**
	 * Match a packed client IP against compiled entries.
	 *
	 * @param string $packed_client Packed client IP.
	 * @param array  $compiled      Compiled entries from compile().
	 * @return bool
	 */
	public static function matches_packed( $packed_client, $compiled ) {
		if ( ! is_string( $packed_client ) || ! is_array( $compiled ) ) {
			return false;
		}

		$client_length = strlen( $packed_client );

		foreach ( $compiled as $entry ) {
			if ( ! is_array( $entry ) || empty( $entry['type'] ) ) {
				continue;
			}

			if ( 'single' === $entry['type'] ) {
				if ( isset( $entry['address'] ) && is_string( $entry['address'] ) && strlen( $entry['address'] ) === $client_length && hash_equals( $entry['address'], $packed_client ) ) {
					return true;
				}
			} elseif ( 'cidr' === $entry['type'] ) {
				if ( ! isset( $entry['network'], $entry['prefix'] ) || ! is_string( $entry['network'] ) || strlen( $entry['network'] ) !== $client_length ) {
					continue;
				}

				$mask   = self::prefix_mask( $client_length, (int) $entry['prefix'] );
				$masked = $packed_client & $mask;

				if ( $masked === $entry['network'] ) {
					return true;
				}
			}
		}

		return false;
	}

	/**
	 * Build and cache a binary prefix mask for an address family.
	 *
	 * @param int $length Address length in bytes (4 or 16).
	 * @param int $prefix Prefix length in bits.
	 * @return string Binary mask.
	 */
	private static function prefix_mask( $length, $prefix ) {
		$key = $length . ':' . $prefix;

		if ( isset( self::$mask_cache[ $key ] ) ) {
			return self::$mask_cache[ $key ];
		}

		$bits      = $length * 8;
		$prefix    = max( 0, min( $bits, $prefix ) );
		$mask      = '';
		$remaining = $prefix;

		for ( $i = 0; $i < $length; $i++ ) {
			if ( $remaining >= 8 ) {
				$mask      .= "\xFF";
				$remaining -= 8;
			} elseif ( $remaining <= 0 ) {
				$mask .= "\x00";
			} else {
				$mask     .= chr( ( 0xFF << ( 8 - $remaining ) ) & 0xFF );
				$remaining = 0;
			}
		}

		self::$mask_cache[ $key ] = $mask;

		return $mask;
	}
}
