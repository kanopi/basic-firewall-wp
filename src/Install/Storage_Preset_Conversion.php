<?php
/**
 * Move a site off the storage-pantheon preset and onto the Storage screen.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Install;

use Kanopi\BasicFirewall\Blocked_Clients;
use Kanopi\BasicFirewall\Database_Credentials;
use Kanopi\BasicFirewall\Plugin;

/**
 * Turns the storage-pantheon preset into the Storage screen's equivalent (#86).
 *
 * The preset sets only `storage:`: a database block list through Pantheon's
 * `PRESSFLOW_SETTINGS` connection, in the library's default tables,
 * `firewall_storage` and `firewall_offenses`. An include overrides the file
 * that includes it, so enabling the preset replaced the Storage screen's block
 * list, while the Storage screen, Site Health and Blocked clients went on
 * describing the screen's backend.
 *
 * On a Pantheon WordPress site `PRESSFLOW_SETTINGS` names WordPress's own
 * database, so the screen's equivalent is database storage over WordPress's
 * connection. Its tables carry the site's prefix, so they are not the
 * preset's: the blocks still in force, and the offense history that escalates
 * repeat offenders, are copied across. The preset's tables are left in place.
 */
final class Storage_Preset_Conversion {

	/**
	 * The preset this converts.
	 */
	public const PRESET = 'storage-pantheon';

	/**
	 * The preset's block list: the library's default, unprefixed.
	 */
	public const SOURCE_STORAGE = 'firewall_storage';

	/**
	 * The preset's offense history: the library's default, unprefixed.
	 */
	public const SOURCE_OFFENSES = 'firewall_offenses';

	/**
	 * What the conversion did, for the Storage screen to report.
	 */
	public const OPTION = 'basic_firewall_storage_preset_converted';

	/**
	 * Convert, if the preset is enabled.
	 *
	 * Idempotent: with the preset no longer enabled, nothing happens.
	 *
	 * @return array{converted_at: int, blocks: int, offenses: int, storage_table: string, offenses_table: string}|null
	 *   What was done, or null when the preset was not enabled.
	 */
	public static function convert(): ?array {
		$settings = Plugin::instance()->settings();
		$values   = $settings->all();
		$presets  = array_values( array_map( 'strval', (array) ( $values['presets'] ?? array() ) ) );

		if ( ! in_array( self::PRESET, $presets, true ) ) {
			return null;
		}

		$values['presets']                                  = array_values( array_diff( $presets, array( self::PRESET ) ) );
		$values['storage']['backend']                       = 'database';
		$values['storage']['database']['connection_source'] = 'wordpress';

		$settings->replace( $values );

		$copied = self::copy();
		$report = array(
			'converted_at'   => time(),
			'blocks'         => $copied['blocks'],
			'offenses'       => $copied['offenses'],
			'storage_table'  => self::SOURCE_STORAGE,
			'offenses_table' => self::SOURCE_OFFENSES,
		);

		update_option( self::OPTION, $report, false );

		return $report;
	}

	/**
	 * Copy the preset's rows into the Storage screen's tables.
	 *
	 * The blocks still in force, permanent ones included, and the whole offense
	 * history. The target tables are created first, through the library, so
	 * they have its schema. A block the target already holds for the same
	 * client is kept, not overwritten.
	 *
	 * @return array{blocks: int, offenses: int}
	 */
	public static function copy(): array {
		global $wpdb;

		$copied = array(
			'blocks'   => 0,
			'offenses' => 0,
		);

		$credentials = new Database_Credentials();
		$database    = (array) Plugin::instance()->settings()->get( 'storage.database', array() );
		$target      = array(
			'storage'  => $credentials->prefix_table( (string) ( $database['storage_table'] ?? 'basic_firewall_blocked' ) ),
			'offenses' => $credentials->prefix_table( (string) ( $database['offenses_table'] ?? 'basic_firewall_offenses' ) ),
		);

		if ( ! self::table_exists( self::SOURCE_STORAGE ) || self::SOURCE_STORAGE === $target['storage'] ) {
			return $copied;
		}

		$store = ( new Blocked_Clients() )->storage();

		if ( null === $store || ! method_exists( $store, 'migrateSchema' ) ) {
			return $copied;
		}

		$store->migrateSchema();

		if ( ! self::table_exists( $target['storage'] ) ) {
			return $copied;
		}

		$from = self::quoted( self::SOURCE_STORAGE );
		$to   = self::quoted( $target['storage'] );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery -- table names are this class's constants and the site's own settings, quoted; the one value is prepared.
		$blocks = $wpdb->query(
			$wpdb->prepare(
				"INSERT IGNORE INTO {$to} (remote_address, plugin, event_id, timestamp, request, expire, metadata)
				SELECT remote_address, plugin, event_id, timestamp, request, expire, metadata FROM {$from}
				WHERE expire = 0 OR expire > %d",
				time()
			)
		);

		$copied['blocks'] = is_int( $blocks ) ? $blocks : 0;

		if ( self::table_exists( self::SOURCE_OFFENSES ) && self::table_exists( $target['offenses'] ) && self::SOURCE_OFFENSES !== $target['offenses'] ) {
			$offenses = $wpdb->query(
				'INSERT INTO ' . self::quoted( $target['offenses'] ) . ' (remote_address, timestamp) SELECT remote_address, timestamp FROM ' . self::quoted( self::SOURCE_OFFENSES )
			);

			$copied['offenses'] = is_int( $offenses ) ? $offenses : 0;
		}
		// phpcs:enable

		return $copied;
	}

	/**
	 * What the conversion did, while the preset's tables are still there.
	 *
	 * Gone once they are dropped, which is the one thing left to do.
	 *
	 * @return array{converted_at: int, blocks: int, offenses: int, storage_table: string, offenses_table: string}|null
	 */
	public static function report(): ?array {
		$report = get_option( self::OPTION );

		if ( ! is_array( $report ) || ! self::table_exists( self::SOURCE_STORAGE ) ) {
			return null;
		}

		return array(
			'converted_at'   => (int) ( $report['converted_at'] ?? 0 ),
			'blocks'         => (int) ( $report['blocks'] ?? 0 ),
			'offenses'       => (int) ( $report['offenses'] ?? 0 ),
			'storage_table'  => (string) ( $report['storage_table'] ?? self::SOURCE_STORAGE ),
			'offenses_table' => (string) ( $report['offenses_table'] ?? self::SOURCE_OFFENSES ),
		);
	}

	/**
	 * Does a table exist in WordPress's database?
	 *
	 * @param string $table Table name.
	 */
	private static function table_exists( string $table ): bool {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );

		return is_string( $found ) && '' !== $found;
	}

	/**
	 * A table name, quoted for interpolation.
	 *
	 * @param string $table Table name.
	 */
	private static function quoted( string $table ): string {
		return '`' . str_replace( '`', '', esc_sql( $table ) ) . '`';
	}
}
