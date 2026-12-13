<?php
/**
 * A site on the storage-pantheon preset is moved to the Storage screen's equivalent.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Tests\integration;

use Kanopi\BasicFirewall\Admin\Screen\Storage_Screen;
use Kanopi\BasicFirewall\Database_Credentials;
use Kanopi\BasicFirewall\Install\Storage_Preset_Conversion;
use Kanopi\BasicFirewall\Install\Upgrader;
use Kanopi\BasicFirewall\Plugin;
use Kanopi\BasicFirewall\Support\Schema;
use Kanopi\Firewall\Storage\DatabaseStorage;

/**
 * The storage-pantheon preset replaced the Storage screen's block list unseen (#86).
 *
 * It is withheld from the preset list, and a site that had it on is moved to
 * database storage over WordPress's connection, with the blocks still in force
 * and the offense history copied out of the preset's tables.
 *
 * @covers \Kanopi\BasicFirewall\Install\Storage_Preset_Conversion
 * @covers \Kanopi\BasicFirewall\Preset_Library
 */
final class StoragePresetConversionTest extends Settings_Snapshot {

	/**
	 * The Storage screen's tables, unprefixed. This test's own, so the site's block list is not touched.
	 */
	private const TARGET_STORAGE  = 'conversion_test_blocked';
	private const TARGET_OFFENSES = 'conversion_test_offenses';

	/**
	 * Drop every table this test made, the preset's included.
	 */
	protected function tearDown(): void {
		$this->drop_tables();
		delete_option( Storage_Preset_Conversion::OPTION );

		parent::tearDown();
	}

	/**
	 * The preset is not offered, and says why.
	 */
	public function test_the_preset_is_withheld(): void {
		$presets = Plugin::instance()->presets();

		$this->assertArrayNotHasKey( Storage_Preset_Conversion::PRESET, $presets->applicable() );
		$this->assertStringContainsString( 'Storage screen', (string) $presets->incompatible_reason( Storage_Preset_Conversion::PRESET ) );
	}

	/**
	 * Converted by upgrade routine 15: settings, blocks in force, offenses, and the report.
	 */
	public function test_a_site_on_the_preset_is_converted_and_keeps_its_blocks(): void {
		global $wpdb;

		$this->drop_tables();
		$this->seed_preset_tables();

		$this->given_settings(
			array(
				'presets' => array( 'honeypot', Storage_Preset_Conversion::PRESET ),
				'storage' => array(
					'backend'  => 'file',
					'database' => array(
						'storage_table'     => self::TARGET_STORAGE,
						'offenses_table'    => self::TARGET_OFFENSES,
						'connection_source' => 'dsn',
					),
				),
			)
		);

		update_option( Schema::VERSION_OPTION, 14, false );
		Upgrader::maybe_upgrade();
		Plugin::instance()->settings()->flush();

		$this->assertNull( Upgrader::failure() );

		$settings = Plugin::instance()->settings();

		$this->assertSame( array( 'honeypot' ), $settings->get( 'presets' ), 'The preset is still enabled, or another preset was lost.' );
		$this->assertSame( 'database', $settings->get( 'storage.backend' ) );
		$this->assertSame( 'wordpress', $settings->get( 'storage.database.connection_source' ) );

		$target = ( new Database_Credentials() )->prefix_table( self::TARGET_STORAGE );

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery -- a table this test made.
		$copied = $wpdb->get_col( "SELECT remote_address FROM `{$target}` ORDER BY remote_address" );

		$this->assertSame( array( '198.51.100.1', '198.51.100.2' ), $copied, 'The blocks in force were not copied, or an expired one was.' );

		$report = Storage_Preset_Conversion::report();

		$this->assertNotNull( $report );
		$this->assertSame( 2, $report['blocks'] );
		$this->assertSame( 3, $report['offenses'] );

		// The compiled file now uses the screen's block list, and no preset storage.
		$compiled = (string) Plugin::instance()->compiled()->contents();

		$this->assertStringNotContainsString( 'storage-pantheon', $compiled );
		$this->assertStringContainsString( self::TARGET_STORAGE, $compiled );

		// The Storage screen says what happened, until the old tables are gone.
		require_once ABSPATH . 'wp-admin/includes/template.php';

		$this->assertStringContainsString( 'storage-pantheon preset', $this->render_storage_screen() );

		// Run again: nothing to do.
		$this->assertNull( Storage_Preset_Conversion::convert() );

		$this->drop_preset_tables();

		$this->assertNull( Storage_Preset_Conversion::report() );
		$this->assertStringNotContainsString( 'storage-pantheon preset', $this->render_storage_screen() );
	}

	/**
	 * A site without the preset is left alone.
	 */
	public function test_a_site_without_the_preset_is_left_alone(): void {
		$this->given_settings(
			array(
				'presets' => array( 'honeypot' ),
				'storage' => array( 'backend' => 'file' ),
			)
		);

		$this->assertNull( Storage_Preset_Conversion::convert() );
		$this->assertSame( 'file', Plugin::instance()->settings()->get( 'storage.backend' ) );
		$this->assertFalse( get_option( Storage_Preset_Conversion::OPTION ) );
	}

	/**
	 * The preset's tables, as the library writes them: two blocks in force, one expired.
	 */
	private function seed_preset_tables(): void {
		global $wpdb;

		$store = new DatabaseStorage(
			array(
				'connection'     => ( new Database_Credentials() )->get_connection_parameters(),
				'storage_table'  => Storage_Preset_Conversion::SOURCE_STORAGE,
				'offenses_table' => Storage_Preset_Conversion::SOURCE_OFFENSES,
			)
		);

		$store->migrateSchema();

		$request = array(
			'request'  => array( 'path' => '/' ),
			'plugin'   => 'test',
			'event_id' => 'e',
		);

		$store->set( '198.51.100.1', $request, 0 );
		$store->set( '198.51.100.2', $request, 3600 );
		$store->set( '198.51.100.3', $request, 3600 );

		// The third has since expired.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update( Storage_Preset_Conversion::SOURCE_STORAGE, array( 'expire' => time() - 60 ), array( 'remote_address' => '198.51.100.3' ) );
	}

	/**
	 * The Storage screen, rendered.
	 */
	private function render_storage_screen(): string {
		ob_start();
		( new Storage_Screen() )->render();

		return (string) ob_get_clean();
	}

	/**
	 * Drop the preset's tables.
	 */
	private function drop_preset_tables(): void {
		global $wpdb;

		foreach ( array( Storage_Preset_Conversion::SOURCE_STORAGE, Storage_Preset_Conversion::SOURCE_OFFENSES ) as $table ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery -- test cleanup.
			$wpdb->query( "DROP TABLE IF EXISTS `{$table}`" );
		}
	}

	/**
	 * Drop the preset's tables and this test's target tables.
	 */
	private function drop_tables(): void {
		global $wpdb;

		$this->drop_preset_tables();

		$credentials = new Database_Credentials();

		foreach ( array( self::TARGET_STORAGE, self::TARGET_OFFENSES ) as $table ) {
			$table = $credentials->prefix_table( $table );

			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery -- test cleanup.
			$wpdb->query( "DROP TABLE IF EXISTS `{$table}`" );
		}
	}
}
