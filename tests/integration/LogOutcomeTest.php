<?php
/**
 * The log's outcome, from its column or from where the library folds it.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Tests\integration;

use Kanopi\BasicFirewall\Admin\Screen\Log_Screen;
use Kanopi\BasicFirewall\Database_Credentials;
use Kanopi\BasicFirewall\Logging\Log_Reader;
use Kanopi\BasicFirewall\Plugin;

/**
 * The Log screen reads and filters on a verdict's outcome, before and after the column exists.
 *
 * From kanopi/firewall 2.39.0 the library writes each verdict's outcome to a new `outcome`
 * column (kanopi/firewall#490). Until a table is migrated it folds the outcome
 * into `context` instead, and rows written before 2.39.0 have none (#82).
 *
 * @covers \Kanopi\BasicFirewall\Logging\Log_Reader
 */
final class LogOutcomeTest extends Honoured_Settings {

	/**
	 * The log table, unprefixed. Its own, so the site's log is not touched.
	 */
	private const TABLE = 'log_outcome_test_log';

	/**
	 * Drop the table this class created.
	 */
	protected function tearDown(): void {
		global $wpdb;

		$table = $this->table();

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery -- test cleanup of a table this test created.
		$wpdb->query( "DROP TABLE IF EXISTS `$table`" );

		parent::tearDown();
	}

	/**
	 * With the column, without it, and with a row from before either.
	 */
	public function test_the_outcome_is_read_and_filtered_with_and_without_the_column(): void {
		global $wpdb;

		$this->build(
			array(
				'logger' => array(
					array(
						'type'              => 'database',
						'enabled'           => true,
						'level'             => 'warning',
						'table'             => self::TABLE,
						'connection_source' => 'wordpress',
					),
				),
			)
		);

		// Connecting creates the table with this release's schema, outcome included.
		Plugin::instance()->runner()->migrate_tables( false );

		$table = $this->table();

		$this->insert( 'column', array( 'outcome' => 'challenged' ) );
		$this->insert( 'folded', array( 'context' => '{"matched":"x","outcome":"blocked"}' ) );
		$this->insert( 'none', array() );

		$reader = new Log_Reader();

		$this->assertSame( $table, $reader->table() );
		$this->assertTrue( $reader->has_outcome_column() );
		$this->assertContains( 'would_block', $reader->outcomes(), 'The library\'s vocabulary was not offered.' );
		$this->assertContains( 'challenged', $reader->outcomes() );

		$this->assertSame(
			array(
				'none'   => '',
				'folded' => 'blocked',
				'column' => 'challenged',
			),
			$this->outcomes( $reader->recent( 10 ) )
		);

		$this->assertSame( array( 'column' => 'challenged' ), $this->outcomes( $reader->recent( 10, array( 'outcome' => 'challenged' ) ) ) );
		$this->assertSame( array( 'folded' => 'blocked' ), $this->outcomes( $reader->recent( 10, array( 'outcome' => 'blocked' ) ) ), 'A row whose outcome was folded into context was not found.' );
		$this->assertSame( array(), $this->outcomes( $reader->recent( 10, array( 'outcome' => 'observed' ) ) ) );

		// The screen shows the column and offers the filter.
		require_once ABSPATH . 'wp-admin/includes/template.php';

		ob_start();
		( new Log_Screen() )->render();
		$rendered = (string) ob_get_clean();

		$this->assertStringContainsString( '<th class="column-outcome">', $rendered );
		$this->assertStringContainsString( 'bfw-outcome--challenged">challenged</span>', $rendered );
		$this->assertStringContainsString( 'bfw-outcome--blocked">blocked</span>', $rendered );
		$this->assertStringContainsString( 'name="outcome"', $rendered );
		$this->assertStringContainsString( '>would block</option>', $rendered );

		// As a table from before 2.39.0 that has not been migrated.
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery -- a table this test created.
		$wpdb->query( "DROP INDEX `{$table}_logged_at_plugin_name_outcome_idx` ON `$table`" );
		$wpdb->query( "ALTER TABLE `$table` DROP COLUMN `outcome`" );
		// phpcs:enable

		$reader = new Log_Reader();

		$this->assertFalse( $reader->has_outcome_column() );
		$this->assertSame(
			array(
				'none'   => '',
				'folded' => 'blocked',
				'column' => '',
			),
			$this->outcomes( $reader->recent( 10 ) )
		);
		$this->assertSame( array( 'folded' => 'blocked' ), $this->outcomes( $reader->recent( 10, array( 'outcome' => 'blocked' ) ) ), 'Filtering by outcome failed on a table without the column.' );
	}

	/**
	 * Write one row.
	 *
	 * @param string               $marker  Stored as the message, to tell rows apart.
	 * @param array<string, mixed> $columns Columns to set beyond the defaults.
	 */
	private function insert( string $marker, array $columns ): void {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->insert(
			$this->table(),
			$columns + array(
				'logged_at'   => time(),
				'level'       => 'WARNING',
				'level_value' => 300,
				'channel'     => 'firewall',
				'message'     => $marker,
				'request_id'  => 'log-outcome-test',
				'client_ip'   => '198.51.100.7',
				'plugin_name' => 'fixture',
				'plugin_type' => 'Kanopi\\Firewall\\Plugins\\Url',
				'method'      => 'GET',
				'path'        => '/',
				'host'        => 'example.test',
				'user_agent'  => 'test',
				'context'     => '{"matched":"x"}',
			)
		);
	}

	/**
	 * Each entry's outcome, keyed by its message.
	 *
	 * @param list<array<string, mixed>> $entries Entries from recent().
	 *
	 * @return array<string, string>
	 */
	private function outcomes( array $entries ): array {
		return array_column( $entries, 'outcome', 'message' );
	}

	/**
	 * The table, with this site's prefix.
	 */
	private function table(): string {
		return ( new Database_Credentials() )->prefix_table( self::TABLE );
	}
}
