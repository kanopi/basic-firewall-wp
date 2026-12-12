<?php
/**
 * `wp basic-firewall log export` reads the log without exposing visitors.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Tests\integration;

use Kanopi\BasicFirewall\Cli\Log_Command;
use Kanopi\BasicFirewall\Database_Credentials;
use Kanopi\BasicFirewall\Logging\Log_Reader;
use Kanopi\BasicFirewall\Plugin;

/**
 * A read-only log export, so checking a live site needs no raw query (#73).
 *
 * @covers \Kanopi\BasicFirewall\Logging\Log_Reader
 * @covers \Kanopi\BasicFirewall\Cli\Log_Command
 */
final class LogExportTest extends Honoured_Settings {

	/**
	 * The log table, unprefixed. Its own, so the site's log is not touched.
	 */
	private const TABLE = 'log_export_test_log';

	/**
	 * Drop the table this class created.
	 */
	protected function tearDown(): void {
		global $wpdb;

		$table = ( new Database_Credentials() )->prefix_table( self::TABLE );

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery -- test cleanup of a table this test created.
		$wpdb->query( "DROP TABLE IF EXISTS `$table`" );

		parent::tearDown();
	}

	/**
	 * Every matching row, oldest first, across batches, with only the fields asked for.
	 */
	public function test_the_export_pages_filters_and_leaves_visitors_out(): void {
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

		Plugin::instance()->runner()->migrate_tables( false );

		$table = ( new Database_Credentials() )->prefix_table( self::TABLE );
		$base  = 1765500000;

		foreach ( array( 'a', 'b', 'c', 'd', 'e' ) as $i => $marker ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->insert(
				$table,
				array(
					'logged_at'   => $base + $i * 60,
					'level'       => 'WARNING',
					'level_value' => 300,
					'channel'     => 'firewall',
					'message'     => "line {$marker}\twith a tab",
					'request_id'  => 'r' . $marker,
					'client_ip'   => '198.51.100.' . ( $i + 1 ),
					'plugin_name' => 'e' === $marker ? 'other' : 'scanners',
					'plugin_type' => 'Kanopi\\Firewall\\Plugins\\Url',
					'method'      => 'GET',
					'path'        => '/' . $marker,
					'host'        => 'example.test',
					'user_agent'  => 'test',
					'context'     => '{"secret":"x"}',
				)
			);
		}

		$reader = new Log_Reader();
		$fields = Log_Command::fields( '', $reader->columns() );

		$this->assertNotContains( 'client_ip', $fields, 'The default export includes visitors\' addresses.' );
		$this->assertNotContains( 'context', $fields );
		$this->assertContains( 'outcome', $fields, 'The table has an outcome column, and the default leaves it out.' );

		$rows  = array();
		$count = $reader->export(
			array(),
			$fields,
			static function ( array $row ) use ( &$rows ): void {
				$rows[] = $row;
			},
			2
		);

		$this->assertSame( 5, $count, 'Paging lost or repeated rows.' );
		$this->assertSame( array( '/a', '/b', '/c', '/d', '/e' ), array_column( $rows, 'path' ), 'Not oldest first.' );
		$this->assertSame( $fields, array_keys( $rows[0] ) );

		$rows = array();
		$reader->export(
			array(
				'since' => $base + 60,
				'until' => $base + 240,
				'rule'  => 'scanners',
			),
			array( 'path', 'client_ip' ),
			static function ( array $row ) use ( &$rows ): void {
				$rows[] = $row;
			}
		);

		$this->assertSame(
			array(
				array(
					'path'      => '/b',
					'client_ip' => '198.51.100.2',
				),
				array(
					'path'      => '/c',
					'client_ip' => '198.51.100.3',
				),
				array(
					'path'      => '/d',
					'client_ip' => '198.51.100.4',
				),
			),
			$rows,
			'since, until and rule did not filter, or an asked-for field was left out.'
		);

		$this->assertSame( '2025-12-12T00:40:00Z', Log_Command::present( array( 'logged_at' => (string) $base ) )['logged_at'] );
		$this->assertSame( 'line a\\twith a tab', Log_Command::tsv_value( "line a\twith a tab" ) );
	}
}
