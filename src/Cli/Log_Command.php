<?php
/**
 * WP-CLI: read the firewall log.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Cli;

use Kanopi\BasicFirewall\Logging\Log_Reader;
use WP_CLI;
use WP_CLI\Utils;

/**
 * Read the firewall's database log without querying the table by hand.
 *
 * Checking what a live site's firewall actually does used to mean a raw
 * `wp db query` against the log table, which prints every column, visitors'
 * addresses included (#73). This reads the same table, read-only, and leaves
 * the address and the context blob out unless they are asked for.
 */
final class Log_Command {

	/**
	 * Columns written when --fields is not given.
	 *
	 * No `client_ip` and no `context`, so the output can be shared without
	 * exposing visitors' addresses. `outcome` only where the table has it.
	 */
	public const DEFAULT_FIELDS = array( 'logged_at', 'level', 'outcome', 'message', 'plugin_name', 'method', 'path', 'user_agent' );

	/**
	 * Register the command.
	 */
	public static function register(): void {
		WP_CLI::add_command( 'basic-firewall log', self::class );
	}

	/**
	 * Export log entries, oldest first.
	 *
	 * Reads the database log handler's table, in WordPress's database. Leaves
	 * out the client address and the context unless --fields names them.
	 *
	 * ## OPTIONS
	 *
	 * [--since=<date>]
	 * : Entries at or after this time. Anything strtotime() reads, such as 2026-12-01 or "-7 days".
	 *
	 * [--until=<date>]
	 * : Entries before this time.
	 *
	 * [--rule=<name>]
	 * : Only entries for this rule (its logged name).
	 *
	 * [--fields=<fields>]
	 * : Comma-separated columns. Default: logged_at,level,outcome,message,plugin_name,method,path,user_agent.
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: tsv
	 * options:
	 *   - tsv
	 *   - csv
	 *   - json
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp basic-firewall log export --since="-1 day"
	 *     wp basic-firewall log export --since=2026-12-01 --until=2026-12-08 --rule=ai-crawlers --format=csv
	 *     wp basic-firewall log export --fields=logged_at,outcome,path --format=json
	 *
	 * @param array<int, string>    $args       Positional arguments.
	 * @param array<string, string> $assoc_args Flags.
	 */
	public function export( array $args, array $assoc_args ): void {
		$reader = new Log_Reader();

		if ( null === $reader->table() ) {
			WP_CLI::error( 'No database log handler is enabled in WordPress\'s database, so there is no log to read. Add one on the Logging screen.' );
		}

		$columns = $reader->columns();

		if ( array() === $columns ) {
			WP_CLI::error( sprintf( 'The log table %s does not exist yet. It is created on the first logged event.', (string) $reader->table() ) );
		}

		$filters = array(
			'since' => self::time( $assoc_args, 'since' ),
			'until' => self::time( $assoc_args, 'until' ),
			'rule'  => (string) ( $assoc_args['rule'] ?? '' ),
		);

		$fields = self::fields( (string) ( $assoc_args['fields'] ?? '' ), $columns );
		$format = (string) Utils\get_flag_value( $assoc_args, 'format', 'tsv' );

		if ( ! in_array( $format, array( 'tsv', 'csv', 'json' ), true ) ) {
			WP_CLI::error( 'The format must be tsv, csv or json.' );
		}

		$out   = fopen( 'php://output', 'w' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- streaming to standard output.
		$first = true;

		if ( false === $out ) {
			WP_CLI::error( 'Could not write to standard output.' );
		}

		if ( 'json' === $format ) {
			fwrite( $out, '[' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
		} else {
			self::write_row( $out, $format, $fields );
		}

		$reader->export(
			$filters,
			$fields,
			static function ( array $row ) use ( $out, $format, &$first ): void {
				$row = self::present( $row );

				if ( 'json' === $format ) {
					fwrite( $out, ( $first ? "\n" : ",\n" ) . (string) wp_json_encode( $row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
				} else {
					self::write_row( $out, $format, array_values( $row ) );
				}

				$first = false;
			}
		);

		if ( 'json' === $format ) {
			fwrite( $out, ( $first ? '' : "\n" ) . "]\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
		}

		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
	}

	/**
	 * The columns to write: those asked for, each checked against the table.
	 *
	 * @param string       $requested Comma-separated, or empty for the default.
	 * @param list<string> $columns   The table's columns.
	 *
	 * @return list<string>
	 */
	public static function fields( string $requested, array $columns ): array {
		if ( '' === trim( $requested ) ) {
			return array_values( array_intersect( self::DEFAULT_FIELDS, $columns ) );
		}

		$fields  = array_values( array_unique( array_filter( array_map( 'trim', explode( ',', $requested ) ) ) ) );
		$unknown = array_diff( $fields, $columns );

		if ( array() !== $unknown ) {
			WP_CLI::error( sprintf( 'Unknown field: %s. The log table has: %s.', implode( ', ', $unknown ), implode( ', ', $columns ) ) );
		}

		return $fields;
	}

	/**
	 * A row as written: the time in UTC, ISO 8601.
	 *
	 * @param array<string, string> $row One row, keyed by field.
	 *
	 * @return array<string, string>
	 */
	public static function present( array $row ): array {
		if ( isset( $row['logged_at'] ) && ctype_digit( $row['logged_at'] ) ) {
			$row['logged_at'] = gmdate( 'Y-m-d\TH:i:s\Z', (int) $row['logged_at'] );
		}

		return $row;
	}

	/**
	 * One line of TSV or CSV.
	 *
	 * TSV escapes tabs, newlines and backslashes in a value rather than
	 * quoting it, so each entry is one line that cut and awk can split.
	 *
	 * @param resource     $out    Where to write.
	 * @param string       $format tsv or csv.
	 * @param list<string> $values The values.
	 */
	private static function write_row( $out, string $format, array $values ): void {
		if ( 'csv' === $format ) {
			fputcsv( $out, $values, ',', '"', '' );

			return;
		}

		fwrite( $out, implode( "\t", array_map( array( self::class, 'tsv_value' ), $values ) ) . "\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
	}

	/**
	 * One TSV value, escaped.
	 *
	 * @param string $value The value.
	 */
	public static function tsv_value( string $value ): string {
		return strtr(
			$value,
			array(
				'\\' => '\\\\',
				"\t" => '\\t',
				"\n" => '\\n',
				"\r" => '\\r',
			)
		);
	}

	/**
	 * A time flag as a timestamp, or 0 when not given.
	 *
	 * @param array<string, string> $assoc_args Flags.
	 * @param string                $flag       since or until.
	 */
	private static function time( array $assoc_args, string $flag ): int {
		if ( ! isset( $assoc_args[ $flag ] ) || '' === trim( (string) $assoc_args[ $flag ] ) ) {
			return 0;
		}

		$time = strtotime( (string) $assoc_args[ $flag ] );

		if ( false === $time ) {
			WP_CLI::error( sprintf( '--%s: cannot read "%s" as a date.', $flag, (string) $assoc_args[ $flag ] ) );
		}

		return $time;
	}
}
