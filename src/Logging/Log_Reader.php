<?php
/**
 * Reads firewall events back out of the log table.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Logging;

use Kanopi\BasicFirewall\Database_Credentials;
use Kanopi\BasicFirewall\Plugin;
use Kanopi\Firewall\Logging\Outcome;

/**
 * The log report's data source.
 *
 * Only the database handler is readable. A file handler answers "what happened
 * just now" if you can reach a shell; a table answers the questions that
 * actually get asked -- which rule has blocked the most clients this week,
 * whether a rule has matched anything at all since it was added, what the
 * firewall did to an address before its owner complained.
 *
 * Reads go through `$wpdb` rather than through Doctrine, because by the time the
 * admin screen runs WordPress exists and `$wpdb` is the connection the site is
 * already using. The *writes* go through the library, which has no WordPress --
 * so the two halves reach the same table by different routes, and the table name
 * has to be prefixed identically by both.
 */
final class Log_Reader {

	/**
	 * Filter value for matches a rule only observed.
	 */
	public const OBSERVED = 'observed';

	/**
	 * Filter value for everything else.
	 */
	public const ENFORCED = 'enforced';

	/**
	 * The message the library logs for a match it did not enforce.
	 *
	 * Emitted from one place upstream, and the wording is load-bearing here.
	 * If a library upgrade changes it, the filter returns nothing rather than
	 * the wrong rows -- the safer of the two failures -- and the request
	 * tester stops naming observed matches, which LogReaderTest and
	 * ObserveModeTest would both notice.
	 */
	public const OBSERVED_MESSAGE = 'matched in observe mode';

	/**
	 * Whether the log table has its `outcome` column, by table, for this request.
	 *
	 * @var array<string, bool>
	 */
	private array $outcome_column = array();

	/**
	 * The configured log table, or null when no database handler is enabled.
	 */
	public function table(): ?string {
		foreach ( (array) Plugin::instance()->settings()->get( 'logger', array() ) as $handler ) {
			if ( ! is_array( $handler ) || empty( $handler['enabled'] ) || 'database' !== ( $handler['type'] ?? '' ) ) {
				continue;
			}

			$table = (string) ( $handler['table'] ?? 'basic_firewall_log' );

			// Only readable here when it lives in WordPress's own database.
			if ( 'wordpress' !== (string) ( $handler['connection_source'] ?? 'wordpress' ) ) {
				return null;
			}

			return ( new Database_Credentials() )->prefix_table( $table );
		}

		return null;
	}

	/**
	 * Whether there is a log to read.
	 */
	public function is_available(): bool {
		global $wpdb;

		$table = $this->table();

		if ( null === $table ) {
			return false;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) );

		return is_string( $found ) && '' !== $found;
	}

	/**
	 * The most recent entries, optionally filtered.
	 *
	 * @param int                  $limit   How many.
	 * @param array<string, mixed> $filters Rule, level, and since as a timestamp.
	 *
	 * @return list<array<string, mixed>>
	 */
	public function recent( int $limit = 200, array $filters = array() ): array {
		global $wpdb;

		$table = $this->table();

		if ( null === $table || ! $this->is_available() ) {
			return array();
		}

		$limit = max( 1, min( 1000, $limit ) );
		$safe  = $this->quoted_table( $table );

		list( $where, $parameters ) = $this->where( $filters );

		$parameters[] = $limit;

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->get_results(
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$wpdb->prepare( "SELECT * FROM {$safe} {$where} ORDER BY id DESC LIMIT %d", $parameters ),
			ARRAY_A
		);

		if ( ! is_array( $rows ) ) {
			return array();
		}

		$entries = array();

		foreach ( $rows as $row ) {
			$context = json_decode( (string) ( $row['context'] ?? '{}' ), true );
			$context = is_array( $context ) ? $context : array();

			/*
			 * Read from the columns, falling back to the context.
			 *
			 * The library gives this table dedicated columns for everything
			 * worth asking about -- who, what they asked for, which rule
			 * answered -- and this method used to read three of them out of the
			 * JSON blob instead. `time` was read from `created_at`, a column
			 * that does not exist, so the When column on the log screen was
			 * empty for every row ever written.
			 */
			$logged = (int) ( $row['logged_at'] ?? 0 );

			$entries[] = array(
				'id'         => (int) ( $row['id'] ?? 0 ),
				'timestamp'  => $logged,
				'time'       => $logged > 0 ? wp_date( 'Y-m-d H:i:s', $logged ) : '',
				'level'      => (string) ( $row['level'] ?? $context['level'] ?? '' ),
				'rule'       => (string) ( $row['plugin_name'] ?? $context['name'] ?? '' ),
				'rule_type'  => (string) ( $row['plugin_type'] ?? '' ),
				'ip'         => (string) ( $row['client_ip'] ?? $context['client_ip'] ?? '' ),
				'method'     => (string) ( $row['method'] ?? '' ),
				'path'       => (string) ( $row['path'] ?? '' ),
				'host'       => (string) ( $row['host'] ?? '' ),
				'user_agent' => (string) ( $row['user_agent'] ?? '' ),
				'request_id' => (string) ( $row['request_id'] ?? '' ),
				'message'    => (string) ( $row['message'] ?? '' ),

				/*
				 * The column from kanopi/firewall 2.39.0 (#490), or the context
				 * for a row written while the table lacked it: the library
				 * folds the outcome in there instead. Empty for a row that is
				 * not a verdict, or one written before 2.39.0.
				 */
				'outcome'    => (string) ( $row['outcome'] ?? ( is_string( $context['outcome'] ?? null ) ? $context['outcome'] : '' ) ),
				'context'    => $context,
			);
		}

		return $entries;
	}

	/**
	 * The rules that appear in the log, for the filter.
	 *
	 * Read from the log rather than from the settings, deliberately: the useful
	 * question is "which rules have actually fired", and a rule deleted last
	 * week is still the reason a client was blocked last week.
	 *
	 * @return list<string>
	 */
	public function rules(): array {
		return $this->distinct( 'plugin_name' );
	}

	/**
	 * The levels that appear in the log, for the filter.
	 *
	 * @return list<string>
	 */
	public function levels(): array {
		return $this->distinct( 'level' );
	}

	/**
	 * The log table's columns, in table order.
	 *
	 * @return list<string>
	 */
	public function columns(): array {
		global $wpdb;

		$table = $this->table();

		if ( null === $table || ! $this->is_available() ) {
			return array();
		}

		$safe = $this->quoted_table( $table );

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$columns = $wpdb->get_col( "SHOW COLUMNS FROM {$safe}" );

		return is_array( $columns ) ? array_values( array_map( 'strval', $columns ) ) : array();
	}

	/**
	 * Every matching row, oldest first, a batch at a time (#73).
	 *
	 * For `wp basic-firewall log export`: read-only, and not capped the way
	 * recent() is, so it pages by id rather than holding the log in memory.
	 *
	 * @param array<string, mixed>                  $filters See where(); `until` and `since` are timestamps.
	 * @param list<string>                          $fields  Columns to read, each one of columns().
	 * @param callable(array<string, string>): void $emit    Called with each row, keyed by field.
	 * @param int                                   $batch   Rows per query.
	 *
	 * @return int How many rows were emitted.
	 */
	public function export( array $filters, array $fields, callable $emit, int $batch = 1000 ): int {
		global $wpdb;

		$table   = $this->table();
		$columns = $this->columns();

		if ( null === $table || array() === $columns ) {
			return 0;
		}

		$fields = array_values( array_intersect( $fields, $columns ) );

		if ( array() === $fields ) {
			return 0;
		}

		$select = implode( ', ', array_map( static fn ( string $column ): string => '`' . $column . '`', array_unique( array_merge( array( 'id' ), $fields ) ) ) );
		$safe   = $this->quoted_table( $table );
		$batch  = max( 1, $batch );
		$count  = 0;
		$after  = 0;

		do {
			list( $where, $parameters ) = $this->where( array( 'after_id' => $after ) + $filters );

			$parameters[] = $batch;

			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- columns come from SHOW COLUMNS, the table is quoted, the values are prepared.
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT {$select} FROM {$safe} {$where} ORDER BY id ASC LIMIT %d", $parameters ), ARRAY_A );
			$rows = is_array( $rows ) ? $rows : array();

			foreach ( $rows as $row ) {
				$after = (int) $row['id'];
				$out   = array();

				foreach ( $fields as $field ) {
					$out[ $field ] = (string) ( $row[ $field ] ?? '' );
				}

				$emit( $out );
				++$count;
			}

			$full = count( $rows ) === $batch;
		} while ( $full );

		return $count;
	}

	/**
	 * The outcomes a verdict can carry, for the filter.
	 *
	 * The library's own vocabulary (`Kanopi\Firewall\Logging\Outcome`, 2.39.0)
	 * rather than a copy of it, so a value it adds is offered and one it drops
	 * is not. Every value rather than only those in the log, because finding
	 * those would mean reading every row's context for the ones written before
	 * the column existed.
	 *
	 * @return list<string>
	 */
	public function outcomes(): array {
		if ( ! class_exists( Outcome::class ) ) {
			return array();
		}

		return array_map( static fn ( Outcome $outcome ): string => $outcome->value, Outcome::cases() );
	}

	/**
	 * Whether the log table has the `outcome` column.
	 *
	 * A table written before kanopi/firewall 2.39.0 lacks it until it is
	 * migrated (#75), and naming a missing column in a query is an error.
	 */
	public function has_outcome_column(): bool {
		global $wpdb;

		$table = $this->table();

		if ( null === $table ) {
			return false;
		}

		if ( ! isset( $this->outcome_column[ $table ] ) ) {
			$safe = $this->quoted_table( $table );

			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$found = $wpdb->get_var( "SHOW COLUMNS FROM {$safe} LIKE 'outcome'" );

			$this->outcome_column[ $table ] = is_string( $found ) && '' !== $found;
		}

		return $this->outcome_column[ $table ];
	}

	/**
	 * Distinct non-empty values of one column.
	 *
	 * @param string $column Column name, from this class only.
	 *
	 * @return list<string>
	 */
	private function distinct( string $column ): array {
		global $wpdb;

		$table = $this->table();

		if ( null === $table || ! $this->is_available() ) {
			return array();
		}

		$safe   = $this->quoted_table( $table );
		$column = '`' . str_replace( '`', '', $column ) . '`';

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$values = $wpdb->get_col( "SELECT DISTINCT {$column} FROM {$safe} WHERE {$column} != '' ORDER BY {$column} ASC" );

		return is_array( $values ) ? array_values( array_map( 'strval', $values ) ) : array();
	}

	/**
	 * Build the WHERE clause and its parameters.
	 *
	 * Every filter is a value rather than an identifier, so every one of them
	 * is parameterised. The table name is the only thing here that cannot be,
	 * and it is quoted rather than trusted -- see quoted_table().
	 *
	 * @param array<string, mixed> $filters Rule, level, since, until, after_id,
	 *                                      outcome, and enforcement as OBSERVED
	 *                                      or ENFORCED.
	 *
	 * @return array{0: string, 1: list<mixed>}
	 */
	private function where( array $filters ): array {
		global $wpdb;

		$clauses    = array();
		$parameters = array();

		$rule = trim( (string) ( $filters['rule'] ?? '' ) );

		if ( '' !== $rule ) {
			$clauses[]    = 'plugin_name = %s';
			$parameters[] = $rule;
		}

		$level = trim( (string) ( $filters['level'] ?? '' ) );

		if ( '' !== $level ) {
			$clauses[]    = 'level = %s';
			$parameters[] = $level;
		}

		$since = (int) ( $filters['since'] ?? 0 );

		if ( $since > 0 ) {
			$clauses[]    = 'logged_at >= %d';
			$parameters[] = $since;
		}

		$until = (int) ( $filters['until'] ?? 0 );

		if ( $until > 0 ) {
			$clauses[]    = 'logged_at < %d';
			$parameters[] = $until;
		}

		$after = (int) ( $filters['after_id'] ?? 0 );

		if ( $after > 0 ) {
			$clauses[]    = 'id > %d';
			$parameters[] = $after;
		}

		/*
		 * An outcome is in its column, or, for a row written while the table
		 * lacked the column, in the context, where the library folds it
		 * (kanopi/firewall#490). The context is JSON written without spaces,
		 * so the pair is matched as text. That is unindexed, but it only
		 * reaches rows whose column is empty.
		 */
		$outcome = trim( (string) ( $filters['outcome'] ?? '' ) );

		if ( '' !== $outcome ) {
			$folded = '%' . $wpdb->esc_like( '"outcome":"' . $outcome . '"' ) . '%';

			if ( $this->has_outcome_column() ) {
				$clauses[]    = '( outcome = %s OR ( outcome IS NULL AND context LIKE %s ) )';
				$parameters[] = $outcome;
				$parameters[] = $folded;
			} else {
				$clauses[]    = 'context LIKE %s';
				$parameters[] = $folded;
			}
		}

		/*
		 * Matched on the message rather than on `enforced`, the key the library
		 * sets. Two reasons, and neither is preference.
		 *
		 * The table has no `enforced` column -- it is inside the JSON `context`
		 * text, so asking for it means a substring match on serialised JSON,
		 * which is neither indexed nor reliable.
		 *
		 * And `enforced: false` is not only set by an observed match: a mark
		 * and a log-mode redirect carry it too. Those are different facts, and
		 * a filter offering "observed" that also returned them would be wrong
		 * rather than merely broad.
		 */
		$enforcement = (string) ( $filters['enforcement'] ?? '' );

		if ( self::OBSERVED === $enforcement || self::ENFORCED === $enforcement ) {
			$clauses[]    = self::OBSERVED === $enforcement ? 'message LIKE %s' : 'message NOT LIKE %s';
			$parameters[] = '%' . $wpdb->esc_like( self::OBSERVED_MESSAGE ) . '%';
		}

		return array(
			array() === $clauses ? '' : 'WHERE ' . implode( ' AND ', $clauses ),
			$parameters,
		);
	}

	/**
	 * The table name, quoted for interpolation.
	 *
	 * The name is assembled from a stored setting plus this site's prefix, so
	 * it cannot be parameterised -- an identifier is not a value. It is passed
	 * through esc_sql() and stripped of backticks rather than trusted, because
	 * the stored value reaches here from an imported document as readily as
	 * from the form.
	 *
	 * @param string $table Table name.
	 */
	private function quoted_table( string $table ): string {
		return '`' . str_replace( '`', '', esc_sql( $table ) ) . '`';
	}
}
