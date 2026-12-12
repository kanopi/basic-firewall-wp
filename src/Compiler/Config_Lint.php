<?php
/**
 * The library's configuration lint, run where the plugin changes the configuration.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Compiler;

use Kanopi\BasicFirewall\Plugin;
use Kanopi\BasicFirewall\Settings;
use Kanopi\BasicFirewall\Support\Schema;
use Kanopi\Firewall\Diagnostics\ConfigLinter;
use Kanopi\Firewall\Diagnostics\Diagnosis;
use Symfony\Component\Yaml\Yaml;

/**
 * Report what a configuration says that it does not mean (#72).
 *
 * The library ships `ConfigLinter`, behind `bin/firewall-check`: it checks
 * each rule's variables against what its plugin reads, a challenge rule that
 * takes requests from a block rule, schedules, TTLs and more. Nothing in the
 * plugin ran it, so a rule on `referer` instead of `header.referer` was saved
 * and imported without complaint and simply never matched.
 *
 * It lints the compiled file rather than the settings, because the compiled
 * file is what the library reads -- presets, the Advanced YAML and all -- and
 * the linter's findings are about the library's configuration.
 */
final class Config_Lint {

	/**
	 * Findings for a compiled file on disk.
	 *
	 * Never throws: a lint that cannot run must not stop a save or a rebuild,
	 * so it reports that it could not run instead.
	 *
	 * @param string $path The compiled file.
	 *
	 * @return list<array{status: string, title: string, detail: string}> Everything but `ok`.
	 */
	public static function file( string $path ): array {
		if ( ! class_exists( ConfigLinter::class ) ) {
			return array();
		}

		try {
			$diagnoses = ( new ConfigLinter( array( $path ) ) )->run();
		} catch ( \Throwable $e ) {
			return array(
				array(
					'status' => Diagnosis::WARNING,
					'title'  => __( 'The configuration could not be linted', 'basic-firewall' ),
					'detail' => $e->getMessage(),
				),
			);
		}

		$findings = array();

		foreach ( $diagnoses as $diagnosis ) {
			if ( Diagnosis::OK === $diagnosis->status ) {
				continue;
			}

			$findings[] = array(
				'status' => $diagnosis->status,
				'title'  => $diagnosis->title,
				'detail' => (string) $diagnosis->detail,
			);
		}

		return $findings;
	}

	/**
	 * Findings for settings that are not stored: what an import would produce.
	 *
	 * Compiled exactly as a save would compile them, written beside the
	 * compiled file -- so a preset's include resolves as it would -- linted,
	 * and removed. The stored settings and the compiled file are not touched.
	 *
	 * @param array<string, mixed> $settings A settings document.
	 *
	 * @return list<array{status: string, title: string, detail: string}>
	 */
	public static function settings( array $settings ): array {
		$plugin = Plugin::instance();
		$hook   = 'pre_option_' . Schema::OPTION;

		// What Settings::replace() would store, read back by every Settings::get() for the length of the compile.
		$candidate = Settings::prepare( $settings );
		$override  = static fn () => $candidate;

		add_filter( $hook, $override, PHP_INT_MAX );
		$plugin->settings()->flush();

		try {
			$compiled = ( new Config_Compiler() )->compile();
		} catch ( \Throwable $e ) {
			return array(
				array(
					'status' => Diagnosis::ERROR,
					'title'  => __( 'The configuration could not be compiled', 'basic-firewall' ),
					'detail' => $e->getMessage(),
				),
			);
		} finally {
			remove_filter( $hook, $override, PHP_INT_MAX );
			$plugin->settings()->flush();
		}

		$directory = dirname( $plugin->paths()->compiled_file() );

		if ( array() !== $plugin->paths()->ensure() ) {
			return array();
		}

		$temporary = tempnam( $directory, 'bfw-lint' );

		if ( false === $temporary ) {
			return array();
		}

		// tempnam() reserves a unique name; the library reads the format from the extension, so the file is that name plus .yml.
		$path = $temporary . '.yml';

		try {
			if ( false === file_put_contents( $path, Yaml::dump( $compiled, 10, 2, Yaml::DUMP_MULTI_LINE_LITERAL_BLOCK ) ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
				return array();
			}

			return self::file( $path );
		} finally {
			wp_delete_file( $temporary );
			wp_delete_file( $path );
		}
	}

	/**
	 * Findings in `$after` that `$before` did not have.
	 *
	 * What a change introduced, so a save or an import reports its own
	 * mistakes rather than repeating every warning the site already had.
	 *
	 * @param list<array{status: string, title: string, detail: string}> $before Findings before the change.
	 * @param list<array{status: string, title: string, detail: string}> $after  Findings after it.
	 *
	 * @return list<array{status: string, title: string, detail: string}>
	 */
	public static function introduced( array $before, array $after ): array {
		$seen = array();

		foreach ( $before as $finding ) {
			$seen[ self::key( $finding ) ] = true;
		}

		return array_values(
			array_filter(
				$after,
				static fn ( array $finding ): bool => ! isset( $seen[ self::key( $finding ) ] )
			)
		);
	}

	/**
	 * Findings of one status.
	 *
	 * @param list<array{status: string, title: string, detail: string}> $findings Findings.
	 * @param string                                                     $status   A Diagnosis status.
	 *
	 * @return list<array{status: string, title: string, detail: string}>
	 */
	public static function of( array $findings, string $status ): array {
		return array_values( array_filter( $findings, static fn ( array $finding ): bool => $status === $finding['status'] ) );
	}

	/**
	 * One finding as a line of text.
	 *
	 * @param array{status: string, title: string, detail: string} $finding A finding.
	 */
	public static function describe( array $finding ): string {
		return '' === $finding['detail']
			? $finding['title']
			: $finding['title'] . ' -- ' . $finding['detail'];
	}

	/**
	 * What identifies a finding across two runs.
	 *
	 * @param array{status: string, title: string, detail: string} $finding A finding.
	 */
	private static function key( array $finding ): string {
		return $finding['status'] . "\0" . $finding['title'];
	}
}
