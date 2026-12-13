<?php
/**
 * The rules the firewall is actually running, from the compiled file.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Compiler;

use Kanopi\BasicFirewall\Plugin;
use Kanopi\Firewall\Utility\ConfigLoader;
use Kanopi\Firewall\Utility\PluginConfigNormalizer;
use Kanopi\Firewall\Utility\TokenSubstitute;
use Symfony\Component\Yaml\Yaml;

/**
 * Every plugin entry the library is handed, labelled with where it came from.
 *
 * The Rules screen's rules are not that list (#96). The Advanced YAML is merged
 * over the compiled configuration, and a list there replaces rather than adds
 * to: a `plugins:` list in it is the whole list, and the screen's rules are
 * then not evaluated at all. A preset's rules arrive through a `configs:`
 * include, which the library appends after this site's own. So a listing built
 * from the settings both missed rules that run and showed rules that do not.
 *
 * This reads the compiled file -- what the library reads -- and loads each
 * include the way the library does, so the listing is the running firewall.
 * Each entry's source is `rules` (the Rules screen), `advanced_yaml`, or
 * `preset:<name>` (`include:<file>` for an include no preset accounts for).
 */
final class Compiled_Rules {

	/**
	 * Source label for entries compiled from the Rules screen.
	 */
	public const SOURCE_RULES = 'rules';

	/**
	 * Source label for entries the Advanced YAML wrote.
	 */
	public const SOURCE_ADVANCED = 'advanced_yaml';

	/**
	 * Read the compiled file and put its plugins in evaluation order.
	 *
	 * @return array{error: string|null, entries: list<array{position: int|null, stage: string, source: string, plugin: array<string, mixed>}>, replaced: bool, warnings: list<string>}
	 *         `error` is set, and everything else empty, when there is nothing
	 *         that can be read. `replaced` is true when the Advanced YAML's
	 *         `plugins:` list replaced the Rules screen's.
	 */
	public static function read(): array {
		$answer = array(
			'error'    => null,
			'entries'  => array(),
			'replaced' => false,
			'warnings' => array(),
		);

		if ( ! Evaluation_Order::is_available() || ! class_exists( ConfigLoader::class ) ) {
			$answer['error'] = 'The firewall library is not available, so no rule is being evaluated and there is no evaluation order to show.';

			return $answer;
		}

		$path     = Plugin::instance()->paths()->compiled_file();
		$contents = Plugin::instance()->compiled()->contents();

		if ( null === $contents ) {
			$answer['error'] = 'There is no compiled configuration, so the firewall is evaluating nothing. Run `wp basic-firewall rebuild`.';

			return $answer;
		}

		try {
			$compiled = Yaml::parse( $contents );
		} catch ( \Throwable $e ) {
			$answer['error'] = sprintf( 'The compiled configuration could not be parsed (%s). Run `wp basic-firewall rebuild`.', $e->getMessage() );

			return $answer;
		}

		$compiled = is_array( $compiled ) ? $compiled : array();
		$own      = self::own_sources( $compiled, (string) Plugin::instance()->settings()->get( 'advanced_yaml', '' ) );
		$sources  = $own['sources'];

		$answer['replaced'] = $own['replaced'];

		foreach ( self::includes( $compiled, dirname( $path ) ) as $include ) {
			try {
				$loaded = PluginConfigNormalizer::normalize( ConfigLoader::load( $include['file'] ) );
			} catch ( \Throwable $e ) {
				$answer['warnings'][] = sprintf( '%s could not be read (%s), so its rules are not listed.', $include['source'], $e->getMessage() );

				continue;
			}

			$sources[] = array(
				'source'  => $include['source'],
				'plugins' => is_array( $loaded['plugins'] ?? null ) ? $loaded['plugins'] : array(),
			);
		}

		$answer['entries'] = Evaluation_Order::of_compiled( $sources );

		/*
		 * A cross-check against the library's own load of the whole file. The
		 * per-source reading above is what lets each entry carry a source; if
		 * it ever disagrees with the library about how many entries there are,
		 * the listing says so rather than passing for complete.
		 */
		try {
			$whole    = PluginConfigNormalizer::normalize( ConfigLoader::load( $path ) );
			$expected = count( array_filter( (array) ( $whole['plugins'] ?? array() ), 'is_array' ) );

			if ( count( $answer['entries'] ) !== $expected ) {
				$answer['warnings'][] = sprintf( 'The library loads %1$d rule(s) from the compiled configuration and %2$d are listed here, so this listing may be incomplete.', $expected, count( $answer['entries'] ) );
			}
		} catch ( \Throwable $e ) {
			$answer['warnings'][] = sprintf( 'The library could not load the compiled configuration (%s).', $e->getMessage() );
		}

		return $answer;
	}

	/**
	 * This site's own entries, each labelled Rules screen or Advanced YAML.
	 *
	 * The compiler writes `plugins:` from the Rules screen and then merges the
	 * Advanced YAML over it (Config_Compiler::merge_deep()): a `plugins:` list
	 * there replaces the whole list, and a map keyed by position replaces or
	 * amends the entries it names. Legacy `block:` and `bypass:` sections are
	 * never written by the compiler, so whatever the library converts from
	 * them came from the Advanced YAML too; the library appends those after
	 * `plugins:`.
	 *
	 * @param array<string, mixed> $compiled The compiled configuration.
	 * @param string               $yaml     The stored Advanced YAML.
	 *
	 * @return array{sources: list<array{source: string, plugins: array<int|string, mixed>}>, replaced: bool}
	 */
	private static function own_sources( array $compiled, string $yaml ): array {
		$override = array();

		if ( '' !== trim( $yaml ) ) {
			try {
				$parsed   = Yaml::parse( $yaml );
				$override = is_array( $parsed ) ? $parsed : array();
			} catch ( \Throwable $e ) {
				// The compiler ignored it too, and says so on the Status screen.
				$override = array();
			}
		}

		$declared = $override['plugins'] ?? null;
		$replaced = is_array( $declared ) && array_is_list( $declared );
		$plugins  = is_array( $compiled['plugins'] ?? null ) ? array_values( $compiled['plugins'] ) : array();
		$sources  = array();

		foreach ( $plugins as $index => $plugin ) {
			$from = $replaced || ( is_array( $declared ) && array_key_exists( $index, $declared ) )
				? self::SOURCE_ADVANCED
				: self::SOURCE_RULES;

			$sources[] = array(
				'source'  => $from,
				'plugins' => array( $plugin ),
			);
		}

		$legacy = PluginConfigNormalizer::normalize(
			array_intersect_key( $compiled, array_flip( array( 'block', 'bypass' ) ) )
		);

		if ( array() !== (array) $legacy['plugins'] ) {
			$sources[] = array(
				'source'  => self::SOURCE_ADVANCED,
				'plugins' => (array) $legacy['plugins'],
			);
		}

		return array(
			'sources'  => $sources,
			'replaced' => $replaced,
		);
	}

	/**
	 * The files the compiled `configs:` includes name, in the order loaded.
	 *
	 * Resolved and globbed as the library does (ConfigLoader::postProcess()),
	 * and each named after the preset it is, where one is.
	 *
	 * @param array<string, mixed> $compiled The compiled configuration.
	 * @param string               $base     The compiled file's directory.
	 *
	 * @return list<array{file: string, source: string}>
	 */
	private static function includes( array $compiled, string $base ): array {
		$declared = is_array( $compiled['configs'] ?? null ) ? $compiled['configs'] : array();
		$names    = self::preset_names();
		$files    = array();

		foreach ( $declared as $include ) {
			if ( ! is_string( $include ) ) {
				continue;
			}

			$normalised = TokenSubstitute::normalizeInclude( $include, $base );
			$matches    = 1 === preg_match( '/[*?\[]/', $normalised ) ? (array) glob( $normalised ) : array( $normalised );

			sort( $matches, SORT_STRING );

			foreach ( $matches as $match ) {
				$match = (string) $match;
				$real  = realpath( $match );
				$name  = false === $real ? null : ( $names[ $real ] ?? null );

				$files[] = array(
					'file'   => $match,
					'source' => null === $name ? 'include:' . basename( $match ) : 'preset:' . $name,
				);
			}
		}

		return $files;
	}

	/**
	 * Preset name by the real path of the file it loads from.
	 *
	 * @return array<string, string>
	 */
	private static function preset_names(): array {
		$names  = array();
		$inline = Plugin::instance()->paths()->base() . '/presets';

		foreach ( Plugin::instance()->presets()->all() as $name => $preset ) {
			$file = isset( $preset['file'] )
				? (string) $preset['file']
				: $inline . '/' . sanitize_file_name( (string) $name ) . '.yml';
			$real = realpath( $file );

			if ( false !== $real ) {
				$names[ $real ] = (string) $name;
			}
		}

		return $names;
	}
}
