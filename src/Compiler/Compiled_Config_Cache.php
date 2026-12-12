<?php
/**
 * Writes and reads the compiled configuration file.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Compiler;

use Kanopi\BasicFirewall\Challenge\Pass_Cookie;
use Kanopi\BasicFirewall\Plugin;
use Kanopi\BasicFirewall\Redis_Password;
use Kanopi\BasicFirewall\Transfer\Secret_Paths;
use Symfony\Component\Yaml\Yaml;

/**
 * The compiled file: written here, read by the runtime.
 *
 * The file is a cache of the settings option. It is rebuilt when settings are
 * saved, when a document is imported, on activation, after an upgrade routine,
 * and on demand from the Rebuild screen or `wp basic-firewall rebuild`. It is
 * safe to delete.
 *
 * Two things about how it is written are deliberate.
 *
 * **It is written atomically**, to a temporary file in the same directory and
 * then renamed. A partial file is a file the library parses into a partial
 * ruleset, and a partial ruleset enforces less than it claims to -- so the file
 * has to appear complete or not at all. Same directory because rename() is only
 * atomic within a filesystem.
 *
 * **The connection paths are stored alongside it**, not in it. The compiler
 * records where live database credentials belong; that list is kept in an option
 * so the runner can apply them without re-running the compiler on every request.
 */
final class Compiled_Config_Cache {

	/**
	 * Option holding the injection paths and compile metadata.
	 */
	public const META_OPTION = 'basic_firewall_compiled_meta';

	/**
	 * Header written at the top of every compiled file.
	 */
	private const HEADER = <<<'TXT'
# Basic Firewall compiled configuration. DO NOT EDIT.
#
# This file is generated from the plugin's settings and is overwritten whenever
# they are saved, whenever a configuration is imported, and whenever the
# firewall is rebuilt. Anything you change here is lost on the next rebuild.
#
# It is a cache and is safe to delete. Do not commit it: it contains absolute
# paths specific to this environment.
TXT;

	/**
	 * Rebuild the compiled file.
	 *
	 * Never throws. A failure to compile must leave the site serving traffic and
	 * report the problem, not take the site down.
	 *
	 * @return array{written: bool, path: string, problems: list<string>, lint?: list<array{status: string, title: string, detail: string}>, lint_new?: list<array{status: string, title: string, detail: string}>}
	 */
	public function rebuild(): array {
		$paths = Plugin::instance()->paths();
		$path  = $paths->compiled_file();

		$problems = $paths->ensure();

		if ( array() !== $problems ) {
			$this->record_failure( $problems );

			return array(
				'written'  => false,
				'path'     => $path,
				'problems' => $problems,
			);
		}

		$compiler = new Config_Compiler();

		try {
			$compiled = $compiler->compile();
		} catch ( \Throwable $e ) {
			$problems = array(
				sprintf(
					/* translators: %s: error message. */
					__( 'The configuration could not be compiled: %s', 'basic-firewall' ),
					$e->getMessage()
				),
			);

			$this->record_failure( $problems );

			return array(
				'written'  => false,
				'path'     => $path,
				'problems' => $problems,
			);
		}

		$problems = $compiler->problems();
		$yaml     = self::HEADER . "\n\n" . Yaml::dump( $compiled, 10, 2, Yaml::DUMP_MULTI_LINE_LITERAL_BLOCK );

		if ( ! $this->write_atomically( $path, $yaml ) ) {
			$problems[] = sprintf(
				/* translators: %s: file path. */
				__( 'The compiled configuration could not be written to %s.', 'basic-firewall' ),
				$path
			);

			$this->record_failure( $problems );

			return array(
				'written'  => false,
				'path'     => $path,
				'problems' => $problems,
			);
		}

		/*
		 * The library's lint over the file just written (#72), and which of
		 * its findings this rebuild introduced. Nothing is new on the first
		 * lint a site has, so an upgrade does not report every warning a site
		 * already had as though its last save caused it.
		 */
		$previous = get_option( self::META_OPTION, array() );
		$previous = is_array( $previous ) && is_array( $previous['lint'] ?? null ) ? $previous['lint'] : null;
		$lint     = Config_Lint::file( $path );

		$this->record_meta( $compiler, $problems, $compiled, $yaml, $lint );
		$this->write_runtime( $compiler->runtime() );

		/**
		 * Fires after the compiled configuration has been written.
		 *
		 * @param string       $path     Path of the compiled file.
		 * @param list<string> $problems Problems encountered while compiling.
		 */
		do_action( 'basic_firewall_compiled', $path, $problems );

		return array(
			'written'  => true,
			'path'     => $path,
			'problems' => $problems,
			'lint'     => $lint,
			'lint_new' => null === $previous ? array() : Config_Lint::introduced( $previous, $lint ),
		);
	}

	/**
	 * Write a file atomically.
	 *
	 * @param string $path     Destination.
	 * @param string $contents What to write.
	 */
	private function write_atomically( string $path, string $contents ): bool {
		$directory = dirname( $path );

		if ( ! is_dir( $directory ) && ! wp_mkdir_p( $directory ) ) {
			return false;
		}

		// Same directory: rename() is only atomic within one filesystem.
		$temporary = tempnam( $directory, 'bfw' );

		if ( false === $temporary ) {
			return false;
		}

		if ( false === file_put_contents( $temporary, $contents ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			wp_delete_file( $temporary );

			return false;
		}

		// tempnam() creates at 0600, which the web server may not be able to read
		// back if the rebuild ran as a different user under WP-CLI.
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions -- WP_Filesystem cannot be relied on here, and a failure to widen permissions is not fatal.
		@chmod( $temporary, 0644 );

		/*
		 * rename() rather than WP_Filesystem::move(), deliberately: this is the
		 * atomic step. WP_Filesystem offers no guarantee of atomicity, and a
		 * half-written compiled file is a partial rule set that enforces less
		 * than it claims to.
		 */
		// phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
		if ( ! rename( $temporary, $path ) ) {
			wp_delete_file( $temporary );

			return false;
		}

		return true;
	}

	/**
	 * Record a rebuild that did not replace the compiled file.
	 *
	 * The file on disk is still the last one that was written, and the
	 * runtime goes on reading it -- so the injection paths, the cache pool
	 * paths and both sidecars have to go on describing *that* file. This used
	 * to overwrite them with an empty list, or with the lists of the compile
	 * that failed to land: a site on database storage then evaluated the old
	 * file with no credentials injected, and its storage failed open, until
	 * somebody noticed the rebuild error and fixed its cause.
	 *
	 * Only `written` and `problems` change, and `failed_at` is added, so the
	 * screens still report the failure; `compiled_at` goes on saying when the
	 * file in force was written.
	 *
	 * @param list<string> $problems Why the rebuild failed.
	 */
	private function record_failure( array $problems ): void {
		$meta = $this->meta();

		$meta['written']   = false;
		$meta['problems']  = $problems;
		$meta['failed_at'] = time();

		update_option( self::META_OPTION, $meta, false );
	}

	/**
	 * Record a compile whose file was written.
	 *
	 * @param Config_Compiler                                            $compiler The compile.
	 * @param list<string>                                               $problems Problems encountered.
	 * @param array<string, mixed>                                       $compiled What was written, advanced YAML included.
	 * @param string                                                     $yaml     The file's contents, exactly as written.
	 * @param list<array{status: string, title: string, detail: string}> $lint The library's lint of the file.
	 */
	private function record_meta( Config_Compiler $compiler, array $problems, array $compiled = array(), string $yaml = '', array $lint = array() ): void {
		$connection_paths = $compiler->connection_paths();
		$redis_auth_paths = $compiler->redis_auth_paths();

		$this->write_connection_paths( $connection_paths );
		$this->write_redis_auth_paths( $redis_auth_paths );

		update_option(
			self::META_OPTION,
			array(
				'connection_paths'   => $connection_paths,

				/*
				 * Where BASIC_FIREWALL_REDIS_PASSWORD belongs, and whether it
				 * was defined when the file was written -- which is whether
				 * the file holds a Redis password or leaves it to be
				 * injected. Site Health compares that with now.
				 */
				'redis_auth_paths'   => $redis_auth_paths,
				'redis_constant'     => Redis_Password::is_overridden(),

				/*
				 * Where the object cache belongs, if the site chose it. Kept in
				 * the option and not beside the compiled file like the
				 * connection paths: the object cache does not exist on the
				 * wp-config.php path, so nothing there could use them.
				 */
				'cache_pool_paths'   => $compiler->cache_pool_paths(),
				'verify_cache_paths' => $compiler->verify_cache_paths(),
				'written'            => true,
				'problems'           => $problems,

				// The library's lint of this file. See rebuild().
				'lint'               => $lint,
				'compiled_at'        => time(),
				'plugin_version'     => BASIC_FIREWALL_VERSION,

				/*
				 * The pass cookie the file names, read back after the advanced
				 * YAML has had its say. The runner sets the cookie on a solved
				 * challenge from this rather than from settings, so the name it
				 * issues is the one the library then looks for, even if the
				 * settings changed since the file was written (#35). Absent
				 * when no challenge is compiled.
				 */
				'pass_cookie'        => self::compiled_pass_cookie( $compiled ),

				// And its path, for the marker set beside it (library 2.40.0).
				'pass_path'          => is_string( $compiled['challenge']['cookie_path'] ?? null ) ? $compiled['challenge']['cookie_path'] : '/',

				/*
				 * What was written, for Diagnostics to compare each web
				 * request's view of the file against (#41). The compile may
				 * run in one container and every web request in others; a
				 * web container reading a file whose hash is not this one is
				 * reading a stale copy. The mode is the file's own, after the
				 * advanced YAML and BASIC_FIREWALL_MODE have had their say,
				 * which is the mode a firewall built from it should be in.
				 */
				'hash'               => '' === $yaml ? null : substr( hash( 'sha256', $yaml ), 0, 12 ),
				'mode'               => is_string( $compiled['global']['mode'] ?? null ) ? $compiled['global']['mode'] : null,
			),
			false
		);
	}

	/**
	 * The pass cookie name a compiled configuration names, if it has one.
	 *
	 * @param array<string, mixed> $compiled The compiled configuration.
	 */
	private static function compiled_pass_cookie( array $compiled ): ?string {
		$name = is_array( $compiled['challenge'] ?? null ) ? ( $compiled['challenge']['cookie_name'] ?? null ) : null;

		return is_string( $name ) && '' !== $name ? $name : null;
	}

	/**
	 * Mirror the connection paths into the private directory.
	 *
	 * The normal path reads this list from an option. The wp-config.php path
	 * runs before WordPress exists and has no options, so without a copy on
	 * disk it could not inject credentials and database-backed block storage
	 * fell open there. The file carries path strings only -- `[storage][...]`
	 * and the like -- and never a credential, so the invariant that no password
	 * reaches disk is unchanged.
	 *
	 * A failure to write is not fatal: the early path then finds no file and
	 * behaves as it did before, which Site Health reports.
	 *
	 * @param list<string> $connection_paths Where credentials must be injected.
	 */
	private function write_connection_paths( array $connection_paths ): void {
		$path = Plugin::instance()->paths()->connection_paths_file();

		if ( array() === $connection_paths ) {
			if ( file_exists( $path ) ) {
				wp_delete_file( $path );
			}

			return;
		}

		$json = wp_json_encode( array_values( $connection_paths ) );

		if ( is_string( $json ) ) {
			$this->write_atomically( $path, $json );
		}
	}

	/**
	 * Mirror the Redis auth paths into the private directory.
	 *
	 * For the wp-config.php path, which injects BASIC_FIREWALL_REDIS_PASSWORD
	 * at these paths and cannot read the option. Paths and ACL usernames only,
	 * never a password. Removed when there is no Redis connection.
	 *
	 * @param array<string, string> $paths Property-access path => username.
	 */
	private function write_redis_auth_paths( array $paths ): void {
		$path = Plugin::instance()->paths()->redis_auth_paths_file();

		if ( array() === $paths ) {
			if ( file_exists( $path ) ) {
				wp_delete_file( $path );
			}

			return;
		}

		$json = wp_json_encode( $paths );

		if ( is_string( $json ) ) {
			$this->write_atomically( $path, $json );
		}
	}

	/**
	 * Mirror what the wp-config.php path needs into the runtime sidecar.
	 *
	 * Only after the compiled file itself was written, so the two always
	 * describe the same configuration. Removed when everything in it is a
	 * default, which is what the bootstrap assumes when the file is absent --
	 * so most sites never have one and never pay to read it.
	 *
	 * A failure to write is not fatal, and not silent either: the compiled
	 * file carries `mode: disabled` for a firewall switched off, so the part
	 * that matters most still holds without this file.
	 *
	 * @param array<string, mixed> $runtime See Config_Compiler::runtime().
	 */
	private function write_runtime( array $runtime ): void {
		$path = Plugin::instance()->paths()->runtime_file();

		if ( Config_Compiler::RUNTIME_DEFAULTS === $runtime ) {
			if ( file_exists( $path ) ) {
				wp_delete_file( $path );
			}

			return;
		}

		$json = wp_json_encode( $runtime );

		if ( is_string( $json ) ) {
			$this->write_atomically( $path, $json );
		}
	}

	/**
	 * What the last compile recorded.
	 *
	 * @return array<string, mixed>
	 */
	public function meta(): array {
		$meta = get_option( self::META_OPTION, array() );

		return is_array( $meta ) ? $meta : array();
	}

	/**
	 * The name of the cookie a solved challenge's pass is issued in.
	 *
	 * What the last compile wrote, so the runner issues exactly the cookie the
	 * library reads. Worked out from settings only when the compiled file
	 * predates the record -- the first request after an update, before the
	 * rebuild that follows every upgrade -- or names no challenge at all.
	 */
	public function pass_cookie(): string {
		$name = $this->meta()['pass_cookie'] ?? null;

		if ( is_string( $name ) && '' !== $name ) {
			return $name;
		}

		return Pass_Cookie::name( (string) Plugin::instance()->settings()->get( 'challenge.cookie_name', '' ) );
	}

	/**
	 * The path the compiled file scopes the pass cookie to: `/` unless set.
	 */
	public function pass_path(): string {
		$path = $this->meta()['pass_path'] ?? null;

		return is_string( $path ) ? Pass_Cookie::path( $path ) : '/';
	}

	/**
	 * Where live credentials must be injected on every request.
	 *
	 * @return list<string>
	 */
	public function connection_paths(): array {
		$paths = $this->meta()['connection_paths'] ?? array();

		return is_array( $paths ) ? array_values( array_map( 'strval', $paths ) ) : array();
	}

	/**
	 * Where a Redis password belongs, with the username that goes with it.
	 *
	 * @return array<string, string>
	 */
	public function redis_auth_paths(): array {
		$paths = $this->meta()['redis_auth_paths'] ?? array();
		$clean = array();

		foreach ( is_array( $paths ) ? $paths : array() as $path => $username ) {
			if ( is_string( $path ) && '' !== $path ) {
				$clean[ $path ] = is_string( $username ) ? $username : '';
			}
		}

		return $clean;
	}

	/**
	 * Whether the file in force was written while the Redis password constant was defined.
	 */
	public function compiled_with_redis_constant(): bool {
		return true === ( $this->meta()['redis_constant'] ?? false );
	}

	/**
	 * Where an object cache pool for agent detection belongs.
	 *
	 * @return list<string>
	 */
	public function cache_pool_paths(): array {
		return $this->meta_list( 'cache_pool_paths' );
	}

	/**
	 * Where an object cache pool for reverse-DNS verdicts belongs.
	 *
	 * @return list<string>
	 */
	public function verify_cache_paths(): array {
		return $this->meta_list( 'verify_cache_paths' );
	}

	/**
	 * A list of strings out of the recorded metadata.
	 *
	 * @param string $key Metadata key.
	 *
	 * @return list<string>
	 */
	private function meta_list( string $key ): array {
		$list = $this->meta()[ $key ] ?? array();

		return is_array( $list ) ? array_values( array_map( 'strval', $list ) ) : array();
	}

	/**
	 * Whether a usable compiled file exists.
	 */
	public function exists(): bool {
		return is_readable( Plugin::instance()->paths()->compiled_file() );
	}

	/**
	 * The compiled file's contents, for the "view compiled configuration" screen.
	 */
	public function contents(): ?string {
		$path = Plugin::instance()->paths()->compiled_file();

		if ( ! is_readable( $path ) ) {
			return null;
		}

		$contents = file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- a local file, not a remote URL; WP_Filesystem is not loaded this early.

		return false === $contents ? null : $contents;
	}

	/**
	 * The compiled file as the Compiled screen shows it: every credential replaced.
	 *
	 * The file itself has to hold them -- the library reads it -- but a screen
	 * is somewhere else: it is screenshotted into tickets, shared over a
	 * shoulder and left open. So what is shown is the same tree, parsed and
	 * dumped again the way it was written, with each credential replaced by
	 * Secret_Paths::REDACTED. Null when there is no file, and false when it
	 * cannot be parsed: a file that cannot be parsed cannot be redacted, so
	 * it is not shown at all.
	 *
	 * @return string|false|null
	 */
	public function redacted_contents() {
		$contents = $this->contents();

		if ( null === $contents ) {
			return null;
		}

		try {
			$compiled = Yaml::parse( $contents );
		} catch ( \Throwable $e ) {
			return false;
		}

		if ( ! is_array( $compiled ) ) {
			return false;
		}

		$compiled = Secret_Paths::redact_compiled( $compiled, Plugin::instance()->settings()->all() );

		return self::HEADER . "\n\n" . Yaml::dump( $compiled, 10, 2, Yaml::DUMP_MULTI_LINE_LITERAL_BLOCK );
	}

	/**
	 * Delete the compiled file and its metadata.
	 */
	public function clear(): void {
		$path = Plugin::instance()->paths()->compiled_file();

		if ( is_readable( $path ) ) {
			wp_delete_file( $path );
		}

		foreach ( array( Plugin::instance()->paths()->connection_paths_file(), Plugin::instance()->paths()->redis_auth_paths_file(), Plugin::instance()->paths()->runtime_file() ) as $sidecar ) {
			if ( file_exists( $sidecar ) ) {
				wp_delete_file( $sidecar );
			}
		}

		delete_option( self::META_OPTION );
	}
}
