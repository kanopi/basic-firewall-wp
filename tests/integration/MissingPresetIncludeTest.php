<?php
/**
 * A preset include that names a missing file.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Tests\integration;

use Kanopi\BasicFirewall\Health\Site_Health;
use Kanopi\BasicFirewall\Plugin;
use Kanopi\Firewall\Utility\Config;

/**
 * Presets compile as portable paths, and a missing include is caught, not hit.
 *
 * From kanopi/firewall 2.39.0 an include naming a missing file is a load
 * error, which require_config, on by default here, turns into a refusal to
 * start (kanopi/firewall#516). The compiled file sits in the uploads directory,
 * which hosts copy between environments, so an absolute path into one
 * environment's plugin directory is exactly such an include in another (#81).
 *
 * @covers \Kanopi\BasicFirewall\Preset_Library::resolve_paths
 * @covers \Kanopi\BasicFirewall\Health\Site_Health::check
 */
final class MissingPresetIncludeTest extends Honoured_Settings {

	/**
	 * Forget presets resolved by an earlier test.
	 */
	protected function setUp(): void {
		parent::setUp();

		Plugin::instance()->presets()->reset();
	}

	/**
	 * A shipped preset compiles as `{presets_dir}/…`, and the library starts on it with the preset's rules.
	 */
	public function test_a_shipped_preset_compiles_as_a_presets_dir_path(): void {
		Config::clearLoadErrors();

		$this->build( array( 'presets' => array( 'headless-browsers' ) ) );

		$this->assertSame( array( '{presets_dir}/headless-browsers.yml' ), $this->compiled['configs'] ?? null );
		$this->assertSame( array(), Config::getLoadErrors(), 'The library could not load the include.' );

		$loaded = Config::load( array( Plugin::instance()->paths()->compiled_file() ) );
		$names  = array_map( static fn ( $plugin ): string => (string) ( $plugin['metadata']['name'] ?? '' ), (array) ( $loaded['plugins'] ?? array() ) );

		$this->assertContains( 'headless-browsers', $names, 'The preset\'s rule did not reach the library.' );
		$this->assertSame( 'good', Site_Health::check( 'compiled' )['status'] );
	}

	/**
	 * An enabled preset nobody provides any more is reported, and nothing missing is emitted.
	 */
	public function test_a_vanished_preset_is_reported_not_included(): void {
		$this->build( array( 'presets' => array( 'no-such-preset', 'headless-browsers' ) ) );

		$this->assertSame( array( '{presets_dir}/headless-browsers.yml' ), $this->compiled['configs'] ?? null );
		$this->assertStringContainsString( '"no-such-preset" is enabled, but', implode( "\n", $this->problems ) );
		$this->assertSame( 'critical', Site_Health::check( 'compiled' )['status'], 'A compile that dropped rules reported nothing.' );
	}

	/**
	 * A compiled file from another environment, naming its plugin directory, is caught by Site Health.
	 */
	public function test_a_compiled_file_with_another_environments_paths_is_flagged(): void {
		$this->build( array( 'presets' => array( 'headless-browsers' ) ) );

		$file     = Plugin::instance()->paths()->compiled_file();
		$original = (string) file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- the compiled file this test wrote.
		$foreign  = '/code/web/wp-content/plugins/basic-firewall/vendor/kanopi/firewall/presets/headless-browsers.yml';

		file_put_contents( $file, str_replace( '{presets_dir}/headless-browsers.yml', $foreign, $original ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- simulating a copied file.

		try {
			$result = Site_Health::check( 'compiled' );

			$this->assertSame( 'critical', $result['status'] );
			$this->assertStringContainsString( 'includes files that are not there', $result['label'] );
			$this->assertStringContainsString( $foreign, $result['description'] );
		} finally {
			file_put_contents( $file, $original ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- restoring it.
		}

		$this->assertSame( 'good', Site_Health::check( 'compiled' )['status'] );
	}
}
