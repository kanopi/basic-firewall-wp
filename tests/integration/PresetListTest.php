<?php
/**
 * Presets the library ships that would do nothing, or the wrong thing, here.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Tests\integration;

use Kanopi\BasicFirewall\Plugin;
use Kanopi\Firewall\Utility\Config;

/**
 * Retired and challenge-only presets are named, not offered, and never compiled.
 *
 * The preset list offers every file in the library's presets directory. Two
 * that kanopi/firewall 2.39.0 ships should not be offered:
 *
 * - `logging-pantheon.yml` is retired (kanopi/firewall#500). It configures
 *   nothing, and each load records a warning (#76).
 * - `challenge-pantheon.yml` sets only `challenge.provider` and
 *   `challenge.cookie_name`. An include overrides the file that includes it,
 *   so it would replace the Challenge screen's values without the screen
 *   showing it (#77).
 *
 * @covers \Kanopi\BasicFirewall\Preset_Library
 */
final class PresetListTest extends Honoured_Settings {

	/**
	 * Forget presets resolved by an earlier test.
	 */
	protected function setUp(): void {
		parent::setUp();

		Plugin::instance()->presets()->reset();
	}

	/**
	 * Neither is offered, both are named with a reason, and a new rule set still is.
	 */
	public function test_retired_and_challenge_only_presets_are_named_not_offered(): void {
		$presets = Plugin::instance()->presets();

		$this->assertArrayHasKey( 'logging-pantheon', $presets->all(), 'The library no longer ships logging-pantheon.yml, so this test checks nothing.' );
		$this->assertArrayHasKey( 'challenge-pantheon', $presets->all(), 'The library no longer ships challenge-pantheon.yml, so this test checks nothing.' );

		$applicable = $presets->applicable();

		$this->assertArrayNotHasKey( 'logging-pantheon', $applicable );
		$this->assertArrayNotHasKey( 'challenge-pantheon', $applicable );
		$this->assertArrayHasKey( 'headless-browsers', $applicable, 'A preset that adds rules was withheld.' );
		// Withheld too since #86: it overrides the Storage screen the same way. See StoragePresetConversionTest.
		$this->assertArrayNotHasKey( 'storage-pantheon', $applicable );

		$incompatible = $presets->incompatible();

		$this->assertStringContainsString( 'retired', $incompatible['logging-pantheon'] ?? '' );
		$this->assertStringContainsString( 'DatabaseHandler', $incompatible['logging-pantheon'] ?? '', 'The library\'s own note was not passed on.' );
		$this->assertStringContainsString( 'Challenge screen', $incompatible['challenge-pantheon'] ?? '' );
	}

	/**
	 * A site that already had them enabled compiles without them, and is told why.
	 */
	public function test_an_enabled_retired_or_challenge_only_preset_is_left_out_of_the_compiled_file(): void {
		Config::clearLoadErrors();

		$this->build( array( 'presets' => array( 'logging-pantheon', 'challenge-pantheon', 'headless-browsers' ) ) );

		$included = array_map( static fn ( string $path ): string => basename( $path, '.yml' ), (array) ( $this->compiled['configs'] ?? array() ) );

		$this->assertSame( array( 'headless-browsers' ), $included );

		$problems = implode( "\n", $this->problems );

		$this->assertStringContainsString( '"logging-pantheon" was not enabled', $problems );
		$this->assertStringContainsString( '"challenge-pantheon" was not enabled', $problems );

		$this->assertSame(
			array(),
			array_filter( Config::getLoadWarnings(), static fn ( $warning ): bool => false !== strpos( (string) wp_json_encode( $warning ), 'retired' ) ),
			'The retired preset still reached the library.'
		);
	}
}
