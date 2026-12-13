<?php
/**
 * The rules listing is the compiled configuration, not the Rules screen.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Tests\integration;

use Kanopi\BasicFirewall\Compiler\Compiled_Rules;
use Kanopi\BasicFirewall\Plugin;

/**
 * Advanced YAML and preset rules are listed, with their source (#96).
 *
 * `wp basic-firewall rules` read the settings: it never listed a plugin
 * written in the Advanced YAML, and when a `plugins:` list there replaced the
 * Rules screen's rules it went on listing those as running.
 *
 * @covers \Kanopi\BasicFirewall\Compiler\Compiled_Rules
 * @covers \Kanopi\BasicFirewall\Compiler\Evaluation_Order
 */
final class CompiledRulesListingTest extends Honoured_Settings {

	/**
	 * Start every test from the shipped presets.
	 */
	protected function setUp(): void {
		parent::setUp();

		Plugin::instance()->presets()->reset();
	}

	/**
	 * A `plugins:` list in the Advanced YAML is all that runs, and is labelled so.
	 */
	public function test_an_advanced_yaml_plugins_list_replaces_the_rules(): void {
		$this->build(
			array(
				'rules'         => array( $this->screen_rule( 'screen-rule' ) ),
				'advanced_yaml' => "plugins:\n  - plugin: Kanopi\\Firewall\\Plugins\\Url\n    response: block\n    weight: 5\n    metadata:\n      name: yaml-rule\n      record: false\n      rules:\n        - { variable: path, operator: contains, value: /yaml-probe }\n",
			)
		);

		$listing = Compiled_Rules::read();

		$this->assertNull( $listing['error'] );
		$this->assertTrue( $listing['replaced'] );
		$this->assertSame( array( 'yaml-rule' ), $this->names( $listing ) );
		$this->assertSame( array( Compiled_Rules::SOURCE_ADVANCED ), array_column( $listing['entries'], 'source' ) );
		$this->assertSame( array(), $listing['warnings'] );
	}

	/**
	 * Without a `plugins:` list the screen's rules run, and a legacy section adds to them.
	 */
	public function test_screen_rules_and_advanced_yaml_additions_are_both_listed(): void {
		$this->build(
			array(
				'rules'         => array( $this->screen_rule( 'screen-rule' ) ),
				'advanced_yaml' => "bypass:\n  Kanopi\\Firewall\\Plugins\\Url:\n    priority: -5\n    metadata:\n      name: legacy-allow\n      rules:\n        - { variable: path, operator: equals, value: /healthz }\n",
			)
		);

		$listing = Compiled_Rules::read();

		$this->assertFalse( $listing['replaced'] );
		$this->assertSame( array( 'legacy-allow', 'screen-rule' ), $this->names( $listing ), 'The allow is consulted first.' );
		$this->assertSame(
			array( Compiled_Rules::SOURCE_ADVANCED, Compiled_Rules::SOURCE_RULES ),
			array_column( $listing['entries'], 'source' )
		);
		$this->assertSame( array( 1, 2 ), array_column( $listing['entries'], 'position' ) );
		$this->assertSame( array(), $listing['warnings'] );
	}

	/**
	 * A preset's rules come from its include, and are named after it.
	 */
	public function test_preset_rules_are_listed_under_the_preset(): void {
		$this->build(
			array(
				'rules'   => array( $this->screen_rule( 'screen-rule' ) ),
				'presets' => array( 'headless-browsers' ),
			)
		);

		$listing = Compiled_Rules::read();
		$sources = array_combine( $this->names( $listing ), array_column( $listing['entries'], 'source' ) );

		$this->assertSame( Compiled_Rules::SOURCE_RULES, $sources['screen-rule'] ?? null );
		$this->assertSame( 'preset:headless-browsers', $sources['headless-browsers'] ?? null );
		$this->assertSame( array(), $listing['warnings'] );
	}

	/**
	 * Entry names in listed order.
	 *
	 * @param array{entries: list<array{plugin: array<string, mixed>}>} $listing The listing.
	 *
	 * @return list<string>
	 */
	private function names( array $listing ): array {
		return array_map(
			static fn ( array $entry ): string => (string) ( $entry['plugin']['metadata']['name'] ?? '' ),
			$listing['entries']
		);
	}

	/**
	 * A block rule on the Rules screen.
	 *
	 * @param string $id Identifier.
	 *
	 * @return array<string, mixed>
	 */
	private function screen_rule( string $id ): array {
		return $this->rule( $id, 'url', array( 'conditions' => array( self::condition( 'path', 'contains', '/' . $id ) ) ), array( 'weight' => 10 ) );
	}
}
