<?php
/**
 * An import that changes what the firewall enforces says so.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Tests\integration;

use Kanopi\BasicFirewall\Plugin;
use Kanopi\BasicFirewall\Transfer\Exporter;
use Kanopi\BasicFirewall\Transfer\Importer;

/**
 * A committed document goes stale, and importing it could switch enforcement off unseen (#73).
 *
 * @covers \Kanopi\BasicFirewall\Transfer\Importer
 */
final class ImportModeChangeTest extends Settings_Snapshot {

	/**
	 * The preview names a mode change and an off switch, and nothing else.
	 */
	public function test_the_preview_names_an_enforcement_change(): void {
		$this->given_settings(
			array(
				'enabled' => true,
				'global'  => array( 'mode' => 'block' ),
			)
		);

		$document = ( new Exporter() )->to_yaml();

		foreach ( array( 'merge', 'replace' ) as $import_mode ) {
			$this->assertNull( $this->change( $document, $import_mode ), $import_mode . ': the site\'s own document was reported as a change.' );

			$change = $this->change( str_replace( 'mode: block', 'mode: log', $document ), $import_mode );

			$this->assertSame(
				array(
					'mode_from'    => 'block',
					'mode_to'      => 'log',
					'enabled_from' => true,
					'enabled_to'   => true,
				),
				$change,
				$import_mode
			);
			$this->assertSame( 'This import changes the mode from block to log.', Importer::describe_enforcement_change( $change ) );
		}

		$off = $this->change( preg_replace( '/^(\s*)enabled: true$/m', '$1enabled: false', $document, 1 ), 'merge' );

		$this->assertIsArray( $off, 'Turning the firewall off was not reported.' );
		$this->assertStringContainsString( 'turns the firewall off', Importer::describe_enforcement_change( $off ) );
	}

	/**
	 * The enforcement change in a preview.
	 *
	 * @param string $document    The document.
	 * @param string $import_mode merge or replace.
	 *
	 * @return array<string, mixed>|null
	 */
	private function change( string $document, string $import_mode ): ?array {
		$preview = ( new Importer() )->preview( $document, $import_mode );

		$this->assertTrue( $preview['ok'], (string) $preview['error'] );

		$change = $preview['summary']['enforcement_change'] ?? null;

		return is_array( $change ) ? $change : null;
	}
}
