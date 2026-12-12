<?php
/**
 * The ALTCHA widget the plugin ships.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Tests\unit;

use Kanopi\BasicFirewall\Challenge\Altcha_Widget;
use Kanopi\Firewall\Challenge\AltchaChallengeProvider;
use PHPUnit\Framework\TestCase;

/**
 * The bundled widget is there, is the version the library pins, and is digested correctly.
 *
 * @covers \Kanopi\BasicFirewall\Challenge\Altcha_Widget
 */
final class AltchaWidgetTest extends TestCase {

	/**
	 * The file and its licence ship with the plugin.
	 */
	public function test_the_widget_and_its_licence_ship(): void {
		$this->assertTrue( Altcha_Widget::available() );
		$this->assertFileExists( dirname( Altcha_Widget::path() ) . '/LICENSE.txt' );
		$this->assertStringContainsString( 'export', (string) file_get_contents( Altcha_Widget::path() ), 'Not the ES module the library loads with type="module".' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local file the plugin ships.
	}

	/**
	 * The shipped version is the one the library pins, so a library upgrade that moves it fails here.
	 */
	public function test_the_version_is_the_one_the_library_pins(): void {
		$this->assertMatchesRegularExpression( '#/altcha@([0-9.]+)/#', AltchaChallengeProvider::DEFAULT_WIDGET_SRC );

		preg_match( '#/altcha@([0-9.]+)/#', AltchaChallengeProvider::DEFAULT_WIDGET_SRC, $pinned );

		$this->assertSame(
			$pinned[1],
			Altcha_Widget::VERSION,
			'kanopi/firewall now pins a different ALTCHA widget. Replace assets/vendor/altcha/altcha.js with dist/altcha.js from that npm version, and its LICENSE.txt, and update Altcha_Widget::VERSION.'
		);
	}

	/**
	 * The digest is the file's own, in SRI form.
	 */
	public function test_the_integrity_digest_is_the_files(): void {
		$expected = 'sha384-' . base64_encode( hash( 'sha384', (string) file_get_contents( Altcha_Widget::path() ), true ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- the SRI format.

		$this->assertSame( $expected, Altcha_Widget::integrity() );
	}
}
