<?php
/**
 * The ALTCHA widget this plugin ships, so the challenge needs no third party.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Challenge;

/**
 * Where the bundled ALTCHA widget is, and its integrity digest.
 *
 * The ALTCHA provider in kanopi/firewall loads its widget from jsDelivr unless told
 * otherwise. ALTCHA is the plugin's default challenge (#80), so leaving that
 * default in place would put a third-party script, and a request carrying
 * every challenged visitor's address, on every new site's challenge page. The
 * plugin ships the widget instead and compiles a `widget_src` pointing at it,
 * whenever the Challenge screen's *Widget script URL* is empty.
 *
 * The file is `dist/altcha.js` from the `altcha` npm package, at the version
 * the library pins in `AltchaChallengeProvider::DEFAULT_WIDGET_SRC`, unchanged,
 * with its MIT licence beside it. The library's URL is a file jsDelivr minifies
 * on the fly, which is not in the package. The ES module the library loads with
 * `type="module"` is. AltchaWidgetTest fails when the library pins a different
 * version, so the two cannot drift apart unnoticed.
 *
 * WordPress-free apart from url(), so the digest can be checked anywhere.
 */
final class Altcha_Widget {

	/**
	 * The `altcha` npm package version shipped.
	 */
	public const VERSION = '2.3.0';

	/**
	 * The widget, relative to the plugin's directory.
	 */
	public const FILE = 'assets/vendor/altcha/altcha.js';

	/**
	 * The widget's absolute path on disk.
	 */
	public static function path(): string {
		return dirname( __DIR__, 2 ) . '/' . self::FILE;
	}

	/**
	 * Whether the shipped file is there to point at.
	 *
	 * Missing only from a broken copy of the plugin. The compiler then leaves
	 * `widget_src` alone and the library falls back to its CDN, which works,
	 * rather than pointing every visitor at a 404.
	 */
	public static function available(): bool {
		return is_readable( self::path() );
	}

	/**
	 * The URL the visitor's browser loads it from, root-relative.
	 *
	 * Root-relative, so the compiled file works under every host name the site
	 * answers to: a platform domain and the live one, http and https. The
	 * interstitial is always served by this site, and sends no
	 * Content-Security-Policy that would need an origin.
	 */
	public static function url(): string {
		$main = defined( 'BASIC_FIREWALL_FILE' ) ? (string) BASIC_FIREWALL_FILE : dirname( __DIR__, 2 ) . '/basic-firewall.php';

		return wp_make_link_relative( plugins_url( self::FILE, $main ) );
	}

	/**
	 * The file's Subresource Integrity digest, worked out from the file itself.
	 *
	 * Computed rather than written down, so a digest in the source can never
	 * disagree with the file it describes. Only the compiler asks, so the cost
	 * of hashing 100 KB is paid on a compile, never on a request.
	 */
	public static function integrity(): string {
		$hash = hash_file( 'sha384', self::path(), true );

		return false === $hash ? '' : 'sha384-' . base64_encode( $hash ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- the SRI format is base64 by definition.
	}
}
