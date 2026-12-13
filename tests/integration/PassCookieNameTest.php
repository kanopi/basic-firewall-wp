<?php
/**
 * The challenge pass cookie's name, as set on the Challenge screen (#35).
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Tests\integration;

use Kanopi\BasicFirewall\Admin\Screen\Challenge_Screen;
use Kanopi\BasicFirewall\Health\Site_Health;
use Kanopi\BasicFirewall\Plugin;
use Symfony\Component\Yaml\Yaml;

/**
 * The compiled file names the cookie set on the Challenge screen.
 *
 * Some hosts and edge caches only forward cookies whose names match their own
 * rules, so an admin may need a name other than the default. Whatever the
 * field holds is what the compiled file names and the runner issues.
 *
 * @covers \Kanopi\BasicFirewall\Challenge\Pass_Cookie
 * @covers \Kanopi\BasicFirewall\Compiler\Config_Compiler
 * @covers \Kanopi\BasicFirewall\Compiler\Compiled_Config_Cache
 * @covers \Kanopi\BasicFirewall\Admin\Screen\Challenge_Screen
 */
final class PassCookieNameTest extends Settings_Snapshot {

	/**
	 * A name other than the default.
	 */
	private const CUSTOM = 'STYXKEY_bfw_pass';

	/**
	 * The redirect filter a submission adds, removed afterwards.
	 *
	 * @var callable|null
	 */
	private $redirect_filter = null;

	/**
	 * Remove the redirect filter, and the request globals a submission set.
	 */
	protected function tearDown(): void {
		if ( null !== $this->redirect_filter ) {
			remove_filter( 'wp_redirect', $this->redirect_filter );
		}

		$_POST = array();

		parent::tearDown();
	}

	/**
	 * The compiled name for each stored name.
	 */
	public function test_the_compiled_cookie_name_is_the_stored_one(): void {
		$cases = array(
			'bfw_pass'   => 'bfw_pass',
			self::CUSTOM => self::CUSTOM,
			' my_pass '  => 'my_pass',
			''           => 'bfw_pass',
			'not a name' => 'bfw_pass',
		);

		foreach ( $cases as $stored => $expected ) {
			$this->given_challenge( (string) $stored );

			$label = 'stored "' . $stored . '"';

			$this->assertSame( $expected, $this->compiled()['challenge']['cookie_name'] ?? null, $label . ': the compiled file names the wrong cookie.' );
			$this->assertSame( $expected, Plugin::instance()->compiled()->pass_cookie(), $label . ': the runner would set a different cookie.' );
		}
	}

	/**
	 * The default, with no name stored at all, is still written out explicitly.
	 */
	public function test_the_default_is_written_out(): void {
		$this->given_challenge( null );

		$this->assertStringContainsString( 'cookie_name: bfw_pass', (string) Plugin::instance()->compiled()->contents() );
	}

	/**
	 * On Pantheon the default compiles prefixed, and Site Health catches a name the CDN strips (#78).
	 *
	 * @covers \Kanopi\BasicFirewall\Health\Site_Health::check
	 */
	public function test_on_pantheon_the_pass_cookie_is_one_the_cdn_forwards(): void {
		require_once ABSPATH . 'wp-admin/includes/template.php';

		$this->assertSame( 'good', Site_Health::check( 'pass_cookie' )['status'], 'Off Pantheon, the check judged a host it knows nothing about.' );

		putenv( 'PANTHEON_ENVIRONMENT=dev' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_putenv -- the environment is how Pantheon is detected.

		try {
			$this->given_challenge( 'bfw_pass' );

			$this->assertSame( self::CUSTOM, $this->compiled()['challenge']['cookie_name'] ?? null, 'The stored default compiled unprefixed on Pantheon.' );
			$this->assertSame( self::CUSTOM, Plugin::instance()->compiled()->pass_cookie(), 'The runner would set a different cookie.' );
			$this->assertSame( self::CUSTOM, self::field_value( $this->render_screen(), 'cookie_name' ), 'The screen does not show the name in use.' );

			// Forwarded, but sent with every page, so it splits the CDN's cache (kanopi/firewall#514).
			$this->assertSame( 'recommended', Site_Health::check( 'pass_cookie' )['status'], 'A pass sent with every page on Pantheon was not flagged.' );

			$this->given_challenge( 'bfw_pass', '/search' );

			$this->assertSame( 'good', Site_Health::check( 'pass_cookie' )['status'], 'A scoped pass was still flagged.' );

			$this->given_challenge( 'my_pass' );

			$result = Site_Health::check( 'pass_cookie' );

			$this->assertSame( 'critical', $result['status'] );
			$this->assertStringContainsString( 'my_pass', $result['label'] );
		} finally {
			putenv( 'PANTHEON_ENVIRONMENT' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_putenv -- undoing what the test set.
		}
	}

	/**
	 * The Challenge screen round-trips the field.
	 */
	public function test_the_challenge_screen_round_trips_the_field(): void {
		require_once ABSPATH . 'wp-admin/includes/template.php';

		$this->given_challenge( 'bfw_pass' );
		$this->assertSame( 'bfw_pass', self::field_value( $this->render_screen(), 'cookie_name' ) );

		$this->submit( self::CUSTOM );

		$this->assertSame( self::CUSTOM, Plugin::instance()->settings()->get( 'challenge.cookie_name' ) );
		$this->assertSame( self::CUSTOM, Plugin::instance()->compiled()->pass_cookie(), 'Saving did not recompile with the new name.' );
		$this->assertSame( self::CUSTOM, self::field_value( $this->render_screen(), 'cookie_name' ) );
	}

	/**
	 * An empty or malformed name is refused, and nothing is saved.
	 */
	public function test_the_challenge_screen_refuses_an_unusable_name(): void {
		$this->given_challenge( self::CUSTOM );

		foreach ( array( '', '   ', 'has space', 'a;b' ) as $posted ) {
			$this->submit( $posted );

			$this->assertSame( self::CUSTOM, Plugin::instance()->settings()->get( 'challenge.cookie_name' ), '"' . $posted . '" was saved.' );

			$queue = (array) get_transient( 'basic_firewall_notices_' . get_current_user_id() );
			$last  = end( $queue );

			$this->assertIsArray( $last, '"' . $posted . '" was refused without a notice.' );
			$this->assertSame( 'error', $last['type'] );
			$this->assertStringContainsString( 'Nothing was saved', $last['message'] );
		}
	}

	/**
	 * The cookie path is compiled, and recorded for both evaluation paths (library 2.40.0).
	 */
	public function test_the_cookie_path_is_compiled_and_recorded(): void {
		$cases = array(
			'/search/'  => '/search',
			'/search'   => '/search',
			'/'         => null,
			''          => null,
			'no-slash'  => null,
			'/a b'      => null,
			'/a;Secure' => null,
		);

		foreach ( $cases as $stored => $expected ) {
			$this->given_challenge( 'bfw_pass', (string) $stored );

			$label = 'stored "' . $stored . '"';

			$this->assertSame( $expected, $this->compiled()['challenge']['cookie_path'] ?? null, $label . ': wrong compiled path.' );
			$this->assertSame( $expected ?? '/', Plugin::instance()->compiled()->pass_path(), $label . ': the runner would set the marker under another path.' );

			$runtime = Plugin::instance()->paths()->runtime_file();
			$sidecar = is_readable( $runtime ) ? (array) json_decode( (string) file_get_contents( $runtime ), true ) : array(); // phpcs:ignore WordPress.WP.AlternativeFunctions -- a local file.

			$this->assertSame( $expected ?? '/', $sidecar['pass_path'] ?? '/', $label . ': the wp-config.php path would set the marker under another path.' );
		}

		$this->given_challenge( 'bfw_pass', 'no-slash' );

		$this->assertNotEmpty(
			array_filter( (array) get_option( 'basic_firewall_compiled_meta', array() )['problems'] ?? array(), static fn ( $problem ): bool => false !== strpos( (string) $problem, 'no-slash' ) ),
			'An unusable stored path was dropped without saying so.'
		);
	}

	/**
	 * The Challenge screen round-trips the path, and refuses one the library would not start with.
	 */
	public function test_the_challenge_screen_round_trips_the_path(): void {
		require_once ABSPATH . 'wp-admin/includes/template.php';

		$this->given_challenge( 'bfw_pass' );
		$this->assertSame( '/', self::field_value( $this->render_screen(), 'cookie_path' ) );

		$this->submit( 'bfw_pass', '/search' );

		$this->assertSame( '/search', Plugin::instance()->settings()->get( 'challenge.cookie_path' ) );
		$this->assertSame( '/search', Plugin::instance()->compiled()->pass_path(), 'Saving did not recompile with the new path.' );
		$this->assertSame( '/search', self::field_value( $this->render_screen(), 'cookie_path' ) );

		foreach ( array( 'search', '/a b', '/a,b' ) as $posted ) {
			$this->submit( 'bfw_pass', $posted );

			$this->assertSame( '/search', Plugin::instance()->settings()->get( 'challenge.cookie_path' ), '"' . $posted . '" was saved.' );
		}
	}

	/**
	 * Store a challenge configuration with a secret and a rule, and compile it.
	 *
	 * @param string|null $cookie_name Stored `challenge.cookie_name`; null stores none.
	 * @param string|null $cookie_path Stored `challenge.cookie_path`; null stores none.
	 */
	private function given_challenge( ?string $cookie_name, ?string $cookie_path = null ): void {
		$challenge = array(
			'provider' => 'math',
			'secret'   => str_repeat( 'pass-cookie-secret-', 2 ),
		);

		if ( null !== $cookie_name ) {
			$challenge['cookie_name'] = $cookie_name;
		}

		if ( null !== $cookie_path ) {
			$challenge['cookie_path'] = $cookie_path;
		}

		$this->given_settings(
			array(
				'challenge' => $challenge,
				'presets'   => array(),
				'rules'     => array(
					array(
						'id'       => 'pass_cookie_challenge',
						'type'     => 'url',
						'label'    => 'Pass cookie challenge',
						'enabled'  => true,
						'response' => 'challenge',
						'settings' => array(
							'match_type' => 'any',
							'conditions' => array(
								array(
									'variable' => 'path',
									'operator' => 'equals',
									'value'    => '/bfw-pass-cookie',
								),
							),
						),
					),
				),
			)
		);

		$result = Plugin::instance()->compiled()->rebuild();

		$this->assertTrue( $result['written'], 'The fixture did not compile.' );
	}

	/**
	 * Post the Challenge screen with the given cookie name.
	 *
	 * @param string $cookie_name Posted `cookie_name`.
	 * @param string $cookie_path Posted `cookie_path`.
	 */
	private function submit( string $cookie_name, string $cookie_path = '/' ): void {
		$admins = get_users(
			array(
				'role'   => 'administrator',
				'number' => 1,
				'fields' => 'ID',
			)
		);

		if ( array() === $admins ) {
			$this->markTestSkipped( 'The site has no administrator to act as.' );
		}

		wp_set_current_user( (int) $admins[0] );
		delete_transient( 'basic_firewall_notices_' . get_current_user_id() );

		$settings = Plugin::instance()->settings();

		$_POST = array(
			'basic_firewall_nonce' => wp_create_nonce( 'basic_firewall_basic-firewall-challenge' ),
			'provider'             => 'math',
			'path'                 => (string) $settings->get( 'challenge.path' ),
			'cookie_name'          => $cookie_name,
			'cookie_path'          => $cookie_path,
			'header_name'          => (string) $settings->get( 'challenge.header_name' ),
			'audience'             => (string) $settings->get( 'challenge.audience' ),
			'ttl'                  => (string) $settings->get( 'challenge.ttl' ),
		);

		if ( null === $this->redirect_filter ) {
			$this->redirect_filter = static function (): void {
				throw new \RuntimeException( 'redirected' );
			};

			add_filter( 'wp_redirect', $this->redirect_filter );
		}

		try {
			( new Challenge_Screen() )->handle();
			$this->fail( 'The screen did not redirect.' );
		} catch ( \RuntimeException $e ) {
			$this->assertSame( 'redirected', $e->getMessage() );
		}
	}

	/**
	 * The compiled file, parsed.
	 *
	 * @return array<string, mixed>
	 */
	private function compiled(): array {
		return (array) Yaml::parse( (string) Plugin::instance()->compiled()->contents() );
	}

	/**
	 * The value of the field with an id, wherever its attributes are.
	 *
	 * Read with the HTML API rather than matched as a string: WordPress
	 * nightly reorders the attributes of admin markup, so `id="…" value="…"`
	 * stopped appearing side by side although the field was unchanged.
	 *
	 * @param string $html The markup.
	 * @param string $id   The field's id.
	 */
	private static function field_value( string $html, string $id ): ?string {
		$tags = new \WP_HTML_Tag_Processor( $html );

		while ( $tags->next_tag( 'input' ) ) {
			if ( $id === $tags->get_attribute( 'id' ) ) {
				$value = $tags->get_attribute( 'value' );

				return is_string( $value ) ? $value : null;
			}
		}

		return null;
	}

	/**
	 * The Challenge screen's markup.
	 */
	private function render_screen(): string {
		ob_start();
		( new Challenge_Screen() )->render();

		return (string) ob_get_clean();
	}
}
