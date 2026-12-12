<?php
/**
 * ALTCHA, the default challenge, loads its widget from this plugin.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Tests\integration;

use Kanopi\BasicFirewall\Challenge\Altcha_Widget;
use Kanopi\BasicFirewall\Plugin;
use Kanopi\BasicFirewall\Support\Schema;
use Kanopi\Firewall\Exception\ChallengeRequiredException;
use Kanopi\Firewall\Firewall;
use Symfony\Component\HttpFoundation\Request;

/**
 * ALTCHA is the default, and the interstitial loads the bundled widget, not jsDelivr.
 *
 * The library's ALTCHA provider loads its widget from jsDelivr unless told
 * otherwise. As the plugin's default challenge (#80), that would put a third
 * party on every new site's challenge page, so the compiler points it at the
 * copy the plugin ships whenever the Challenge screen names no URL.
 *
 * @covers \Kanopi\BasicFirewall\Compiler\Config_Compiler
 * @covers \Kanopi\BasicFirewall\Challenge\Altcha_Widget
 */
final class AltchaBundledWidgetTest extends Honoured_Settings {

	/**
	 * A new install challenges with ALTCHA, and its page loads the plugin's copy.
	 */
	public function test_the_default_challenge_loads_the_bundled_widget(): void {
		$this->assertSame( 'altcha', Schema::defaults()['challenge']['provider'] );

		$firewall = $this->build( $this->challenge_settings( array() ) );

		$options = $this->compiled['challenge']['provider_options']['altcha'] ?? array();

		$this->assertSame( 'altcha', $this->compiled['challenge']['provider'] ?? null );
		$this->assertSame( Altcha_Widget::url(), $options['widget_src'] ?? null );
		$this->assertStringStartsWith( '/', (string) $options['widget_src'], 'The widget URL is not root-relative.' );
		$this->assertStringEndsWith( '/' . Altcha_Widget::FILE, (string) $options['widget_src'] );
		$this->assertSame( Altcha_Widget::integrity(), $options['widget_integrity'] ?? null );

		$page = $this->interstitial( $firewall );

		$this->assertStringContainsString( 'src="' . Altcha_Widget::url() . '"', $page );
		$this->assertStringContainsString( 'integrity="' . Altcha_Widget::integrity() . '"', $page );
		$this->assertStringNotContainsString( 'jsdelivr', $page, 'The interstitial still loads the widget from a third party.' );

		// And the browser can fetch it from there.
		$response = wp_remote_get( home_url( Altcha_Widget::url() ), array( 'timeout' => 10 ) );

		if ( is_wp_error( $response ) ) {
			$this->markTestIncomplete( 'The site could not be reached over HTTP to fetch the widget: ' . $response->get_error_message() );
		}

		$this->assertSame( 200, wp_remote_retrieve_response_code( $response ) );
		$this->assertSame( (string) file_get_contents( Altcha_Widget::path() ), wp_remote_retrieve_body( $response ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local file the plugin ships.
	}

	/**
	 * A widget URL of the admin's own is used as entered, with only their own digest.
	 */
	public function test_a_widget_url_of_your_own_is_left_alone(): void {
		$this->build(
			$this->challenge_settings(
				array(
					'widget_src' => 'https://cdn.example.com/altcha.js',
				)
			)
		);

		$options = $this->compiled['challenge']['provider_options']['altcha'] ?? array();

		$this->assertSame( 'https://cdn.example.com/altcha.js', $options['widget_src'] ?? null );
		$this->assertArrayNotHasKey( 'widget_integrity', $options, 'The bundled file\'s digest was attached to someone else\'s URL.' );
	}

	/**
	 * Settings with a challenge rule and the given ALTCHA options, provider left to the default.
	 *
	 * @param array<string, string> $altcha Stored ALTCHA options.
	 *
	 * @return array<string, mixed>
	 */
	private function challenge_settings( array $altcha ): array {
		return array(
			'challenge' => array(
				'provider_options' => array( 'altcha' => $altcha ),
			),
			'rules'     => array(
				array(
					'id'       => 'altcha_widget_challenge',
					'type'     => 'url',
					'label'    => 'ALTCHA widget challenge',
					'enabled'  => true,
					'response' => 'challenge',
					'settings' => array(
						'match_type' => 'any',
						'conditions' => array(
							array(
								'variable' => 'path',
								'operator' => 'equals',
								'value'    => '/bfw-altcha-widget',
							),
						),
					),
				),
			),
		);
	}

	/**
	 * The interstitial a matching request is served.
	 *
	 * @param Firewall $firewall The compiled firewall.
	 */
	private function interstitial( Firewall $firewall ): string {
		$request = Request::create( '/bfw-altcha-widget' );

		try {
			$firewall->evaluate( $request );
		} catch ( ChallengeRequiredException $challenge ) {
			return $challenge->renderInterstitial( $request );
		}

		$this->fail( 'The matching request was not challenged.' );
	}
}
