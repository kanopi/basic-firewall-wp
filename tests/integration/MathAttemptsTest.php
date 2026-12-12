<?php
/**
 * The arithmetic challenge's answer limit reaches the library.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Tests\integration;

use Kanopi\BasicFirewall\Admin\Screen\Challenge_Screen;
use Kanopi\BasicFirewall\Compiler\Library_Map;
use Kanopi\Firewall\Challenge\MathChallengeProvider;

/**
 * Library 2.40.0 lets one question take `max_attempts` answers (kanopi/firewall#511).
 *
 * Before, a question took any number, so a script could post every possible
 * sum against it. The default is three, and the Challenge screen sets it.
 * SiteSettingsHonouredTest::test_math_answer_limit proves the library reads it.
 *
 * @coversNothing
 */
final class MathAttemptsTest extends Honoured_Settings {

	/**
	 * A site that never set it gets the library's default, written out.
	 */
	public function test_the_default_is_the_libraries(): void {
		$this->build(
			array(
				'challenge' => array(
					'provider' => 'math',
					'secret'   => str_repeat( 'attempts-test-secret-', 3 ),
				),
				'rules'     => array( $this->challenge_rule() ),
			)
		);

		$this->assertSame( Library_Map::MATH_ATTEMPTS_DEFAULT, $this->compiled['challenge']['provider_options']['math']['max_attempts'] ?? null );

		if ( defined( MathChallengeProvider::class . '::DEFAULT_MAX_ATTEMPTS' ) ) {
			$this->assertSame( MathChallengeProvider::DEFAULT_MAX_ATTEMPTS, Library_Map::MATH_ATTEMPTS_DEFAULT );
			$this->assertSame( MathChallengeProvider::MAX_ATTEMPTS_CEILING, Library_Map::MATH_ATTEMPTS_MAX );
		}
	}

	/**
	 * The Challenge screen offers the field.
	 */
	public function test_the_screen_offers_it(): void {
		require_once ABSPATH . 'wp-admin/includes/template.php';

		ob_start();
		( new Challenge_Screen() )->render();
		$rendered = (string) ob_get_clean();

		$this->assertStringContainsString( 'name="options[math][max_attempts]"', $rendered );
	}

	/**
	 * A rule that challenges, so the challenge section is compiled.
	 *
	 * @return array<string, mixed>
	 */
	private function challenge_rule(): array {
		return $this->rule(
			'attempts_challenge',
			'url',
			array(
				'match_type' => 'any',
				'conditions' => array( self::condition( 'path', 'equals', '/bfw-attempts' ) ),
			),
			array( 'response' => 'challenge' )
		);
	}
}
