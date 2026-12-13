<?php
/**
 * The library's configuration lint runs where the plugin changes the configuration.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Tests\integration;

use Kanopi\BasicFirewall\Admin\Lint_Notices;
use Kanopi\BasicFirewall\Compiler\Compiled_Config_Cache;
use Kanopi\BasicFirewall\Compiler\Config_Lint;
use Kanopi\BasicFirewall\Plugin;
use Kanopi\BasicFirewall\Transfer\Importer;

/**
 * A rule that cannot work is no longer saved and imported without complaint (#72).
 *
 * @covers \Kanopi\BasicFirewall\Compiler\Config_Lint
 * @covers \Kanopi\BasicFirewall\Transfer\Importer
 * @covers \Kanopi\BasicFirewall\Admin\Lint_Notices
 */
final class ConfigLintTest extends Settings_Snapshot {

	/**
	 * A rule written in the Advanced YAML on a variable the URL plugin does not read.
	 *
	 * The plugin's own rule forms never reach the library with one of these;
	 * the Advanced YAML does, which is why the library's lint is the check.
	 */
	private const ADVANCED = "plugins:\n  - plugin: Kanopi\\Firewall\\Plugins\\Url\n    response: block\n    metadata:\n      name: lint-test-advanced\n    config:\n      - variable: frobnicate\n        operator: contains\n        value: x\n";

	/**
	 * Clear the notices this class queued.
	 */
	protected function tearDown(): void {
		delete_transient( 'basic_firewall_notices_' . get_current_user_id() );
		wp_set_current_user( 0 );

		$user = get_user_by( 'login', 'bfw-lint-test' );

		if ( $user ) {
			require_once ABSPATH . 'wp-admin/includes/user.php';
			wp_delete_user( $user->ID );
		}

		parent::tearDown();
	}

	/**
	 * A rule of a type nothing registers is refused, naming the types there are.
	 */
	public function test_an_unknown_rule_type_is_refused_at_import(): void {
		$preview = ( new Importer() )->preview( "rules:\n  - id: lint-test-type\n    type: request\n    response: block\n" );

		$this->assertFalse( $preview['ok'], 'A rule of an unknown type was accepted.' );
		$this->assertStringContainsString( 'lint-test-type (request)', (string) $preview['error'] );
		$this->assertStringContainsString( 'url', (string) $preview['error'], 'The valid types were not listed.' );
	}

	/**
	 * What a rule type refuses in an incoming rule is in the preview, not only after the import.
	 */
	public function test_the_preview_names_a_rule_setting_its_type_refuses(): void {
		$preview = ( new Importer() )->preview(
			"rules:\n  - id: lint-test-variable\n    type: url\n    response: block\n    settings:\n      match_type: any\n      conditions:\n        - variable: frobnicate\n          operator: contains\n          value: x\n"
		);

		$this->assertTrue( $preview['ok'], (string) $preview['error'] );

		$problems = (array) $preview['summary']['rule_problems'];

		$this->assertCount( 1, $problems );
		$this->assertSame( 'rules.lint-test-variable.settings.conditions.0.variable', $problems[0]['path'] );
		$this->assertStringContainsString( 'frobnicate', $problems[0]['message'] );
	}

	/**
	 * Settings that are not stored are linted as they would compile, and nothing is touched.
	 */
	public function test_unsaved_settings_are_linted_without_touching_the_site(): void {
		$current = $this->given_settings( array() );

		Plugin::instance()->compiled()->rebuild();

		$compiled  = (string) Plugin::instance()->compiled()->contents();
		$directory = dirname( Plugin::instance()->paths()->compiled_file() );
		$files     = scandir( $directory );

		$candidate                  = $current;
		$candidate['advanced_yaml'] = self::ADVANCED;

		$introduced = Config_Lint::introduced( Config_Lint::settings( $current ), Config_Lint::settings( $candidate ) );
		$errors     = Config_Lint::of( $introduced, 'error' );

		$this->assertCount( 1, $errors, 'The lint did not find the unknown variable: ' . wp_json_encode( $introduced ) );
		$this->assertStringContainsString( 'lint-test-advanced', $errors[0]['title'] );
		$this->assertStringContainsString( 'frobnicate', Config_Lint::describe( $errors[0] ) );

		Plugin::instance()->settings()->flush();

		$this->assertSame( '', (string) Plugin::instance()->settings()->get( 'advanced_yaml', '' ), 'Linting changed the stored settings.' );
		$this->assertSame( $compiled, (string) Plugin::instance()->compiled()->contents(), 'Linting changed the compiled file.' );
		$this->assertSame( $files, scandir( $directory ), 'Linting left a file behind.' );
	}

	/**
	 * A save records the lint, and reports only what it introduced, once.
	 */
	public function test_a_save_reports_what_it_introduced(): void {
		$this->given_settings( array() );

		$clean = Plugin::instance()->compiled()->rebuild();

		$this->assertSame( array(), Config_Lint::of( (array) ( $clean['lint'] ?? array() ), 'error' ), 'The default configuration has a lint error.' );

		$this->given_settings( array( 'advanced_yaml' => self::ADVANCED ) );

		$meta = get_option( Compiled_Config_Cache::META_OPTION, array() );

		$this->assertNotSame( array(), Config_Lint::of( (array) ( $meta['lint'] ?? array() ), 'error' ), 'The save did not record the lint.' );

		$again = Plugin::instance()->compiled()->rebuild();

		$this->assertSame( array(), $again['lint_new'] ?? null, 'A rebuild with nothing changed reported a finding as new.' );
	}

	/**
	 * Errors and warnings become notices for the administrator; a notice-level finding does not.
	 */
	public function test_findings_become_admin_notices(): void {
		$user = get_user_by( 'login', 'bfw-lint-test' );
		$id   = $user ? $user->ID : wp_insert_user(
			array(
				'user_login' => 'bfw-lint-test',
				'user_pass'  => wp_generate_password(),
				'role'       => 'administrator',
			)
		);

		$this->assertIsInt( $id );

		wp_set_current_user( $id );

		Lint_Notices::queue(
			array(
				array(
					'status' => 'error',
					'title'  => 'Rule "x" contains something that cannot match',
					'detail' => 'Unknown variable <b>.',
				),
				array(
					'status' => 'notice',
					'title'  => 'A heads-up',
					'detail' => '',
				),
			)
		);

		$queue = (array) get_transient( 'basic_firewall_notices_' . get_current_user_id() );

		$this->assertCount( 1, $queue, 'A notice-level finding was queued.' );
		$this->assertSame( 'error', $queue[0]['type'] );
		$this->assertStringContainsString( 'Unknown variable &lt;b&gt;.', $queue[0]['message'], 'The detail was not escaped.' );
	}
}
