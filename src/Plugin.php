<?php
/**
 * The plugin container.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall;

use Kanopi\BasicFirewall\Install\Capabilities;
use Kanopi\BasicFirewall\Install\Mu_Loader;
use Kanopi\BasicFirewall\Install\Upgrader;
use Kanopi\BasicFirewall\Admin\Admin;
use Kanopi\BasicFirewall\Admin\Lint_Notices;
use Kanopi\BasicFirewall\Cache\Cache_Warmer;
use Kanopi\BasicFirewall\Cli\Commands;
use Kanopi\BasicFirewall\Compiler\Compiled_Config_Cache;
use Kanopi\BasicFirewall\Health\Site_Health;
use Kanopi\BasicFirewall\RuleType\Registry;
use Kanopi\BasicFirewall\Runtime\Decision_Dispatcher;
use Kanopi\BasicFirewall\Runtime\Diagnostics;
use Kanopi\BasicFirewall\Runtime\Runner;
use Kanopi\BasicFirewall\Sources\Refresher;
use Kanopi\BasicFirewall\Support\Paths;

/**
 * Wires the plugin together and owns the shared services.
 *
 * Deliberately small. A plugin-sized service container that is not Drupal's
 * container should be legible in one screen, and everything it holds is
 * lazily constructed so that a request which only needs the runtime does not
 * pay to build the admin.
 */
final class Plugin {

	/**
	 * The singleton.
	 *
	 * @var self|null
	 */
	private static ?self $instance = null;

	/**
	 * Lazily built services, keyed by name.
	 *
	 * @var array<string, object>
	 */
	private array $services = array();

	/**
	 * Whether register() has run.
	 *
	 * @var bool
	 */
	private bool $registered = false;

	/**
	 * Private: use instance().
	 */
	private function __construct() {}

	/**
	 * The shared instance.
	 */
	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}

		return self::$instance;
	}

	/**
	 * Attach the plugin's hooks.
	 *
	 * Runs on every request, so it does as little as possible: registering
	 * callbacks, never doing work. Anything that reads the database, touches the
	 * filesystem or builds the firewall happens inside those callbacks.
	 */
	public function register(): void {
		if ( $this->registered ) {
			return;
		}

		$this->registered = true;

		/*
		 * Upgrade routines run before the admin, WP-CLI or cron reads
		 * settings, so that a document written by an older release is migrated
		 * before it is used rather than after something has already misread
		 * it. Checked here; run at `init` -- see Upgrader::maybe_upgrade().
		 */
		add_action( 'plugins_loaded', array( Upgrader::class, 'maybe_upgrade' ), 1 );

		/*
		 * The installed mu-plugin loader is a copy, so a release that changes
		 * the shipped one has to replace it. See Mu_Loader for when, and why
		 * that is never on a visitor's request.
		 */
		Mu_Loader::register();

		add_action( 'init', array( $this, 'load_textdomain' ) );

		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			Commands::register();
		}

		/*
		 * Registered unconditionally, not behind is_admin().
		 *
		 * Every hook these two attach to -- admin_menu, admin_init,
		 * admin_enqueue_scripts, admin_notices, site_status_tests -- only fires
		 * in an admin request anyway, so the guard bought nothing and cost the
		 * ability to test any of it: is_admin() is false under WP-CLI, so a test
		 * that called register() and looked for the menu found nothing, and a
		 * test that called Admin::register() directly passed while the plugin
		 * shipped without an admin menu at all. Which it did.
		 */
		Admin::register();
		Site_Health::register();

		/*
		 * Both evaluation paths converge here.
		 *
		 * The mu-plugin fires basic_firewall_early_evaluate at
		 * muplugins_loaded, which is the earliest a plugin-owned hook can run.
		 * The wp-config.php bootstrap calls the runner directly and never
		 * reaches this, which is what the BASIC_FIREWALL_EVALUATED guard is for.
		 *
		 * plugins_loaded is the fallback for a site whose mu-plugin could not be
		 * installed -- later than we would like, but the alternative is not
		 * evaluating at all.
		 */
		add_action( 'basic_firewall_early_evaluate', array( $this, 'evaluate' ), 0 );
		add_action( 'plugins_loaded', array( $this, 'evaluate' ), 2 );

		/*
		 * Straight after, so decisions from either path -- held since
		 * muplugins_loaded, or since before WordPress existed -- are announced
		 * once plugins have had the chance to listen.
		 */
		add_action( 'plugins_loaded', array( Decision_Dispatcher::class, 'announce' ), 3 );

		/*
		 * The compiled file is a cache of the settings option, so it is rebuilt
		 * whenever that option changes rather than on a timer or on a request
		 * that happens to notice it is stale.
		 */
		Refresher::register();

		/*
		 * A warm of the agent corpus follows each rebuild on cron, so a
		 * deploy, an activation or an upgrade does not leave the first visitor
		 * to reach a user agent rule paying to build it.
		 */
		Cache_Warmer::register();

		add_action( 'basic_firewall_settings_saved', array( $this, 'rebuild' ) );
		add_action( 'basic_firewall_activated', array( $this, 'rebuild' ) );
		add_action( 'basic_firewall_upgraded', array( $this, 'rebuild' ) );

		/*
		 * The compiled `global.base_path` and the challenge's submit URL come
		 * from the site's addresses (see Site_Layout), so moving the site is a
		 * change to the compiled file too. Without this, a site moved into or
		 * out of a subdirectory would match every front-end request as
		 * `/index.php` until somebody happened to save a setting.
		 */
		add_action( 'update_option_home', array( $this, 'rebuild' ), 10, 0 );
		add_action( 'update_option_siteurl', array( $this, 'rebuild' ), 10, 0 );
	}

	/**
	 * Load translations.
	 */
	public function load_textdomain(): void {
		load_plugin_textdomain( 'basic-firewall', false, dirname( plugin_basename( BASIC_FIREWALL_FILE ) ) . '/languages' );
	}

	/**
	 * Evaluate the current request.
	 */
	public function evaluate(): void {
		/*
		 * Before evaluating, so the report is saved even when the runner
		 * ends the request: see Diagnostics. Only for web requests.
		 */
		Diagnostics::watch();

		$this->runner()->evaluate();

		// Reached only by a request that goes on to WordPress.
		Diagnostics::send_header();
	}

	/**
	 * The runtime runner.
	 */
	public function runner(): Runner {
		return $this->service( 'runner', static fn(): Runner => new Runner() );
	}

	/**
	 * Rebuild the compiled configuration.
	 */
	public function rebuild(): void {
		$result = $this->compiled()->rebuild();

		/*
		 * A save on any screen -- a rule, the Advanced YAML, a preset -- comes
		 * through here. What the library's lint found that the save introduced
		 * is shown to the administrator who made it (#72). Not on the request
		 * path, not to a visitor, and not to WP-CLI, which has `lint`.
		 */
		if ( is_admin() && ! wp_doing_ajax() && ! ( defined( 'WP_CLI' ) && WP_CLI ) && current_user_can( 'manage_options' ) ) {
			Lint_Notices::queue( $result['lint_new'] ?? array() );
		}
	}

	/**
	 * The settings service.
	 */
	public function settings(): Settings {
		return $this->service( 'settings', static fn(): Settings => new Settings() );
	}

	/**
	 * The path resolver.
	 */
	public function paths(): Paths {
		return $this->service( 'paths', static fn(): Paths => new Paths() );
	}

	/**
	 * The compiled configuration cache.
	 */
	public function compiled(): Compiled_Config_Cache {
		return $this->service( 'compiled', static fn(): Compiled_Config_Cache => new Compiled_Config_Cache() );
	}

	/**
	 * The blocked client store.
	 */
	public function blocked(): Blocked_Clients {
		return $this->service( 'blocked', static fn(): Blocked_Clients => new Blocked_Clients() );
	}

	/**
	 * The preset library.
	 */
	public function presets(): Preset_Library {
		return $this->service( 'presets', static fn(): Preset_Library => new Preset_Library() );
	}

	/**
	 * The rule type registry.
	 */
	public function rule_types(): Registry {
		return $this->service( 'rule_types', static fn(): Registry => new Registry() );
	}

	/**
	 * Build or fetch a service.
	 *
	 * @template T of object
	 *
	 * @param string        $name    Service key.
	 * @param callable(): T $factory Builds it on first use.
	 *
	 * @return T
	 */
	private function service( string $name, callable $factory ): object {
		if ( ! isset( $this->services[ $name ] ) ) {
			$this->services[ $name ] = $factory();
		}

		/**
		 * The service, built on first use.
		 *
		 * @var T
		 */
		return $this->services[ $name ];
	}

	/**
	 * Replace a service. Test seam.
	 *
	 * @param string $name    Service key.
	 * @param object $service Replacement.
	 *
	 * @internal
	 */
	public function set_service( string $name, object $service ): void {
		$this->services[ $name ] = $service;
	}

	/**
	 * Drop the singleton. Test seam.
	 *
	 * @internal
	 */
	public static function reset(): void {
		self::$instance = null;
	}
}
