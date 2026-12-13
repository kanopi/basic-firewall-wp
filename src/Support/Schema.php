<?php
/**
 * The settings schema, expressed in PHP.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Support;

use Kanopi\BasicFirewall\Compiler\Library_Map;

/**
 * Describes the shape of the settings option.
 *
 * This is the translation of the module's `config/schema/*.yml`. Drupal gets
 * typed configuration for free; WordPress hands you an untyped array out of
 * `get_option()` and wishes you luck. Dropping the schema along with the YAML
 * would mean a rule set whose types drift with whatever last wrote them, and
 * a compiler downstream that has to re-guess the type of every value it reads.
 *
 * So the strictness is kept and only the format changes. Every node declares:
 *
 * - `type`     one of bool, int, float, string, text, map, list
 * - `default`  the value used when the key is absent
 * - `choices`  the closed set a string may take, where there is one
 * - `min`/`max` bounds for a number
 * - `secret`   whether the value is a credential, which is what the export
 *              redactor reads to decide what to strip. Declaring it here rather
 *              than in the exporter means a new field is redacted because of
 *              what it is, not because somebody remembered to list it.
 * - `trim`     false to keep a string exactly as given. Every other string is
 *              trimmed, which is right for a hostname and wrong for a password.
 *
 * Rule settings are deliberately absent: a rule's `settings` sub-tree is
 * resolved by its own rule type, so a type contributed through the
 * `basic_firewall_rule_types` filter validates its own configuration exactly as
 * a shipped one does.
 */
final class Schema {

	/**
	 * The option name. One option, one document, mirroring one config object.
	 */
	public const OPTION = 'basic_firewall_settings';

	/**
	 * The option holding the installed schema version, for upgrade routines.
	 */
	public const VERSION_OPTION = 'basic_firewall_schema_version';

	/**
	 * Current schema version. Bumped whenever an upgrade routine is added.
	 */
	public const VERSION = 15;

	/**
	 * Doctrine driver names a connection given as parameters may use.
	 *
	 * @var list<string>
	 */
	public const CONNECTION_DRIVERS = array( 'pdo_mysql', 'mysqli', 'pdo_pgsql', 'pgsql', 'sqlsrv', 'oci8', 'sqlite3' );

	/**
	 * The full settings tree.
	 *
	 * @return array<string, mixed>
	 */
	public static function definition(): array {
		return array(
			'type'     => 'map',
			'children' => array(
				'enabled'       => array(
					'type'    => 'bool',
					'label'   => 'Enable the firewall',
					'default' => true,
				),
				'global'        => self::global_section(),
				'cache'         => self::cache_section(),
				'storage'       => self::storage_section(),
				'challenge'     => self::challenge_section(),
				'logging'       => self::logging_section(),
				'logger'        => array(
					'type'    => 'list',
					'label'   => 'Log handlers',
					'default' => array(),
					'of'      => self::log_handler(),
				),
				'sources'       => array(
					'type'     => 'map',
					'label'    => 'Imported rule list settings',
					'children' => array(
						'cron_interval' => array(
							'type'    => 'int',
							'label'   => 'Seconds between checking whether a list is due a refresh, 0 to never refresh',
							'default' => 86400,
							'min'     => 0,
						),
					),
				),
				'rules'         => array(
					'type'    => 'list',
					'label'   => 'Firewall rules',
					'default' => array(),
					'of'      => self::rule(),
				),
				'presets'       => array(
					'type'    => 'list',
					'label'   => 'Enabled library presets',
					'default' => array(),
					'of'      => array(
						'type'    => 'string',
						'label'   => 'Preset filename',
						'default' => '',
					),
				),
				'advanced_yaml' => array(
					'type'    => 'text',
					'label'   => 'Additional raw YAML merged over the compiled configuration',
					'default' => '',
				),
			),
		);
	}

	/**
	 * Global settings.
	 *
	 * @return array<string, mixed>
	 */
	private static function global_section(): array {
		return array(
			'type'     => 'map',
			'label'    => 'Global settings',
			'children' => array(
				'bypass_roles'            => array(
					'type'    => 'list',
					'label'   => 'Roles exempt from evaluation',

					/*
					 * Empty by design. A bypass is a hole in the firewall, so it
					 * exists only because somebody asked for it -- while this is
					 * empty the request path is byte-for-byte what it was before
					 * the feature existed.
					 */
					'default' => array(),
					'of'      => array(
						'type'    => 'string',
						'default' => '',
					),
				),
				'mode'                    => array(
					'type'    => 'string',
					'label'   => 'Operating mode',

					/*
					 * Ships in log mode. A firewall can lock an administrator out
					 * of their own site, so nothing is blocked until somebody
					 * deliberately switches this to "block".
					 */
					'default' => 'log',
					'choices' => array( 'block', 'log', 'exception', 'disabled' ),
				),
				'panic_file'              => array(
					'type'    => 'string',
					'label'   => 'Panic file',

					/*
					 * Empty, and there is no suggested path either. A file that
					 * turns the firewall down is worth exactly as much as write
					 * access to where it lives, and a well-known default would be
					 * the first thing worth trying against every site running
					 * this plugin. Empty also means the library is never asked to
					 * stat anything, so a site that arms nothing pays nothing.
					 */
					'default' => '',
				),
				'lockdown'                => array(
					'type'    => 'bool',
					'label'   => 'Refuse everyone but the lockdown allowlist',
					'default' => false,
				),
				'lockdown_allow'          => array(
					'type'    => 'list',
					'label'   => 'Addresses served during lockdown',

					/*
					 * Kept when lockdown is off, so the list is ready the moment
					 * it is needed rather than typed out mid-incident. Empty is
					 * the library's "serve nobody", which is why the General
					 * screen will not arm lockdown against it and the compiler
					 * will not emit it.
					 */
					'default' => array(),
					'of'      => array(
						'type'    => 'string',
						'default' => '',
					),
				),
				'banning_status_code'     => array(
					'type'    => 'int',
					'label'   => 'HTTP status code returned to blocked clients',
					'default' => 403,
					'min'     => 100,
					'max'     => 599,
				),
				'banning_message'         => array(
					'type'    => 'string',
					'label'   => 'Message returned to blocked clients',
					'default' => 'Request blocked. Reference: {{request.id}}',
				),
				'block_page'              => self::refusal_page( 'Show blocked clients a page instead of the message', array( 'title', 'heading' ) ),
				'lockdown_page'           => self::refusal_page( 'Show visitors refused by lockdown a page', array( 'title', 'heading', 'message' ) ),
				'pages'                   => array(
					'type'     => 'map',
					'label'    => 'Appearance of the challenge, block and lockdown pages',
					'children' => array(
						'lang'       => array(
							'type'    => 'string',
							'label'   => 'Language tag',
							'default' => '',
							'check'   => array( Page_Settings::class, 'lang_problem' ),
						),
						'styles'     => array(
							'type'    => 'string',
							'label'   => 'CSS added after the built-in rules',
							'default' => '',
							'check'   => array( Page_Settings::class, 'styles_problem' ),
						),
						'stylesheet' => array(
							'type'    => 'string',
							'label'   => 'Stylesheet: a path on this site or an https: URL',
							'default' => '',
							'check'   => array( Page_Settings::class, 'stylesheet_problem' ),
						),
					),
				),
				'banning_json'            => array(
					'type'    => 'bool',
					'label'   => 'Answer a client that asks for JSON with JSON',
					'default' => false,
				),
				'reverse_dns'             => array(
					'type'     => 'map',
					'label'    => 'Who makes the DNS lookups that verify crawlers',
					'children' => array(
						'provider'   => array(
							'type'    => 'string',
							'label'   => 'DNS-over-HTTPS provider',

							/*
							 * Empty, which is PHP's own lookups -- what every
							 * release before library 2.38.0 used. Naming a
							 * provider sends visitors' reverse-DNS names to
							 * it, so that is a choice an administrator makes,
							 * never a default. Checked against the library
							 * rather than a list, so a provider it adds is
							 * accepted and one this PHP cannot use (no curl)
							 * is refused in its words.
							 */
							'default' => '',
							'check'   => array( Reverse_Dns::class, 'provider_problem' ),
						),
						'timeout_ms' => array(
							'type'    => 'int',
							'label'   => 'Time limit for each lookup, in milliseconds',
							'default' => Reverse_Dns::DEFAULT_TIMEOUT_MS,
							'min'     => 1,
							'max'     => 10000,
						),
					),
				),
				'repeat_offender_status'  => array(
					'type'    => 'int',
					'label'   => 'HTTP status code returned to already-blocked clients',
					'default' => 403,
					'min'     => 100,
					'max'     => 599,
				),
				'add_to_expire'           => array(
					'type'    => 'int',
					'label'   => 'Seconds added to a block each time an already-blocked client returns',
					'default' => 3600,

					/*
					 * One, not zero. The library drops falsy values from its
					 * global section before reading it and then adds 3600, so a
					 * zero here would mean "an hour" while saying "nothing".
					 */
					'min'     => 1,
				),
				'behind_proxy'            => array(
					'type'    => 'string',
					'label'   => 'Whether a proxy sits in front of this deployment',

					/*
					 * A string, not a boolean, and the default is "unknown".
					 *
					 * The library distinguishes three states and "never said" is
					 * one of them. A boolean cannot hold the difference between
					 * "asserted no proxy" and "nobody has answered", and those
					 * mean opposite things: the first silences a real security
					 * warning, the second keeps asking. Defaulting to a silent
					 * "no" would answer an open security question on the
					 * administrator's behalf, in the direction that hides it.
					 */
					'default' => 'unknown',
					'choices' => array( 'unknown', 'no', 'yes' ),
				),
				'require_trusted_proxies' => array(
					'type'    => 'bool',
					'label'   => 'Refuse to start unless trusted proxies are configured',
					'default' => false,
				),
				'require_config'          => array(
					'type'    => 'bool',
					'label'   => 'Treat a configuration that fails to load as a startup failure',

					/*
					 * On by default. The library loads configuration leniently: a
					 * malformed file contributes nothing and it starts with
					 * whatever else parsed. Because this plugin compiles
					 * everything into one file, "whatever else parsed" is an empty
					 * ruleset that allows every request and looks exactly like a
					 * working firewall. Traffic is treated the same either way;
					 * this decides whether anyone finds out.
					 */
					'default' => true,
				),
				'blocking_escalation'     => array(
					'type'    => 'list',
					'label'   => 'Blocking escalation stages',
					'default' => array(),
					'of'      => array(
						'type'     => 'map',
						'label'    => 'Escalation stage',
						'children' => array(
							'window'             => array(
								'type'    => 'int',
								'label'   => 'Look-back window in seconds',
								'default' => 3600,
								'min'     => 1,
							),
							'offense'            => array(
								'type'    => 'int',
								'label'   => 'Offenses required within the window',
								'default' => 3,
								'min'     => 1,
							),
							'duration'           => array(
								'type'    => 'int',
								'label'   => 'Block duration in seconds, 0 for permanent',
								'default' => 86400,
								'min'     => 0,
							),
							'use_plugin_default' => array(
								'type'    => 'bool',
								'label'   => 'Use the matching rule default duration instead of the duration above',
								'default' => false,
							),
						),
					),
				),
			),
		);
	}

	/**
	 * A block or lockdown page: off by default, and its text.
	 *
	 * Off, the refusal is the plain-text message it has always been. Every
	 * text key left empty keeps the library's built-in wording; the block
	 * page's message is the banning message, so it has no key of its own.
	 *
	 * @param string       $label     What switching it on does.
	 * @param list<string> $text_keys The text it stores.
	 *
	 * @return array<string, mixed>
	 */
	private static function refusal_page( string $label, array $text_keys ): array {
		$children = array(
			'enabled' => array(
				'type'    => 'bool',
				'label'   => $label,
				'default' => false,
			),
		);

		$labels = array(
			'title'   => 'Browser tab title',
			'heading' => 'Heading',
			'message' => 'Message',
		);

		foreach ( $text_keys as $key ) {
			$children[ $key ] = array(
				'type'    => 'string',
				'label'   => $labels[ $key ],
				'default' => '',
			);
		}

		return array(
			'type'     => 'map',
			'label'    => $label,
			'children' => $children,
		);
	}

	/**
	 * Where the firewall caches what it works out.
	 *
	 * Parsed user agents and reverse-DNS verdicts: everything here can be
	 * worked out again, so losing it costs a rebuild and never a client going
	 * unblocked. That is what makes a volatile backend a legitimate choice. The
	 * block list is not a cache and is configured under `storage`.
	 *
	 * @return array<string, mixed>
	 */
	private static function cache_section(): array {
		return array(
			'type'     => 'map',
			'label'    => 'Where the firewall caches what it works out',
			'children' => array(
				'backend'   => array(
					'type'    => 'string',
					'label'   => 'Cache backend',

					/*
					 * Files, which is what every release so far has done.
					 * Changing it is worthwhile where the uploads directory is a
					 * network mount, which is the common case on managed hosting.
					 */
					'default' => 'filesystem',
					'choices' => array( 'filesystem', 'object_cache', 'apcu' ),
				),
				'directory' => array(
					'type'    => 'string',
					'label'   => 'Directory, for the files backend',
					'default' => '',
				),
				'apcu_ttl'  => array(
					'type'    => 'int',
					'label'   => 'Seconds an APCu entry lives',
					'default' => 86400,
					'min'     => 60,
				),
			),
		);
	}

	/**
	 * Blocked-client storage.
	 *
	 * @return array<string, mixed>
	 */
	private static function storage_section(): array {
		return array(
			'type'     => 'map',
			'label'    => 'Blocked client storage',
			'children' => array(
				'backend'        => array(
					'type'    => 'string',
					'label'   => 'Storage backend',

					/*
					 * File by default, database recommended in the readme rather
					 * than set here. File is faster on a quiet site (0.007 ms
					 * against 0.07 ms) and needs no credentials, which also makes
					 * it the only backend that works on the early wp-config.php
					 * path. It loses once the block list passes roughly a hundred
					 * clients, which an attack reaches in seconds. Flipping the
					 * default would make the common small site pay for the rare
					 * large one, so the readme explains the trade instead.
					 */
					'default' => 'file',
					'choices' => array( 'memory', 'file', 'database', 'redis' ),
				),
				'file'           => array(
					'type'     => 'map',
					'label'    => 'File storage settings',
					'children' => array(
						'storage_file' => array(
							'type'    => 'string',
							'label'   => 'Blocked client file',
							'default' => 'blocked.data',
						),
						'offense_file' => array(
							'type'    => 'string',
							'label'   => 'Offense history file',
							'default' => 'offenses.data',
						),
					),
				),
				'database'       => array(
					'type'     => 'map',
					'label'    => 'Database storage settings',
					'children' => array(
						'storage_table'     => array(
							'type'    => 'string',
							'label'   => 'Blocked client table',
							'default' => 'basic_firewall_blocked',
						),
						'offenses_table'    => array(
							'type'    => 'string',
							'label'   => 'Offense history table',
							'default' => 'basic_firewall_offenses',
						),
						'connection_source' => array(
							'type'    => 'string',
							'label'   => 'Where the connection details come from',
							'default' => 'wordpress',
							'choices' => array( 'wordpress', 'dsn', 'parameters', 'preset' ),
						),
						'dsn'               => array(
							'type'    => 'string',
							'label'   => 'Connection DSN',
							'default' => '',

							/*
							 * A DSN embeds the password, so the whole string is a
							 * credential and the export has to strip all of it.
							 * The `parameters` option exists so host and database
							 * name can stay in a diff while only the password
							 * leaves.
							 */
							'secret'  => true,
						),
						'parameters'        => self::connection_parameters(),
					),
				),
				'redis'          => self::redis_storage(),
				'record_request' => self::record_request(),
			),
		);
	}

	/**
	 * The Redis block list.
	 *
	 * Its own keys rather than the rate limit's `redis_host` and `redis_port`,
	 * because the two backends do not read the same shape: the block list takes
	 * its options nested under `config.redis`, spelled the way `ext-redis`
	 * spells them. Borrowing the familiar field names is how a configuration
	 * ends up ignored by the backend and connected to localhost while the
	 * screen says otherwise -- and nothing reports it, because localhost
	 * usually answers.
	 *
	 * @return array<string, mixed>
	 */
	private static function redis_storage(): array {
		return array(
			'type'     => 'map',
			'label'    => 'Redis block list settings',
			'children' => array(
				'host'     => array(
					'type'    => 'string',
					'label'   => 'Redis host',
					'default' => '127.0.0.1',
				),
				'port'     => array(
					'type'    => 'int',
					'label'   => 'Redis port',
					'default' => 6379,
					'min'     => 1,
					'max'     => 65535,
				),

				/*
				 * Empty by default, and empty is not "no prefix": the compiler
				 * derives one from the site, the way it does for rate limit
				 * counters, so two sites of a network sharing one Redis do not
				 * share one block list.
				 */
				'prefix'   => array(
					'type'    => 'string',
					'label'   => 'Key prefix',
					'default' => '',
				),

				// Half a credential rather than the secret half, so it is kept
				// in an export: without it an import cannot say which account
				// the missing password belongs to.
				'username' => array(
					'type'    => 'string',
					'label'   => 'Redis username, for ACL authentication',
					'default' => '',
				),
				'password' => array(
					'type'     => 'string',
					'label'    => 'Redis password',
					'default'  => '',
					'secret'   => true,
					'bound_to' => array( 'host', 'port', 'username' ),

					/*
					 * Not trimmed. A password is whatever was issued, trailing
					 * space included, and quietly altering it produces an
					 * authentication failure nobody can see on the screen.
					 */
					'trim'     => false,
				),
			),
		);
	}

	/**
	 * What a block record keeps about the request that caused it.
	 *
	 * Needs library 2.31.0. Before it, a record held the whole cookie jar and
	 * header set verbatim -- so a blocked visitor's session cookie, their
	 * Authorization header and their challenge pass were persisted into the
	 * block list, which is the artifact that gets pasted into a ticket.
	 *
	 * An allowlist, not a denylist, because a denylist is a promise to have
	 * thought of every header name a framework might invent. All four buckets
	 * are written out rather than left absent: a textarea cannot express the
	 * difference between "not configured, use the library's default" and
	 * "configured to keep nothing", and of the two readings the silent one is
	 * the one that surprises somebody.
	 *
	 * @return array<string, mixed>
	 */
	private static function record_request(): array {
		return array(
			'type'     => 'map',
			'label'    => 'What a block record keeps',
			'children' => array(
				'cookies' => array(
					'type'    => 'text',
					'label'   => 'Cookies to keep',

					/*
					 * None. The session cookie problem is unambiguous: it is not
					 * the firewall's to hold, and a record outlives the request
					 * by the length of the ban.
					 */
					'default' => '',
				),
				'headers' => array(
					'type'    => 'text',
					'label'   => 'Headers to keep',

					/*
					 * The library's own list, read from it rather than copied:
					 * the ones that describe a client rather than authenticate
					 * it, so nothing here can be replayed to become somebody.
					 * Seeded rather than left empty because an empty field means
					 * "keep nothing", and a site that never opened this screen
					 * would silently lose the user agent off every record.
					 */
					'default' => implode( "\n", Library_Map::default_recorded_headers() ),
				),
				'query'   => array(
					'type'    => 'text',
					'label'   => 'Query parameters to keep',

					/*
					 * Everything, which is the library's default and the right
					 * one for the commonest reason anybody reads a block record:
					 * for a scanner, the query string is the attack, and an
					 * allowlist would gut the record for its main use.
					 *
					 * It is also the one bucket a WordPress site should think
					 * about, because WordPress puts secrets in query strings --
					 * `wp-login.php?action=rp&key=...` is a working password
					 * reset. The storage screen says so at the point the choice
					 * is made rather than leaving it to be discovered.
					 */
					'default' => '*',
				),
				'body'    => array(
					'type'    => 'text',
					'label'   => 'Request body fields to keep',

					// None. A blocked login attempt has the password in it.
					'default' => '',
				),
			),
		);
	}

	/**
	 * Individual connection parameters.
	 *
	 * @return array<string, mixed>
	 */
	private static function connection_parameters(): array {
		return array(
			'type'     => 'map',
			'label'    => 'Connection parameters',
			'children' => array(
				'driver'   => array(
					'type'    => 'string',
					'label'   => 'Driver',
					'default' => 'pdo_mysql',

					/*
					 * Doctrine driver names, not database names. `mysql` is the
					 * mistake everyone makes and it fails when the connection is
					 * opened rather than when the form is saved.
					 */
					'choices' => self::CONNECTION_DRIVERS,
				),
				'host'     => array(
					'type'    => 'string',
					'label'   => 'Host',
					'default' => '',
				),
				'port'     => array(
					'type'    => 'int',
					'label'   => 'Port',
					'default' => 0,
					'min'     => 0,
					'max'     => 65535,
				),
				'dbname'   => array(
					'type'    => 'string',
					'label'   => 'Database name',
					'default' => '',
				),
				'user'     => array(
					'type'    => 'string',
					'label'   => 'User',
					'default' => '',
				),
				'password' => array(
					'type'     => 'string',
					'label'    => 'Password',
					'default'  => '',
					'secret'   => true,
					'bound_to' => array( 'driver', 'host', 'port', 'user' ),
				),
			),
		);
	}

	/**
	 * Challenge settings.
	 *
	 * @return array<string, mixed>
	 */
	private static function challenge_section(): array {
		return array(
			'type'     => 'map',
			'label'    => 'Challenge settings',
			'children' => array(
				'provider'         => array(
					'type'    => 'string',
					'label'   => 'Challenge provider',

					/*
					 * ALTCHA since schema 14 (#80). The arithmetic question is in
					 * the page, so a script that reads it passes, and from
					 * kanopi/firewall 2.39.0 the linter warns on every rule it
					 * answers. ALTCHA runs on this site too, with the widget this
					 * plugin ships. Upgrade routine 14 keeps `math` on sites that
					 * were already using it.
					 */
					'default' => 'altcha',
					'choices' => array( 'math', 'altcha', 'turnstile', 'recaptcha' ),
				),
				'secret'           => array(
					'type'    => 'string',
					'label'   => 'Signing secret',
					'default' => '',
					'secret'  => true,
				),
				'ttl'              => array(
					'type'    => 'int',
					'label'   => 'How long a solved challenge is honoured, in seconds',
					'default' => 3600,
					'min'     => 60,
					'max'     => 2592000,
				),
				'path'             => array(
					'type'    => 'string',
					'label'   => 'Path the interstitial form posts to',
					'default' => '/basic-firewall/challenge',
				),
				'cookie_name'      => array(
					'type'    => 'string',
					'label'   => 'Pass token cookie name',
					'default' => 'bfw_pass',
				),
				'cookie_path'      => array(
					'type'    => 'string',
					'label'   => 'Path the pass token cookie is sent under',
					'default' => '/',
				),

				/*
				 * 429 rather than the library's 200 (kanopi/firewall 2.41.0,
				 * #97). Pantheon bills each address and user agent that gets a
				 * 200 from PHP as a visit, and does not bill a 4xx, so a 200
				 * challenge stopped a bot without stopping the bill. 429 says
				 * "come back later", which is what a challenge means.
				 */
				'status_code'      => array(
					'type'    => 'int',
					'label'   => 'HTTP status the challenge page is sent with',
					'default' => 429,
					'min'     => 100,
					'max'     => 599,
				),
				'retry_after'      => array(
					'type'    => 'int',
					'label'   => 'Retry-After sent with a 429 or 503 challenge, in seconds',
					'default' => 60,
					'min'     => 0,
					'max'     => 86400,
				),
				'header_name'      => array(
					'type'    => 'string',
					'label'   => 'Pass token header name',
					'default' => 'X-Firewall-Pass',
				),
				'audience'         => array(
					'type'    => 'string',
					'label'   => 'Token audience',
					'default' => '',
				),
				'page'             => array(
					'type'     => 'map',
					'label'    => 'Wording of the challenge page',

					/*
					 * Empty keeps the library's own wording, which is why every
					 * default is empty rather than a copy of it. Language, CSS
					 * and stylesheet here are the challenge page's own: CSS is
					 * added after global.pages' shared CSS, and a language or
					 * stylesheet replaces the shared one. See Page_Settings.
					 */
					'children' => array(
						'title'         => array(
							'type'    => 'string',
							'label'   => 'Browser tab title',
							'default' => '',
						),
						'heading'       => array(
							'type'    => 'string',
							'label'   => 'Heading',
							'default' => '',
						),
						'intro'         => array(
							'type'    => 'string',
							'label'   => 'Line under the heading',
							'default' => '',
						),
						'button'        => array(
							'type'    => 'string',
							'label'   => 'Button label',
							'default' => '',
						),
						'error_message' => array(
							'type'    => 'string',
							'label'   => 'Shown when a submission is refused',
							'default' => '',
						),
						'lang'          => array(
							'type'    => 'string',
							'label'   => 'Language tag',
							'default' => '',
							'check'   => array( Page_Settings::class, 'lang_problem' ),
						),
						'styles'        => array(
							'type'    => 'string',
							'label'   => 'CSS added after the shared page CSS',
							'default' => '',
							'check'   => array( Page_Settings::class, 'styles_problem' ),
						),
						'stylesheet'    => array(
							'type'    => 'string',
							'label'   => 'Stylesheet: a path on this site or an https: URL',
							'default' => '',
							'check'   => array( Page_Settings::class, 'stylesheet_problem' ),
						),
					),
				),
				'notice'           => array(
					'type'    => 'list',
					'label'   => 'Notices shown on every challenge page',
					'default' => array(),
					'of'      => array(
						'type'    => 'string',
						'default' => '',
					),
				),
				'provider_options' => array(
					'type'     => 'map',
					'label'    => 'Provider specific options',

					/*
					 * Keyed by provider rather than flat. Three of the four
					 * providers accept a widget_src, and a flat mapping would make
					 * them share one value -- carrying ALTCHA's script URL into a
					 * Turnstile widget.
					 */
					'children' => array(
						'math'      => array(
							'type'     => 'map',
							'children' => array(

								/*
								 * Library 2.40.0 (kanopi/firewall#511): before, one
								 * question took any number of answers, so a script
								 * could post all 17 possible sums against it.
								 */
								'max_attempts' => array(
									'type'    => 'int',
									'label'   => 'Answers one question accepts',
									'default' => Library_Map::MATH_ATTEMPTS_DEFAULT,
									'min'     => 1,
									'max'     => Library_Map::MATH_ATTEMPTS_MAX,
								),
							),
						),
						'altcha'    => array(
							'type'     => 'map',
							'children' => array(
								'widget_src'       => array(
									'type'    => 'string',
									'label'   => 'ALTCHA widget script URL',
									'default' => '',
								),
								'widget_integrity' => array(
									'type'    => 'string',
									'label'   => 'Subresource Integrity digest',
									'default' => '',
								),
							),
						),
						'turnstile' => array(
							'type'     => 'map',
							'children' => array(
								'site_key'      => array(
									'type'    => 'string',
									'label'   => 'Site key',
									'default' => '',

									/*
									 * Not secret: the site key is rendered into the
									 * page source, so redacting it on export would
									 * protect nothing and break the receiving site.
									 */
								),
								'secret_key'    => array(
									'type'     => 'string',
									'label'    => 'Secret key',
									'default'  => '',
									'secret'   => true,
									'bound_to' => array( 'site_key' ),
								),
								'theme'         => array(
									'type'    => 'string',
									'label'   => 'Widget theme',
									'default' => 'auto',
									'choices' => array( 'auto', 'light', 'dark' ),
								),
								'widget_src'    => array(
									'type'    => 'string',
									'label'   => 'Widget script URL',
									'default' => '',
								),
								'timeout'       => array(
									'type'    => 'int',
									'label'   => 'Verification timeout in seconds, at most 10',
									'default' => 5,
									'min'     => 1,

									// The provider's own ceiling; see Library_Map::CHALLENGE_TIMEOUT_MAX.
									'max'     => Library_Map::CHALLENGE_TIMEOUT_MAX,
								),
								'on_error'      => array(
									'type'    => 'string',
									'label'   => 'What to do when verification cannot be reached',

									/*
									 * Rejects by default. Letting visitors through
									 * means an outage at the vendor switches the
									 * challenge off rather than taking the page
									 * down -- a real choice, but not a silent one.
									 *
									 * The providers spell these `block` and
									 * `allow`; the compiler translates, so what
									 * is stored stays what the screen says. See
									 * Config_Compiler::provider_options().
									 */
									'default' => 'fail',
									'choices' => array( 'fail', 'pass' ),
								),
								'send_remoteip' => array(
									'type'    => 'bool',
									'label'   => 'Forward the client IP to Cloudflare',
									'default' => false,
								),
							),
						),
						'recaptcha' => array(
							'type'     => 'map',
							'children' => array(
								'site_key'          => array(
									'type'    => 'string',
									'label'   => 'Site key',
									'default' => '',
								),
								'secret_key'        => array(
									'type'     => 'string',
									'label'    => 'Secret key',
									'default'  => '',
									'secret'   => true,
									'bound_to' => array( 'site_key' ),
								),
								'version'           => array(
									'type'    => 'string',
									'label'   => 'Version',
									'default' => 'v2',
									'choices' => array( 'v2', 'v3' ),
								),
								'theme'             => array(
									'type'    => 'string',
									'label'   => 'Widget theme, v2 only',
									'default' => 'light',
									'choices' => array( 'light', 'dark' ),
								),
								'size'              => array(
									'type'    => 'string',
									'label'   => 'Widget size, v2 only',
									'default' => 'normal',
									'choices' => array( 'normal', 'compact' ),
								),
								'min_score'         => array(
									'type'    => 'float',
									'label'   => 'Minimum passing score, v3 only',
									'default' => 0.5,
									'min'     => 0.0,
									'max'     => 1.0,
								),
								'action'            => array(
									'type'    => 'string',
									'label'   => 'Action name bound to the token, v3 only',
									'default' => 'firewall',
								),
								'widget_src'        => array(
									'type'    => 'string',
									'label'   => 'Widget script URL',
									'default' => '',
								),
								'timeout'           => array(
									'type'    => 'int',
									'label'   => 'Verification timeout in seconds, at most 10',
									'default' => 5,
									'min'     => 1,

									// The provider's own ceiling; see Library_Map::CHALLENGE_TIMEOUT_MAX.
									'max'     => Library_Map::CHALLENGE_TIMEOUT_MAX,
								),
								'on_error'          => array(
									'type'    => 'string',
									'label'   => 'What to do when verification cannot be reached',
									'default' => 'fail',
									'choices' => array( 'fail', 'pass' ),
								),
								'send_remoteip'     => array(
									'type'    => 'bool',
									'label'   => 'Forward the client IP to Google',
									'default' => false,
								),
								'use_recaptcha_net' => array(
									'type'    => 'bool',
									'label'   => 'Serve and verify via recaptcha.net instead of google.com',
									'default' => false,
								),
							),
						),
					),
				),
			),
		);
	}

	/**
	 * Cross-cutting logging settings.
	 *
	 * @return array<string, mixed>
	 */
	private static function logging_section(): array {
		return array(
			'type'     => 'map',
			'label'    => 'Logging settings',
			'children' => array(
				'redact_extra' => array(
					'type'    => 'list',
					'label'   => 'Additional request variables to redact from logs',
					'default' => array(),
					'of'      => array(
						'type'    => 'string',
						'default' => '',
					),
				),
			),
		);
	}

	/**
	 * One log handler.
	 *
	 * @return array<string, mixed>
	 */
	private static function log_handler(): array {
		return array(
			'type'     => 'map',
			'label'    => 'Log handler',
			'children' => array(
				'type'              => array(
					'type'    => 'string',
					'label'   => 'Handler type',
					'default' => 'rotating_file',
					'choices' => array( 'rotating_file', 'stream', 'error_log', 'database' ),
				),
				'enabled'           => array(
					'type'    => 'bool',
					'label'   => 'Enabled',
					'default' => true,
				),
				'level'             => array(
					'type'    => 'string',
					'label'   => 'Minimum level',

					/*
					 * warning, not debug. debug costs roughly 100 KB per allowed
					 * request on a file handler -- about 97 MB per thousand
					 * requests -- on the host most likely to be short of I/O in
					 * the first place. The admin screen warns at the point the
					 * level is chosen.
					 */
					'default' => 'warning',
					'choices' => array( 'debug', 'info', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency' ),
				),
				'path'              => array(
					'type'    => 'string',
					'label'   => 'Log file path',
					'default' => 'logs/firewall.log',
				),
				'max_files'         => array(
					'type'    => 'int',
					'label'   => 'Days of log files to keep',
					'default' => 14,
					'min'     => 0,
				),
				'table'             => array(
					'type'    => 'string',
					'label'   => 'Log table',
					'default' => 'basic_firewall_log',
				),
				'connection_source' => array(
					'type'    => 'string',
					'label'   => 'Where the connection details come from',
					'default' => 'wordpress',
					'choices' => array( 'wordpress', 'dsn', 'parameters' ),
				),
				'dsn'               => array(
					'type'     => 'string',
					'label'    => 'Connection DSN',
					'default'  => '',
					'secret'   => true,

					/*
					 * Handlers are a list matched by position, so the handler
					 * that arrives in a slot may not be the one that was there.
					 */
					'bound_to' => array( 'type', 'table' ),
				),
				'parameters'        => self::connection_parameters(),
				'retain_days'       => array(
					'type'    => 'int',
					'label'   => 'Keep history for this many days, 0 to keep everything',
					'default' => 30,
					'min'     => 0,
				),
				'prune_batch_size'  => array(
					'type'    => 'int',
					'label'   => 'Rows each retention delete removes',

					// The library's defaults (library 2.37.0, kanopi/firewall#459, #464).
					'default' => 1000,
					'min'     => 1,
				),
				'prune_max_batches' => array(
					'type'    => 'int',
					'label'   => 'Most deletes one write may run',
					'default' => 10,
					'min'     => 1,
				),
				'deferred'          => array(
					'type'    => 'bool',
					'label'   => 'Send after the visitor has their response',

					/*
					 * Off. Deferring trades durability for latency -- a fatal
					 * before shutdown loses the buffer -- and for a local file
					 * it buys nothing, which is what most handlers here are.
					 * It earns itself on a handler that makes a network round
					 * trip, where a log service having a bad afternoon is
					 * otherwise a slow site.
					 */
					'default' => false,
				),
				'buffered'          => array(
					'type'    => 'bool',
					'label'   => 'Hold records and write them in one go',

					/*
					 * On. Unbuffered means one insert per record while the request
					 * is being served, and the requests producing the most records
					 * are the ones already under attack. The cost is that a fatal
					 * error loses that request's buffered rows.
					 */
					'default' => true,
				),
			),
		);
	}

	/**
	 * One rule.
	 *
	 * `settings` is intentionally untyped here and validated by the rule type.
	 *
	 * @return array<string, mixed>
	 */
	private static function rule(): array {
		return array(
			'type'     => 'map',
			'label'    => 'Firewall rule',
			'children' => array(
				'id'                 => array(
					'type'    => 'string',
					'label'   => 'Identifier',
					'default' => '',
				),
				'type'               => array(
					'type'    => 'string',
					'label'   => 'Rule type',
					'default' => '',
				),
				'label'              => array(
					'type'    => 'string',
					'label'   => 'Label',
					'default' => '',
				),
				'enabled'            => array(
					'type'    => 'bool',
					'label'   => 'Enabled',
					'default' => true,
				),
				'response'           => array(
					'type'    => 'string',
					'label'   => 'Response',
					'default' => 'block',

					/*
					 * `redirect` and `mark` need library 2.26.0. They are in the
					 * schema regardless, so that a document exported from a site
					 * running a newer library imports into an older one without
					 * the value being rejected and silently replaced by `block`
					 * -- which would turn a honeypot into a refusal. The rule
					 * screen only offers them when the library can do them, and
					 * the compiler skips a rule whose response the library
					 * cannot honour rather than emitting it.
					 */
					'choices' => array( 'allow', 'challenge', 'block', 'redirect', 'mark', 'record' ),
				),
				'observe'            => array(
					'type'    => 'bool',
					'label'   => 'Match and log without acting',

					/*
					 * Compiles to `metadata.mode: log`. A boolean because the
					 * screen asks a two-way question; the library also accepts
					 * `block` and `enforce`, both of which mean what leaving
					 * this off means.
					 */
					'default' => false,
				),
				'weight'             => array(
					'type'    => 'int',
					'label'   => 'Weight',
					'default' => 0,
					'min'     => -1000,
					'max'     => 1000,
				),
				'status_code'        => array(
					'type'    => 'int',
					'label'   => 'HTTP status code, 0 to use the site-wide code',

					/*
					 * Zero, and zero is written into the compiled file rather
					 * than omitted. The library reads
					 * `metadata['status_code'] ?? 400`, so an absent key does not
					 * mean "unset" -- it means 400 Bad Request. Only an explicit
					 * zero makes the library fall through to the site-wide code
					 * that the General screen promises.
					 */
					'default' => 0,
					'min'     => 0,
					'max'     => 599,
				),
				'record'             => array(
					'type'    => 'string',
					'label'   => 'Whether a match is written to the block list',

					/*
					 * Three states, and "default" is one of them, because the
					 * library's own default differs by response: a block records
					 * unless told not to, a redirect or mark records only when
					 * told to. Storing a boolean would force this plugin to pick
					 * one of those and get the other wrong.
					 */
					'default' => 'default',
					'choices' => array( 'default', 'yes', 'no' ),
				),
				'redirect_to'        => array(
					'type'    => 'string',
					'label'   => 'Where a redirected visitor is sent',
					'default' => '',
				),
				'redirect_status'    => array(
					'type'    => 'int',
					'label'   => 'Redirect status code',

					/*
					 * 302, not 301. A rule's verdict can change with the next
					 * edit, and a 301 is cached by browsers and intermediaries
					 * more or less forever -- somebody caught by a rule that is
					 * later tuned should not keep being sent to the notice page
					 * long after the rule stopped matching.
					 */
					'default' => 302,
					'min'     => 300,
					'max'     => 308,
				),
				'mark_as'            => array(
					'type'    => 'string',
					'label'   => 'Name the request is marked with, blank for the rule identifier',
					'default' => '',
				),
				'mark_header'        => array(
					'type'    => 'string',
					'label'   => 'Header set on a marked request, blank for none',
					'default' => '',
				),
				'challenge_provider' => array(
					'type'    => 'string',
					'label'   => 'Challenge provider for this rule, blank for the site default',
					'default' => '',
				),
				'expiration'         => array(
					'type'    => 'int',
					'label'   => 'Block duration, or challenge re-issue interval, in seconds',

					/*
					 * One hour. Zero is a legitimate value that means opposite
					 * things by response -- permanent for a block, "fall back to
					 * 3600" for a challenge -- so it is never the default, and the
					 * rule form warns when it is saved on a block rule.
					 */
					'default' => 3600,
					'min'     => 0,
				),
				'description'        => array(
					'type'    => 'text',
					'label'   => 'Description',
					'default' => '',
				),
				'schedule'           => array(
					'type'     => 'map',
					'label'    => 'When this rule is awake',
					'children' => array(
						'timezone' => array(
							'type'    => 'string',
							'label'   => 'Timezone the hours are read in',
							'default' => '',
						),
						'days'     => array(
							'type'    => 'list',
							'label'   => 'Days of the week',
							'default' => array(),
							'of'      => array(
								'type'    => 'string',
								'label'   => 'Day',
								'default' => '',
							),
						),
						'hours'    => array(
							'type'    => 'string',
							'label'   => 'Hours, as 18:00-06:00',
							'default' => '',
						),
						'from'     => array(
							'type'    => 'string',
							'label'   => 'Not before this date',
							'default' => '',
						),
						'until'    => array(
							'type'    => 'string',
							'label'   => 'Not after this date',
							'default' => '',
						),
					),
				),
				'settings'           => array(
					'type'    => 'raw',
					'label'   => 'Rule type settings',
					'default' => array(),
				),
			),
		);
	}

	/**
	 * The default settings document, built from the schema's own defaults.
	 *
	 * There is deliberately no second copy of the defaults anywhere. A shipped
	 * defaults file that drifts from the schema is a bug that only appears on
	 * fresh installs, which is where it is least likely to be noticed.
	 *
	 * @return array<string, mixed>
	 */
	public static function defaults(): array {
		return self::defaults_for( self::definition() );
	}

	/**
	 * Build the default value for one node.
	 *
	 * @param array<string, mixed> $node Schema node.
	 *
	 * @return mixed
	 */
	private static function defaults_for( array $node ) {
		if ( 'map' === ( $node['type'] ?? '' ) ) {
			$out = array();

			foreach ( $node['children'] ?? array() as $key => $child ) {
				$out[ $key ] = self::defaults_for( $child );
			}

			return $out;
		}

		return $node['default'] ?? null;
	}

	/**
	 * Every path in the schema whose value is a credential.
	 *
	 * Paths use dotted notation with `*` for a list index, which is what the
	 * exporter walks. Derived from the schema rather than hand-listed, so a
	 * field added with `secret => true` is redacted the day it is added.
	 *
	 * @return list<string>
	 */
	public static function secret_paths(): array {
		$found = array();
		self::collect_secrets( self::definition(), '', $found );

		return $found;
	}

	/**
	 * The settings each credential belongs with.
	 *
	 * A credential is only good for the thing it was issued for. The importer
	 * keeps a site's stored password when a document leaves it out, and that
	 * is right only while the password still goes to the same place: a
	 * document that points Redis at another host, with the password stripped,
	 * must not have this site's password sent there. `bound_to` names the
	 * sibling settings that say where the credential goes; if any of them
	 * changes, the stored credential is not carried across.
	 *
	 * @return array<string, list<string>> Each secret path, with the sibling keys it is bound to.
	 */
	public static function secret_bindings(): array {
		$found = array();
		self::collect_secrets( self::definition(), '', $found, $bindings );

		return $bindings;
	}

	/**
	 * Recursive worker for secret_paths().
	 *
	 * @param array<string, mixed>             $node     Schema node.
	 * @param string                           $path     Path accumulated so far.
	 * @param list<string>                     $found    Collected paths, by reference.
	 * @param array<string, list<string>>|null $bindings Each path's `bound_to`, by reference.
	 */
	private static function collect_secrets( array $node, string $path, array &$found, ?array &$bindings = null ): void {
		if ( null === $bindings ) {
			$bindings = array();
		}

		if ( ! empty( $node['secret'] ) && '' !== $path ) {
			$found[]           = $path;
			$bindings[ $path ] = array_values( array_map( 'strval', (array) ( $node['bound_to'] ?? array() ) ) );
		}

		$type = $node['type'] ?? '';

		if ( 'map' === $type ) {
			foreach ( $node['children'] ?? array() as $key => $child ) {
				self::collect_secrets( $child, '' === $path ? (string) $key : $path . '.' . $key, $found, $bindings );
			}

			return;
		}

		if ( 'list' === $type && isset( $node['of'] ) && is_array( $node['of'] ) ) {
			self::collect_secrets( $node['of'], $path . '.*', $found, $bindings );
		}
	}
}
