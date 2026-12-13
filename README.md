# Basic Firewall

Evaluates every incoming request against a set of rules and allows, challenges
or blocks it — as early in the request as WordPress can act. Traffic you reject
costs almost nothing to serve.

Built on [`kanopi/firewall`](https://github.com/kanopi/firewall), with a full
administrative interface for everything the library can do. It is the WordPress
port of the Drupal module [`basic_firewall`](https://www.drupal.org/project/basic_firewall),
and it keeps that module's vocabulary, its defaults, and — more importantly —
its habit of writing down what does not work.

## Table of contents

- [What this costs per request](#what-this-costs-per-request)
- [What it cannot do](#what-it-cannot-do)
- [Installation](#installation)
- [Getting started safely](#getting-started-safely)
- [Where evaluation happens](#where-evaluation-happens)
- [The private directory, and why WordPress makes this hard](#the-private-directory-and-why-wordpress-makes-this-hard)
- [Proxies and the client IP](#proxies-and-the-client-ip)
- [Rule types](#rule-types)
- [Presets](#presets)
- [Storage](#storage)
- [Caching on hosting where shared storage is slow](#caching-on-hosting-where-shared-storage-is-slow)
- [Logging](#logging)
- [Reacting to a decision](#reacting-to-a-decision)
- [Export and import](#export-and-import)
- [During an incident](#during-an-incident)
- [wp-config.php options](#wp-configphp-options)
- [WP-CLI commands](#wp-cli-commands)
- [Exempting a role](#exempting-a-role)
- [Multisite](#multisite)
- [Uninstalling](#uninstalling)
- [Building a release](#building-a-release)
- [Releasing](#releasing)
- [Deliberately out of scope](#deliberately-out-of-scope)

## What this costs per request

**The cost is additive, not a saving.** The firewall runs before WordPress does
its own work, so it is paid on every request — including ones a page cache would
otherwise have answered without booting much of anything. This is a correctness
tool, not a throughput one. The honest framing is that you are buying protection
with latency.

Figures below are the Drupal module's, measured against `kanopi/firewall`
2.24.0 on PHP 8.4 with six enabled rules and two presets. The shape carries over
to WordPress; the absolute numbers on your host will not match.

| What | Cost |
|---|---|
| Evaluating a request — six rules, two presets | **3.8 ms** median |
| …of which reading the compiled configuration | **0.08 ms**, from the library's parse cache |
| Reading the compiled configuration with a cold cache | **42 ms**, paid by the first request after a deploy |
| Block list lookup, database storage | 0.07 ms, flat |
| Block list lookup, file storage, empty list | 0.007 ms |
| Block list lookup, file storage, 2,000 blocked clients | **0.75 ms**, and rising |

Three things in that table are worth acting on.

**The parse cache matters more than anything else.** The compiled file is YAML,
and parsing it used to happen on every request. The plugin points the library's
cache at `cache/compiled` inside the private directory — persistent, beside the
compiled file, and not the system temporary directory, which gets cleared. Every
clear costs that 42 ms again, on every php-fpm worker. Where the private
directory is a network mount, `BASIC_FIREWALL_CACHE_DIR` moves it — see
[caching](#caching-on-hosting-where-shared-storage-is-slow).

**File storage is the one cost that grows with an attack.** Its lookup is
proportional to the size of the block list, so it gets slower exactly when the
firewall is busiest. File is the default because it is faster on a quiet site and
needs no credentials; it loses once the list passes roughly a hundred clients,
which an attack reaches in seconds. Site Health tells you when you have crossed
that line. Switching backends does **not** move the existing list.

**Debug logging is enormous.** On a file handler it is roughly 100 KB per
*allowed* request — about 97 MB per thousand. Set it, reproduce the request, set
it back. The logging screen says so at the point the level is chosen.

### Two ways to measure this wrong

**A challenge rule refuses your load generator.** The bot detector flags `curl`,
`ApacheBench` and most monitoring agents. A benchmark that appears to show the
firewall rejecting everything is usually measuring that.

**Load-testing your own site will block you.** A rate limit counts your
generator's requests, records an offense, and adds the address to the durable
block list — so every subsequent request is refused whatever you change.
`wp basic-firewall clear-blocked --yes` is the way out. This happened repeatedly
while developing the plugin, including once on a bare `curl` of the homepage.

## What it cannot do

Read this section before the feature list.

**No PHP firewall can touch a host edge cache.** On Pantheon, WP Engine, Kinsta
or anything behind a CDN, requests served by the platform's own cache layer never
reach PHP at all. Nothing in this plugin evaluates them. This is the most
consequential limitation there is, and no configuration changes it.

**Database-backed block storage depends on where you put the bootstrap.** The
Drupal module lists this as an outright fail-open — no CMS on the early path
means no credentials — and the limitation is Drupal's, not the early path's.
`wp-config.php` defines `DB_NAME`, `DB_USER`, `DB_PASSWORD` and `DB_HOST` as
plain constants near the top of the file, so a bootstrap required *below* them
has the credentials already in scope, and database storage works there. Required
*above* them it does not, and a site combining the two **fails open on every
request while the admin screens report it as blocking**. Site Health checks
which of the two you have and says so.

**The private directory is probably readable over the web.** See
[below](#the-private-directory-and-why-wordpress-makes-this-hard) — WordPress has
no private file system, and on nginx the usual guard files do nothing at all.

**A rate limit cannot give different visitors different allowances.** A limit
can count something other than the address — the username posted to
`wp-login.php`, say — but every bucket it counts gets the same allowance. A
premium *endpoint* can carry its own limit; a premium *user* cannot. Per-user
quotas belong in the application, where the account is known. See
[How a rate limit counts](#how-a-rate-limit-counts).

**WP-Cron is request-driven.** Source refreshes and log pruning run on WP-Cron,
which fires when somebody visits the site. On a quiet site they run late or not
at all. Define `DISABLE_WP_CRON` and add a real cron entry hitting
`wp-cron.php`, or run `wp cron event run --due-now` from crontab.

**The firewall always fails open.** If the compiled file is missing, unreadable
or invalid, the request is allowed through and the problem is reported in Site
Health. A firewall misconfiguration will never be the reason your site is
unreachable — which also means a broken firewall enforces nothing, and the only
thing standing between you and not noticing is that the failure is loud. That
includes a failure partway through evaluating a request, on either path: in
`exception` mode anything the library throws that is not a verdict lets the
request through and is reported as critical, with the exception, under the
compiled configuration check.

## Installation

Composer is optional. The release zip carries everything the plugin needs, so a
site with no Composer anywhere installs it with WP-CLI or through the admin. The
two builds differ, and the difference matters.

### With WP-CLI (recommended)

```bash
wp plugin install https://github.com/kanopi/basic-firewall-wp/releases/latest/download/basic-firewall.zip --activate
```

That URL always resolves to the current stable release. To pin one, name it:

```bash
wp plugin install https://github.com/kanopi/basic-firewall-wp/releases/download/1.0.0/basic-firewall-1.0.0.zip --activate
```

To upgrade, run the same command with `--force`; WP-CLI replaces the plugin in
place and keeps its settings. `wp plugin update` cannot do it, because the
plugin is not listed on wordpress.org, so WordPress has nowhere to look for a
newer version.

### Through the admin

Download `basic-firewall.zip` (or the versioned `basic-firewall-<version>.zip`,
the same file) from the
[GitHub Releases page](https://github.com/kanopi/basic-firewall-wp/releases) and
upload it at **Plugins → Add New → Upload Plugin**.

### What the zip is

It is the one CI installed on a clean WordPress with no Composer on the machine,
and made to refuse a request, before publishing it; see [Releasing](#releasing).
No shell, no build step. It ships with the library vendored **and
namespace-scoped**, which makes it immune to a collision with any other plugin
that bundles `kanopi/firewall`. `wp basic-firewall status` reports
`Collision safe: yes (scoped)`.

It carries only what runs. Development dependencies are never installed into
it, the plugin's own tests and tooling config are left out, and so is what the
bundled libraries ship for their own development — their CLI tools (`bin/`),
documentation, tests and linter config. Each library's licence file is kept.

Immune because both evaluation paths always run the scoped copy. When another
copy is already loaded — a Bedrock site's own Composer autoloader, required from
`wp-config.php`, or another plugin — the plugin still registers its own
autoloader and builds the firewall, its `Request` and its trusted proxies from
the prefixed classes. The build proves this on every release by booting the
scoped zip with an unscoped copy loaded first.

### With Composer

```bash
composer require kanopi/basic-firewall-wp
```

The package is not on Packagist yet, so until it is, point Composer at the
repository first. Composer reads versions straight from the repository's tags,
so every release tag is also a Composer release:

```bash
composer config repositories.basic-firewall vcs https://github.com/kanopi/basic-firewall-wp
composer require kanopi/basic-firewall-wp:^1.0
```

Installs into `wp-content/plugins/` via `composer/installers`. In this mode the
library is resolved normally and is **not** scoped, so the plugin shares the
library's namespace with the rest of the site. That is fine on a site that
controls its own dependencies and is worth knowing about on one that does not:
if another plugin bundles a different version of `kanopi/firewall`, whichever
autoloader registers first wins. Site Health says so.

The site has to load its own `vendor/autoload.php` before plugins load — from
`wp-config.php`, or from an mu-plugin — because WordPress does not. On the
normal path that is all the plugin needs: it asks whether the library is
loadable and never goes looking for the vendor tree, so a `vendor-dir` anywhere
works.

The [wp-config.php early path](#where-evaluation-happens) runs before either of
those, and has to find the autoloader itself. It looks in the plugin's own
`vendor/` and in a `vendor/` beside the WordPress root. If your `composer.json`
sets `vendor-dir` anywhere else — `web/wp-content/mu-plugins/vendor`, say — name
it in the snippet with `'autoloader'` (see [Finding the Composer
autoloader](#finding-the-composer-autoloader)). The Status screen and Site
Health add that line to the snippet they print when they can see it is needed.

## Getting started safely

A firewall can lock you out of your own site. The plugin is built so that cannot
happen by accident:

1. **It installs in log-only mode with no rules.** Nothing is blocked and
   nothing matches until you say so.
2. **Add your own address to an allow rule first.** Rule type *IP address*,
   response *Allow*, weight `-200`. Allow rules run before everything else and a
   match ends evaluation, so this is your safety net.
3. **Add the rules you actually want**, and leave the mode on *Log only*.
4. **Read the log for a few days.** Every would-be block is recorded at
   `warning` with the full request. Look for anything legitimate.
5. **Switch the mode to *Block*** on the General screen once the log is clean.

If you do lock yourself out, any of these works and none needs the admin screens:

```bash
wp basic-firewall unblock 203.0.113.10      # release one client
wp basic-firewall clear-blocked --yes       # release all of them
```

```php
// wp-config.php. Takes effect on the next request, needs no database access.
define( 'BASIC_FIREWALL_ENABLED', false );
```

## Where evaluation happens

This is the hardest thing to translate from Drupal, and the answer is less tidy.
The module registers middleware at priority 280, ahead of the page cache, so
even a cache hit is firewalled. WordPress has no equivalent ordering.

```
host edge cache (Varnish/CDN)   <- no PHP runs at all. Unreachable.
  wp-config.php                 <- the early path. Optional; see below.
    advanced-cache.php          <- Batcache, W3TC, WP Super Cache: serve and exit
      mu-plugins                <- the normal path. Installed automatically.
        plugins
          theme, init, authentication
```

**The normal path** is an mu-plugin, copied into `wp-content/mu-plugins/` on
activation and removed on deactivation. It is the earliest hook a plugin can own
and it needs no configuration, which is why it is the default.

The copy is kept in step with the one the plugin ships, so an update that
changes the loader reaches the site without deactivating anything. The installed
loader states its version in a constant, and the plugin compares that with its
own on admin, cron and WP-CLI requests — two constants, no file read, and never
on a visitor's request. When they differ, or when the plugin is updated through
the WordPress updater, activated, or Site Health is opened, the two files are
compared byte for byte and the installed one is replaced: written to a
temporary file beside it and renamed over it, so a concurrent request never
loads half a file. It is only ever replaced, never recreated: a loader that has
been removed stays removed until the plugin is activated again. If mu-plugins is
not writable, Site Health reports the loader as out of date and says why. To
manage the file yourself — mu-plugins deployed from version control, say —
define `BASIC_FIREWALL_MU_LOADER_REFRESH` as `false`.

**The early path** is a `require` in `wp-config.php`. It exists because
`advanced-cache.php` serves a cached response and calls `exit()` before any
mu-plugin loads — so on exactly the busy, cached site that most needs a
firewall, the normal path never runs for a cache hit.

The Status screen always prints the snippet with your site's real private path
filled in — you cannot write it yourself, because the private directory carries
a random per-site suffix. Site Health prints it too, when it finds a page cache
in front of the firewall. It looks like this:

```php
// In wp-config.php, AFTER any BASIC_FIREWALL_ constants and immediately
// BEFORE the line that requires wp-settings.php.
require_once ABSPATH . 'wp-content/plugins/basic-firewall/bootstrap.php';
basic_firewall_evaluate( array(
    'private_path' => '/path/to/uploads/basic-firewall-private-abc123',
) );
```

Placement matters twice over:

* The snippet uses `ABSPATH`, which `wp-config.php` defines near the bottom.
  Putting it above that line is a fatal error on every request.
* It must sit **below** the `DB_` constants. The bootstrap reads them to build
  the connection for database-backed block storage. Above them there is nothing
  to read, no connection is built, and that storage fails open.

`bootstrap.php` contains no WordPress API calls at all, which is what makes it
safe to require that early. The database connection is not an exception: the
constants are plain `define()`s, and the injection *paths* come from a small
JSON sidecar written beside the compiled file, because the option the normal
path reads them from needs a WordPress that does not exist yet. The sidecar
holds path strings only — the credentials are read from the constants per
request and never touch disk, on either path.

A rebuild that fails — an unwritable directory, a configuration that will not
compile — leaves the previous compiled file in force, and so leaves the
injection paths and both sidecars describing that file. The Compiled screen and
Site Health report the failure; nothing that file needs is taken away from it
in the meantime.

### Finding the Composer autoloader

The bootstrap has to load `kanopi/firewall` before WordPress does anything, so
it needs a Composer autoloader. It uses the first of these that applies:

1. **The plugin's own `vendor/autoload.php`.** The release zip carries the
   library there, scoped under the plugin's prefix, and its compiled file names
   the scoped classes — so it always wins, whatever else a site names. A firewall
   built from another copy of the library could not read its own configuration.
2. **The `'autoloader'` option** passed to `basic_firewall_evaluate()`.
3. **The `BASIC_FIREWALL_AUTOLOADER` constant.** The same thing, said once per
   environment. The option beats it, as every bootstrap option beats the
   constant it defaults to.
4. **A library that is already loaded**, because `wp-config.php` required the
   site's autoloader above the snippet. Nothing more to require — and nothing
   else is: a different `vendor/` beside the WordPress root is left alone, so
   classes cannot end up resolving from two Composer trees at once.
5. **A `vendor/` beside the WordPress root** — `dirname( ABSPATH ) . '/vendor'`,
   where Bedrock and most Composer-built sites keep it.

So a site that installs the plugin with Composer and a custom `vendor-dir` adds
one line:

```php
require_once ABSPATH . 'wp-content/plugins/basic-firewall/bootstrap.php';
basic_firewall_evaluate( array(
    'private_path' => '/path/to/uploads/basic-firewall-private-abc123',
    'autoloader'   => ABSPATH . 'wp-content/mu-plugins/vendor/autoload.php',
) );
```

The Status screen, Site Health and `wp basic-firewall status` print the snippet
with that line filled in when the plugin is running from a site-level Composer
install whose autoloader is not somewhere the bootstrap looks. The path is read
off the library that is actually running, not from `composer.json`.

If none of these applies, the snippet does nothing and says so: the reason is
`no-autoloader`, and the request is evaluated from the mu-plugin instead. If
the option or the constant names a file that cannot be read, the reason is
`autoloader-unreadable` and the bootstrap stops there rather than trying the
locations it guesses — a path somebody wrote down being wrong is worth hearing
about. Site Health, the Status screen and `wp basic-firewall status` name the
file and which of the two named it.

### `exception` mode before WordPress

In every other mode the library sends its own response and exits. In `exception`
mode it hands each verdict to the plugin to answer — and on the early path the
plugin answers it there and then, with the same responder the mu-plugin uses,
loaded without WordPress:

| Verdict | Answered | With |
|---|---|---|
| Block | in `bootstrap.php` | the status and message, `no-store` |
| Lockdown | in `bootstrap.php` | 503 and its `Retry-After` |
| Redirect | in `bootstrap.php` | the rule's destination and status, `no-store` |
| Challenge | in `bootstrap.php` | the library's interstitial, with the Challenge screen's status (429 by default) and `Retry-After` |
| Solved challenge | at `muplugins_loaded` | the pass cookie, and JSON for the interstitial's script |

Not later, from the mu-plugin, because `advanced-cache.php` runs in between: a
page cache would serve the refused visitor the page. The solved challenge is
the exception because it needs WordPress to name the pass cookie, and it is safe
to leave because it is a POST to the challenge path, which no page cache serves.
The bootstrap leaves it in a global and the runner answers it before any
ordinary plugin loads — or at `plugins_loaded`, if the mu-plugin loader is
missing or was copied by an older release.

Where a solved challenge sends the visitor came back through the visitor, so it
is not trusted. Only a path on this site is followed, rebuilt from the posted
path and query. Anything holding a control character or whitespace, raw or
percent-encoded, goes to `/` instead, and a backslash counts as the slash a
browser makes of it before the `//` check. Browsers strip tabs and read `\` as
`/`, so `/<tab>/evil.example` and `/\evil.example` would otherwise leave the
site.

If the bootstrap cannot find the plugin's responder — or the responder throws,
or returns instead of answering — it refuses the request with a plain 503
"Verification required" rather than hand the verdict to the runner, which runs
after a page cache has had its chance; the reason goes to the PHP error log.
Site Health reports a missing responder as **critical** while the mode is
`exception`.

**Deactivating the plugin switches this path off in every mode.** Whether the
plugin is active is an option, and the bootstrap has no options to read — so
deactivation deletes the compiled file, and without it the bootstrap evaluates
nothing. A plugin switched off without its deactivation hook running — the
`active_plugins` option edited by hand, a database restored from before it was
activated — leaves the compiled file behind: the early path then goes on
enforcing the last configuration, in `exception` mode exactly as in `block`
mode. The one thing that goes unanswered then is a solved challenge, which
grants nothing — the visitor is simply challenged again. Delete the compiled
file, or the snippet, to stop it.

**Unticking "Enable the firewall" switches this path off too.** The setting is
an option like any other, so the compiler carries it to where the bootstrap can
see it: the compiled file says `mode: disabled` with no panic file, and a small
`runtime.json` beside it says `"enabled": false`, which the bootstrap reads
before it builds a firewall at all. So a mode pinned with `BASIC_FIREWALL_MODE`
chooses how a running firewall answers, and never switches back on one that was
switched off. `runtime.json` is written only when something in it differs from
the defaults, so most sites never have one.

### Is the early path evaluating on the web server?

Every status screen describes **its own** request. Site Health is an
administrator's request, which a login cookie may have sent down another path;
`wp basic-firewall status` is WP-CLI, which loads `wp-config.php` like a request
but is not one, and on a host that runs WP-CLI in its own container (Pantheon's
Terminus, for one) is not even on a web server. So "Evaluation point:
wp-config.php, before WordPress" in `status` says what happened in WP-CLI's
process, not on the web containers visitors reach. Three things answer the
question for real.

**The last web request's report.** The runner runs on every request that reaches
WordPress, and saves a compact report of it in a transient, so it can be read
from any container: whether the early path was called and evaluated, why not if
it did not, which autoloader and library copy it used, the verdict it reached,
any failure (class, message and file:line), and whether it handed a verdict on;
what the runner itself did; the mode each path's firewall was actually in; the
rules each path's firewall could not construct (`failed_rules`, as
`bucket/Class:index` — names only — with `failed_rules_sampled` saying why this
request asked; see below); the
compiled file's path, modification time and a hash prefix, as each path saw it;
and the cache backend on each path. Two are kept: the last request, and the last
**anomalous** one, so ordinary traffic does not overwrite the one worth reading.
`anomalies` lists everything wrong with a request, most serious first, and
`anomaly` is the first of them:

| Anomaly | Meaning |
|---|---|
| `fail-open` | Either path failed and let the request through unfiltered. |
| `early-verdict-deferred` | The early path reached a refusal and handed it on instead of answering it. |
| `failed-rules` | A firewall either path built could not construct one or more rules. The library skips such a rule and carries on, so part of the configuration was not enforced on that request — and a rule that fails only on the web containers (a storage or reputation host only they cannot reach, a missing extension) shows up nowhere else. |
| `not-evaluated` | The early path was called and did not evaluate, for a reason other than `disabled`, `switched-off` or `deferred-login`. |
| `mismatch` | A path ran in a mode other than the one last compiled, or the compiled file differed between the paths or from the last compile's hash — the signature of a stale copy of the file on a web container that did not do the compile. Listed under `mismatch`. |

**Failed rules are sampled, not checked on every request.** The library can
only say which rules failed to construct by constructing all of them, which
undoes its lazy construction: every visitor would pay for CRS, GeoIP readers
and the rest even when an earlier rule settled the request. So each path asks
only with `BASIC_FIREWALL_DEBUG` on (`debug`), on a request that failed open
(`failure`), or at most once a minute per web container otherwise
(`interval`, kept in a `.sampled-failed-rules-*` marker file in the private
directory — one stat when not due). The trade-off: a rule that fails
intermittently can be missed between samples. On any other request
`failed_rules` is `null`, meaning "not asked", not "none failed"; the latest
sample from each path is kept on its own, and `early-report`
(`failed_rules_sample`) and `status` ("Failed rules (last sample)") show it.

For `mismatch`, the expected mode is the one the last compile wrote into the
file (so the advanced YAML and `BASIC_FIREWALL_MODE` count), recorded with the
file's hash prefix in the compile's meta. A panic file, `BASIC_FIREWALL_MODE`
differing between the container that compiled and the one serving, and
`lockdown` (which runs as `block`) change a path's mode legitimately; they are
listed under `mode.overrides` rather than flagged. The early path now records
the compiled file's hash prefix too (`compiled.early.hash`), and the last
compile's in `compiled.meta`. Files are not compared within 30 seconds of a
compile, which a request can straddle honestly.
 Each is kept for a day and written at most once
every five seconds; WP-CLI and cron are never recorded. Nothing sensitive is
kept: the URL path without its query string, the request method, and facts about
the firewall — no cookies, headers or client address, and credentials in a URL
in an exception message are masked.

```bash
wp basic-firewall status          # "Last web request" and "Last anomaly" rows
wp basic-firewall early-report    # both reports in full, as JSON (--format=yaml)
```

Site Health's evaluation check raises the last anomaly while it is less than
six hours old: **critical** for a request let through unfiltered or rules that
could not be constructed, in `block` or `exception` mode, and for a refusal the
early path did not answer; **recommended** for those two in `log` mode, for a
`mismatch` (with the rebuild), and for an early path that did not evaluate,
with the fix for the reason. The library
logs each rule it could not construct, with the reason, as `Firewall rule could
not be constructed and is NOT active`.

**The PHP error log.** Anything that makes either path let a request through
unfiltered is logged: the first time always, then at most once a minute for the
same exception class from the same file and line, with the next line saying how
many were held back — `… (12 more since 2026-01-01 12:00:00 UTC)` — so a
persistent failure on a busy site (a storage outage, say) does not write a line
per request. An early path that is called and does not evaluate is logged at
most once every 15 minutes per reason. Both intervals hold however many
containers serve the site: they are kept in marker files in the private
directory (`.warned-*`), shared wherever that directory is. Search for
`Basic Firewall [warning]:`:

```
Basic Firewall [warning]: fail-open (early): the firewall threw RuntimeException "…" at /path/to/File.php:123 on the wp-config.php path, so the request was let through unfiltered.
Basic Firewall [warning]: fail-open (runner): the firewall failed while evaluating the request -- LogicException "…" at /path/to/File.php:45 -- so the request was let through unfiltered.
Basic Firewall [warning]: fail-open (runner): the firewall could not start -- ConfigurationException "…" at … -- so the request was let through unfiltered.
Basic Firewall [warning]: not-evaluated (early): the wp-config.php path did not evaluate this request (no-autoloader), so the mu-plugin evaluates it instead, after any page cache. …
Basic Firewall [warning]: a challenge verdict on the wp-config.php path could not be answered (…), so the request was refused.
```

The firewall still fails open on a failure — a firewall that cannot run must not
be the reason a site is down — but never silently.

**The debug header.** With `define( 'BASIC_FIREWALL_DEBUG', true );` in
`wp-config.php`, above the snippet, every response the early path writes and
every request that reaches WordPress carries an `X-Basic-Firewall-Early` header
with the compact report as JSON:

```bash
curl -sI "https://example.com/some-path/?nocache=$RANDOM" | grep -i x-basic-firewall-early
# X-Basic-Firewall-Early: {"early":{"called":true,"evaluated":true,"reason":null,"autoloader":"option","library":"unscoped","mode":"exception","outcome":null,"failure":null,"refused":false,"responder":true,"failed_rules":[],"failed_rules_sampled":"debug"},"runner":{...}}
```

It carries no paths beyond a file name and no message text, but it does tell
anybody who can make a request how the firewall is deployed and whether it
evaluated them. **Troubleshooting only**: off unless the constant is defined,
and remove it when you are done. A page served from an edge cache carries
whatever header it was cached with, so bust the cache with a fresh query string.

## The private directory, and why WordPress makes this hard

Drupal has a private file system: a directory outside the web root, served only
through a code path that checks access. **WordPress has nothing of the kind.**

The plugin creates `wp-content/uploads/basic-firewall-private-<random>/` and
hardens it three ways:

| Guard | Works on |
|---|---|
| `.htaccess` | Apache, LiteSpeed |
| `web.config` | IIS |
| `index.php` | everything — but it only stops a directory *listing* |

**On nginx the first two do nothing at all**, and nginx serves a large share of
WordPress sites. This is not theoretical: on the stock nginx site this plugin was
developed against, `blocked.data`, `firewall.yml` and the log files were all
downloadable with HTTP 200. What leaks is the list of addresses you are blocking,
every decision the firewall has made, and your compiled configuration.

So two further things happen:

- **The directory name carries a random per-site suffix.** That is mitigation,
  not a fix, but it works everywhere with no configuration and it means an
  attacker has to be told the path before any of it is reachable.
- **Site Health asks the web server**, rather than assuming. It writes a canary
  and requests it over HTTP, and it asks for `.yml`, `.data` and a `.log` in a
  subdirectory — deliberately not a dotfile. An earlier version of that check
  probed a dotfile, which nginx commonly denies by name, and reported the
  directory *protected* while everything that mattered was being served.

If Site Health reports it exposed, fix it properly:

```nginx
location ~* /basic-firewall-private-[a-f0-9]+/ { deny all; return 404; }
```

Or move the directory out of the web root entirely, which is strictly better:

```php
// wp-content/mu-plugins/basic-firewall-path.php
add_filter( 'basic_firewall_private_path', fn() => '/var/private/basic-firewall' );
```

**Add the filter from an mu-plugin.** The firewall settles its directory once per
request, at `muplugins_loaded`, before any ordinary plugin or the theme has
loaded, so a filter added from one of those is never consulted — every request
goes on using the default directory. It is settled once on purpose: an answer
that changed partway through a request would have the admin write a compiled
file the firewall never reads. Site Health notices a filter added too late and
names both directories. The `wp-config.php` path takes the directory from the
snippet's `private_path` instead, so update that too.

### How stored paths resolve

Plainly, with no scheme:

| Stored | Resolves to |
|---|---|
| `blocked.data` | inside the private directory |
| `logs/firewall.log` | inside the private directory |
| `/var/private/firewall/blocked.data` | exactly that |

A relative path keeps the setting portable — it survives an export to another
site, it is per-site on a network, and it does not embed one environment's
filesystem layout. An absolute path is used as given, for a site that keeps this
data somewhere it chose. `php://stdout` and `php://stderr` are passed through
too, for a container that collects logs from the process.

**A relative path stays relative in the compiled file.** The plugin does not
expand it. The firewall library resolves `storage.config.storage_file`,
`storage.config.offense_file` and a file log handler's first argument against
the directory holding the configuration file that named them — and it does so
whether or not the file exists yet, which on a first run is all of them. The
compiled file lives in the private directory, so the destination is the same
either way; the difference is that the document says `blocked.data`, which is
what you typed, instead of ninety characters of absolute path belonging to one
machine. What the plugin does not delegate is stripping `..`, because a
relative path is only safe to hand onward once it cannot climb out of whatever
it will be resolved against.

The Drupal module writes `private://blocked.data`, because `private://` is a
real registered stream wrapper there. WordPress has no such thing, so that
spelling is not used here. Settings written by an early build of this plugin
that did use it are migrated on upgrade, and still resolve if they are not.

## Proxies and the client IP

Every rule that looks at an address depends on the client IP being trustworthy,
and Symfony only honours `X-Forwarded-For` once trusted proxies are established.
Until they are, both of these are true:

- every visitor appears to come from your proxy, so one visitor's offense blocks
  everybody and a per-IP rate limit counts the whole site as one client;
- and if you later trust too wide a range, anything on that network can forge the
  header and walk straight through IP allow-lists, block-lists and rate limits.

Drupal has `$settings['reverse_proxy_addresses']` and the module simply reuses
it. WordPress has no equivalent, so this plugin defines one rather than guessing
— there is no safe default between trusting nothing and trusting everything:

```php
// wp-config.php. Narrow this to the proxies that actually front the site.
define( 'BASIC_FIREWALL_TRUSTED_PROXIES', array( '10.0.0.0/8' ) );
```

### Local development is proxied too

DDEV, Lando and Docksal all route through a router container, so PHP sees the
router and the real client only in `X-Forwarded-For` — the same shape as
production, and none of them configure it for you. Measured on this plugin's own
DDEV site: a single blocked request recorded `172.20.0.5`, the router, and every
subsequent request from any client was refused.

```php
if ( getenv( 'IS_DDEV_PROJECT' ) === 'true' ) {
    define( 'BASIC_FIREWALL_TRUSTED_PROXIES', array( '172.16.0.0/12' ) );
}
```

Three parts of that are deliberate: the Docker range rather than the router's
address, because container addresses are reassigned on recreate; the
`IS_DDEV_PROJECT` guard, so a `/12` cannot follow the file to real hosting; and
no forwarded-host trust, because the host is what decides which URLs get
generated.

## Rule types

| Rule type | Matches on |
|---|---|
| IP address | Client IP — single addresses, CIDR blocks, `start-end` ranges, IPv4 and IPv6 |
| Request / URL | Method, host, path, scheme, port, query parameters, posted fields, headers, cookies |
| User agent | Automated flag, bot flag, device, browser, OS, brand, model — parsed, not string-matched |
| Rate limit | Requests per address — or per account, header or field — per time window, per pattern |
| Edge signal | The TLS fingerprint (JA3, JA4) or bot score your CDN computed. Needs a CDN sending the headers, and trusted proxies |
| ASN | Autonomous system number (`asn`) or organisation (`asn_org`). Needs a MaxMind ASN database |
| Geolocation | Country, continent, city, postal code, timezone, coordinates. MaxMind database or CDN headers |
| IP reputation | AbuseIPDB confidence score. Free API key, one cached lookup per visitor per day, fails open |
| Vulnerability score | A total of scores for the method, attack patterns, user agent and — with MaxMind databases — country and network, against risk levels you set |
| OWASP Core Rule Set | The full CRS ruleset, via `kanopi/crs-engine` |

Ten types. The vulnerability score type was withdrawn from 1.0 and is back,
rebuilt on the library's own scoring model; see
[Adding up suspicion](#adding-up-suspicion-the-vulnerability-score-type).

### What a Request / URL condition reads

`method`, `host`, `path`, `scheme`, `port` and `query_count`, and a member of a
family named in the second column: `query.<parameter>`,
`query_count.<parameter>`, `post.<field>`, `header.<name>` and `cookie.<name>`.
Those are what the library resolves; anything else resolves to
nothing, and a condition comparing against nothing never matches — or, negated,
always does, which on a block rule is every visitor.

- **The Referer and Content-Type headers** are `header.referer` and
  `header.content-type`. A condition stored as `referer` or `content_type` is
  compiled, and rewritten on upgrade, as the header it names.
- **`uri`, `body` and the `server` family are not offered**, because the library
  cannot read them. Use `path` and `query.<parameter>` for the first, a posted
  field by name for the second, and `host`, `port`, `scheme` or a header for the
  third. A stored condition on one is kept as it is — out of an "all" rule,
  removing a negated condition would widen what the rule matches — and reported
  on the rule, on the Status screen and in Site Health until you edit it out.
- **`port` compares as a number** with *is equal to*, *is not equal to* and *is
  one of*, because the library holds it as one and compares strictly. That
  holds for a value typed into a condition, which the plugin casts; not for a
  [referenced list](#on-rules-that-match-conditions), whose entries arrive as
  text, so an equality against a list on `port` is refused.
- **`query_count.<parameter>` is how many values the client sent** for one query
  parameter, and `query_count` with the Name left blank is how many parameters
  in all (`kanopi/firewall` 2.36.0). It is counted from the raw query string, so
  every way of sending a value counts the same:

  | Query | `query_count.f` |
  |---|---|
  | `f[0]=…&f[1]=…&f[2]=…&f[3]=…` | 4 |
  | `f[]=` ×4, sparse keys `f[0]`/`f[7]`/…, named keys `f[x]`/… | 4 |
  | `f=a&f=b&f=c&f=d` (PHP itself keeps only one) | 4 |
  | `f%5B0%5D=…` ×4 (encoded brackets) | 4 |
  | no `f` | 0 |

  `query.f` cannot do this: it resolves to nothing once `f` arrives as a list.
  The name is case-sensitive, as the application reads it. A count is compiled
  as a whole number for *is equal to*, *is not equal to*, *is one of* and the
  greater/less-than comparisons, since the library compares equality strictly,
  and a value that is not a whole number is refused on save. Against a
  [referenced list](#on-rules-that-match-conditions) the equality operators are
  refused, as they are for `port`; *is greater than* and *is less than* work.

#### Stop facet crawling

Bots walk search and listing pages through every combination of facets —
`?f[0]=type:article&f[1]=tag:a&f[2]=tag:b&f[3]=year:2026` — and each combination
is an uncacheable search. People rarely apply more than two or three. A Request /
URL rule, match **all**, response **challenge**:

| Look at | Name | Comparison | Value |
|---|---|---|---|
| `path` | | starts with | `/search` |
| `query_count` | `f` | is greater than | `3` |

- **Use challenge, not block.** A block also records the client and bans the
  address, so a person who really did apply four facets is shut out for the ban
  period. Somebody with five facets can pass a challenge. If you do use
  **block**, set **Record the client** to **No**, so the request is refused
  without a ban.
- **Pair it with an address-keyed rate limit on the search path**, such as
  `/search* 60 60` in a rate limit rule, for crawlers that stay under the cap
  and request thousands of combinations instead.
- Drupal's Search API names its facets `f`; use whatever your search plugin
  names its parameter. Facets packed into one value (`filter_color=red,blue`)
  are one parameter; match those with a regular expression on `query.<name>`.

#### `path` is the file the web server ran

Most of a WordPress site is served through `index.php`, but not all of it:
`wp-login.php`, `xmlrpc.php`, `wp-cron.php`, every `/wp-admin/*.php` screen and
any custom endpoint in the site's root are run directly by the web server. By
default the library works out `path` the way a front-controller application
would, and for a directly run file that leaves `/`, so a `/wp-login.php` rate
limit counted nothing, a rule on `/wp-admin` matched no screen, and a negated
path condition matched all of them (#30).

The plugin compiles `global.path_source: script_name`, from `kanopi/firewall`
2.34.0 ([kanopi/firewall#414](https://github.com/kanopi/firewall/issues/414),
[#415](https://github.com/kanopi/firewall/pull/415)). `path` is then the file the
web server ran (`SCRIPT_NAME`, plus any `PATH_INFO`), or the routed path when
that file is `index.php`: `/wp-login.php`, `/wp-admin/edit.php`, `/xmlrpc.php`,
and `/wp-admin/index.php` for the dashboard. That holds on both evaluation paths,
in rate limit patterns, in the log's `path` and in block records.

It's the file that ran, not the URL, and that's deliberate. The server decodes
and normalises the URL before it chooses a file, so `/./wp-login.php`,
`/%77p-login.php`, `//wp-login.php` and `/x/../wp-login.php` all run
`wp-login.php`. Matched as the raw URL, each would get past a `/wp-login.php`
rate limit or block. Matched as the file that ran, they're all `/wp-login.php`,
and no way of spelling the address changes that. Earlier builds of this fix
rewrote the request so the raw URL was matched. That's gone, and the request the
plugin hands the library is exactly what the server sent. WordPress's own view
of the request is untouched either way.

A request routed through `index.php` has no file of its own to match, so its
`path` comes from the request URI. From `kanopi/firewall` 2.35.0 that path is
normalised too, on both path sources
([kanopi/firewall#425](https://github.com/kanopi/firewall/issues/425)):
repeated slashes collapse, `.` segments (raw or `%2e`) go, percent-encoded
unreserved characters are decoded (`%2F` stays encoded), and `;params` are
dropped. So `//wp-json/…`, `/./wp-json/…`, `/%77p-json/…` and `/wp-json;x/…`,
which the server routes and WordPress serves as the REST API, all match a rule
or rate limit on `/wp-json/` (#51). `..` is kept as written, on purpose:
resolving it would turn `/wp-json/wp/v2/x/../../../y` into `/y` for the rules
while WordPress still served the REST API. The log's `path` and block records
show the normalised path.

**Case.** On a case-insensitive filesystem (macOS, Windows, some mounted
volumes) the server runs `wp-login.php` for `/WP-LOGIN.PHP`, and `path` keeps
the client's case, because it is the name the server was asked for. URL rules
compare paths without regard to case unless you tick *Case sensitive*, and
from `kanopi/firewall` 2.35.0 rate-limit patterns do too
([kanopi/firewall#426](https://github.com/kanopi/firewall/issues/426)), so a
`/wp-login.php` limit counts `/WP-LOGIN.PHP` against the same budget (#50). A
pattern written as a regular expression keeps its own flags, and the `path`
key component is lower-cased, so a lower-case path keys exactly as before.

`path` follows where the site's `index.php`, the front controller, is served:

| Layout | Site Address / WordPress Address | Compiled `base_path` | The login page matches as |
|---|---|---|---|
| At the web root | `/` and `/` | none | `/wp-login.php` |
| In a subdirectory | `/blog` and `/blog` | `/blog` | `/wp-login.php` |
| WordPress in its own directory | `/` and `/wp` | none | **`/wp/wp-login.php`** |
| Multisite, subdirectory network | `/site2` and `/site2` | the network's path | `/wp-login.php` |

- **Subdirectory.** The plugin compiles `global.base_path: /blog` from the Site
  Address. `/blog/index.php` is then the front controller, and `/blog` comes off
  the front of every other file, so rules and presets written for
  `/wp-login.php` and `/wp-admin` apply unchanged.
- **WordPress in its own directory** (Bedrock and similar). `index.php` is at the
  web root and the core files are under `/wp/`, so the front controller is
  `/index.php` and `base_path` has to be empty. A `/wp` base path would also make
  `/wp/index.php` the front controller, and then every front-end request would
  match as `/index.php`. So on this layout WordPress's own files match with
  their directory: **write rules as `/wp/wp-login.php`, `/wp/xmlrpc.php` and
  `/wp/wp-admin`**, or use *ends with* or *contains*. A condition that has to
  *equal* or *start with* `/wp-login.php`, and a rate limit on it (a rate limit
  pattern is always anchored), matches only the bare address, which the server
  routes through `index.php` and WordPress then redirects. The Test screen's
  default path is `/wp/wp-login.php` on this layout. This is a trade-off, and
  the plugin makes it on purpose: the only way to strip the directory is to read
  the path back out of the raw URL, and that brings the spelling bypass back.

  The library's WordPress presets need no change. From `kanopi/firewall` 2.35.0
  (Preset-Version 2 of `wordpress.yml` and `search-bots.yml`,
  [kanopi/firewall#420](https://github.com/kanopi/firewall/issues/420)) they
  match WordPress's files at any depth, on a segment boundary, so
  `search-bots.yml`'s crawler allow no longer covers `/wp/wp-login.php` (#45).
  Site Health's *request path* check recommends a fix only for **this site's own
  enabled rules** that would match a core file at the root and miss it under
  the prefix — `equals`, `is one of`, `starts with`, a regular expression, or a
  rate limit pattern — and lists each one; *ends with* and *contains* are fine
  as they are. The one preset it still names is an enabled preset's rate limit
  on a bare core path, such as `rate-limiting.yml`'s `/wp-login.php`, which the
  library has not changed. Referenced lists and the Advanced YAML are not
  examined.
- **Multisite.** On a subdirectory network, the server rewrites
  `/site2/wp-login.php` to the network's own `wp-login.php`, so the base path is
  the network's path and not each site's.

The compiled file is rebuilt when the Site Address or WordPress Address changes.
It's also rebuilt on the first request after updating to this version, so an
older compiled file without `path_source` doesn't outlive the update.

The Test screen builds its request with the server values a web server would
send (`SCRIPT_NAME` naming a direct file, `index.php` for anything else) and
lets the library resolve the path. A Site Health check, *Basic Firewall request
path*, reads `path_source` and `base_path` back out of the compiled file and asks
the library what a direct `wp-login.php` request resolves to. It's critical if
`path_source: script_name` is missing (for example, advanced YAML overriding it),
or if the login page or an ordinary page doesn't resolve to its own path. That
second case is a stale `base_path`.

### Responses

Six, evaluated in this order. Within a group, lower weights run first.

| Response | What happens | Recorded? |
|---|---|---|
| **Allow** | Let the request through and stop evaluating | no |
| **Mark** | Let the request through, and flag it | only if you say so |
| **Record** | Let the request through, and block them next time | yes |
| **Challenge** | Serve an interstitial the visitor must solve | no |
| **Redirect** | Send the visitor somewhere else | only if you say so |
| **Block** | Reject the request | yes, unless you say not to |

Two parts of that order are worth stating, because the obvious order is
different. **Mark and record do not end evaluation, and run even on a request
something below is about to refuse** — a signal that only appeared on requests
nobody refused could not be correlated with a block, and a honeypot has to
record the client even though something below ends the request. And **redirect
beats block** because the terminal responses run gentlest first: a redirect
leaves the visitor somewhere to go.

The last four arrived in `kanopi/firewall` 2.26.0, which the plugin's ^2.34.1
requirement covers. On an older library — possible when a site's own Composer
autoloader wins the race — they are not offered, and a rule carrying one is
skipped at compile time with a warning rather than compiled into something the
library would never evaluate.

**Refusing and recording are separate.** That split is what makes two common
setups possible:

- **A honeypot.** A rule catching a scanner on a bait URL wants it blocked
  *next* time, not to refuse the fetch it is already answering — refusing tells
  the scanner exactly which URL is wired, which is the one thing a honeypot must
  not do. That is `record`, or `mark` if you only want the signal.
- **A lockdown.** A rule that refuses everybody and records them leaves a block
  list full of customers once it is lifted, each on an escalating ban nobody
  asked for. Set **Record the client** to *No* on the block rule — or use
  [Lockdown](#lockdown-refuse-everyone-but-a-list), which is that, already built.

**Reading a mark from your own code.** A marked request is allowed through and
flagged, and the plugin hands that to WordPress on both evaluation paths:

```php
add_action( 'basic_firewall_request_marked', function ( array $marks ) {
    // e.g. log it, tag the session, vary the response
} );

// Or ask directly, any time after plugins_loaded:
if ( Kanopi\BasicFirewall\Runtime\Runner::is_marked( 'honeypot' ) ) { … }
```

The last mark applied is also mirrored into `$_SERVER['HTTP_X_FIREWALL_MARK']`,
for code that reads request headers the ordinary way. That is where PHP puts an
`X-Firewall-Mark` header the client sent, too, so one arriving with the request
is removed before evaluation on both paths: if the key is set, the firewall set
it.

A rule can also set a request header, for something downstream — a CDN, a log
pipeline — that was never written to know this plugin exists.

**Prefer a temporary redirect.** A rule's verdict changes with the next edit, and
a 301 is cached by browsers and intermediaries more or less forever: somebody
caught by a rule you later tune would keep being sent to the notice page long
after it stopped matching them.

**A redirect is a redirect in every mode that acts.** In `exception` mode the
library hands the redirect to the plugin rather than sending it, and the plugin
answers it the way the library would have — the destination, the status, and
`Cache-Control: no-store`. That holds on the wp-config.php path too — see
[`exception` mode before WordPress](#exception-mode-before-wordpress).

**A redirect has to name somewhere.** That is not tidiness. The library does not
reject a redirect rule with no destination when it loads; it throws when the
rule *matches*, so every request the rule was written for becomes a firewall
error — which the plugin fails open on, serving the visitor as though the rule
did not exist and never reaching a block rule below it. The rule screen refuses
to save one, and refuses a destination beginning `//`, which reads like a path
and sends the visitor to another site. Anything that bypasses the screen — an
import, WP-CLI, a hand-edited option — is caught by the compiler instead, which
skips the rule and says so on the Status screen. On a URL rule whose own path
conditions look like they match the destination, you get a warning: that
combination is a loop the visitor experiences as a dead browser.

A mark name has to be letters, numbers, hyphens and underscores, because it
becomes part of a request attribute key your code addresses. A redirect or mark
carries no status code of its own, so that field disappears when you choose
either.

**The Test screen names all three.** A redirect is reported as *Redirected*,
with the destination and status, and a record or mark as *Served, and recorded
for next time* or *Served, and marked*. Both of those serve the request by
design, and reporting them as *Allowed* — which is what the screen says when no
rule matched at all — would tell somebody testing their honeypot that it does
not work at the moment it has just caught them.

**Testing leaves nothing behind.** A test run writes no block, no offense and
no log line, and every rate limit — a preset's as well as your own — counts in
memory for the run, so testing a limited path as often as you like never spends
a real client's allowance.

### What a refused or challenged visitor sees

By default a blocked client gets one line of plain text, the **Message shown to
blocked clients** on the General screen. A visitor refused by lockdown gets the
library's own line, and a challenged visitor gets the library's interstitial in
English. From `kanopi/firewall` 2.37.0, each of the three can say what the site
wants, in its own language and colours:

| Page | Where | What you can set |
|---|---|---|
| Challenge | Challenge screen, *Challenge page* | Tab title, heading, intro line, button label, error message, notices, and its own language, CSS and stylesheet |
| Block | General screen, *Block and lockdown pages* | Off or on, tab title, heading. Its text is the banning message, a paragraph per line |
| Lockdown | General screen, *Block and lockdown pages* | Off or on, tab title, heading, message |
| All three | General screen, *Page appearance* | Language tag, extra CSS, a stylesheet |

The arithmetic challenge asks one sum per page. From `kanopi/firewall` 2.40.0
each question can be solved once and takes three answers, then the visitor is
given a new one. **Answers per question** on the Challenge screen sets the
limit, from 1 to 20
([kanopi/firewall#511](https://github.com/kanopi/firewall/issues/511)). Before,
one question took any number of answers, so a script could try every possible
sum.

#### The status a challenge is sent with

**Challenge page status** on the Challenge screen (`challenge.status_code`,
`kanopi/firewall` 2.41.0) sets the HTTP status the challenge page is sent with.
The default is **429**, and both block and exception mode follow it. Before
this setting, block mode sent the page as 200 and exception mode sent 503.

The 200 cost money on Pantheon. Pantheon counts each IP address and user agent
per day that gets a 200 from PHP as a billed visit, and doesn't count a 4xx
([Measuring Site Traffic](https://docs.pantheon.io/guides/account-mgmt/traffic/measure)).
So a challenge stopped a bot without stopping the bill, and under a
residential-proxy crawl that was most of what the rule handled (#97). 429 isn't
billed, and it tells the client to come back later.

| Status | Billed on Pantheon | Notes |
|---|---|---|
| 429 (default) | No | "Come back later". Sent with `Retry-After` |
| 403 | No | A crawler may treat the page as forbidden |
| 503 | Not documented | Temporary. Sent with `Retry-After` |
| 200 | Yes | For clients that won't show a non-2xx page |

`Retry-After` (`challenge.retry_after`, 60 seconds by default) is sent only with
429 and 503. Set it to `0` to send none.

Before relying on a non-200 status, send a challenge through your real stack. A
CDN or proxy may replace a non-2xx page with its own error page, and some apps'
built-in browsers do the same, which leaves the visitor nothing to solve. Keep
search engines you want indexed out of your challenge rules: a crawler that
keeps getting 429 or 503 backs off and can drop the page.

The challenge page's own CSS is added after *Page appearance*'s, so a site's
colours carry over and the challenge page only says what is different. Its own
language or stylesheet replaces the shared one, for that page only.

**Notices** are plain-text lines shown above the challenge form, each in its own
box (coloured by `--fw-notice-bg`, `--fw-notice-border` and `--fw-notice-text`):
a help address, or why visitors are being asked.

- **Text is plain text.** It is escaped once when the page is written, so it
  can't add markup. The block and lockdown text take the same `{{request.id}}`
  placeholder as the message, and `{{block.status}}` for the status sent.
  `{{block.rule}}` names the rule, and is best left out of anything a client
  sees.
- **Colours are CSS custom properties.** `:root { --fw-accent: #0b8f5a;
  --fw-accent-hover: #087448; }` in *CSS* recolours the button on all three
  pages. The others are `--fw-bg`, `--fw-text`, `--fw-card`,
  `--fw-card-shadow`, `--fw-muted`, `--fw-accent-text`, `--fw-accent-disabled`,
  `--fw-error`, the three `--fw-notice-*` and `--fw-input-border` (the math
  challenge's answer box). Selectors such
  as `.card` work too, but they belong to the library's markup and can change
  between releases.
- **A stylesheet is a path on this site or an `https:` URL.** A
  protocol-relative `//host/…` URL, `http:` and other schemes are refused.
- **A value the library can't use is refused on save.** The library refuses
  to start on a malformed language tag, CSS containing a closing `style` tag
  or an unusable stylesheet, and this plugin fails open when it refuses. So
  the screen asks the library about each value as it is saved and reports the
  problem in the library's words, and the compiler leaves out a bad value that
  arrived by import or a hand edit rather than writing it.
- **The block and lockdown pages have no script and no form**, and are sent
  with a `Content-Security-Policy` that allows neither. Styles, images and
  fonts from this site or over `https:` still load, so a logo in your
  stylesheet works.
- **JSON for API clients**, on the General screen, answers a client whose
  first preference is JSON with `{"error":"blocked","status":403,"request_id":"…"}`
  (or `"lockdown"`, with `retry_after`) instead of the page or the message. A
  browser lists HTML first and still gets the page.
- **The widget's own text** — ALTCHA's, Turnstile's, reCAPTCHA's — comes from
  the widget, not from these settings.

A whole HTML template of your own (`block_page.template`) and a page per rule
(`metadata.block_page`) are library features the screens don't offer. The
Advanced YAML can set them; see the library's
[Block and lockdown pages](https://github.com/kanopi/firewall/blob/2.x/docs/configuration/global.md#block-and-lockdown-pages).

### Challenge providers

The Challenge screen's **Provider** is the challenge a rule set to `challenge`
serves, unless the rule names its own.

| Provider | What the visitor does | Runs |
|---|---|---|
| **ALTCHA** (the default) | Nothing to solve: the browser does a small proof of work, 50–150 ms on a typical device. Needs JavaScript. Each solution works once. | On this site. The widget is the plugin's own copy (below). |
| **Arithmetic** | Adds two numbers. No JavaScript. | On this site. |
| **Turnstile** | Usually nothing. | Verified by Cloudflare: an account, keys, and an outbound request while the visitor waits. |
| **reCAPTCHA** | The checkbox (v2), or nothing (v3). | Verified by Google, likewise. |

**ALTCHA is the default from schema 14** (#80). Arithmetic used to be. Since
kanopi/firewall 2.39.0 its answer is no longer in the page
([kanopi/firewall#487](https://github.com/kanopi/firewall/issues/487)), but the
question is, so a script that reads the page and adds two numbers passes, and
the library's linter warns on every rule it answers. It keeps out clients that
don't try, and nothing more. A site already using arithmetic keeps it on
upgrade (upgrade routine 14 pins it if the stored settings name no provider),
and can switch on the Challenge screen.

**ALTCHA's widget is bundled.** Left to itself, the library loads the widget
from jsDelivr, which would put a third-party script, and a request carrying
each challenged visitor's address, on every challenge page. The plugin ships
`dist/altcha.js` from the `altcha` npm package at the version the library pins
(`assets/vendor/altcha/`, MIT licence) and compiles a root-relative
`widget_src` pointing at it, with its Subresource Integrity digest worked out
from the file, whenever the Challenge screen's **Widget script URL** is empty.
Enter a URL there to serve the widget from somewhere else; the digest field
then applies to that URL only. `AltchaWidgetTest` fails when a library upgrade
pins a different widget version, so the copy is replaced in the same pull
request. A remote provider saved without its keys (possible through import or
WP-CLI) now falls back to ALTCHA, not arithmetic.

### The pass cookie's name

A solved challenge is remembered in a cookie, `bfw_pass` by default. Its name
is the **Pass token cookie** field on the Challenge screen, and the name set
there is the one both evaluation paths issue and check. The field is required:
an empty name, or one containing spaces, commas, semicolons or other characters
not allowed in a cookie name, is refused and nothing is saved.

Some hosts or edge caches only forward cookies whose names match their own
rules, and drop the rest before the request reaches WordPress. The pass then
never comes back, and a visitor who solved a challenge keeps being challenged.
If that happens, set the name to one your host forwards (check your host's
documentation). The interstitial says so, in `block` and `exception` mode
alike (#46): a visitor challenged within two minutes of solving one, without
the pass, is told the verification cookie did not come back. That uses a
short-lived marker cookie named after the pass cookie (`<name>_solved`), so a
prefix chosen for your host applies to it too. The marker is set when the
challenge is solved, by whichever path answered it, and the line is added
through the library's own notice mechanism (`RequestChallenged::addNotice()`,
kanopi/firewall 2.35.0), so it appears on the library's page, above the form,
in both modes. The wp-config.php path reads the pass cookie's name from the
runtime sidecar beside the compiled file, which is written whenever the name
is not the default.

**On Pantheon** the Global CDN strips every cookie whose name does not start
with `STYXKEY_`, so the plain default would never come back (#78). When
`PANTHEON_ENVIRONMENT` is set, the default is therefore `STYXKEY_bfw_pass` (and
its marker `STYXKEY_bfw_pass_solved`): with no name chosen, or the stored
default `bfw_pass`, that is what is compiled, issued and shown in the field. A
name you chose yourself is left alone, but saving one without the prefix shows
a warning, and Site Health's **Basic Firewall challenge pass cookie** check is
critical while a challenge is in use with a cookie Pantheon will strip. It reads
the compiled file, so a name set in the Advanced YAML is checked too. The first
compile after upgrading renames the default on Pantheon. No pass is lost,
because none could have come back. Off Pantheon, nothing changes.

The prefix that lets the pass through also splits the cache. Pantheon keys its
cache on each `STYXKEY_` cookie's value, and a pass is different for every
visitor, so with the cookie sent to the whole site a visitor who has passed a
challenge misses the cache on every page until the pass expires
([kanopi/firewall#514](https://github.com/kanopi/firewall/issues/514)). From
`kanopi/firewall` 2.40.0, **Pass token cookie path** on the Challenge screen
(`challenge.cookie_path`) scopes the pass, and its marker, to where your
challenge rules are, such as `/search`. Pages outside it stay cached. It must
cover every challenged page. A pass earned on a page outside it is set for the
whole site instead, with a warning in the log, so nobody is challenged in a
loop. On Pantheon, the pass cookie check in Site Health recommends a path while
it is `/`. The default stays `/`, the behaviour before 2.40.0. A shorter pass
lifetime is the other way to narrow the window.

The library's `challenge.notice`, a fixed line shown on every challenge page
("Having trouble? Email help@example.com."), has no field on the Challenge
screen yet; set it in the Advanced YAML if you want one.

Changing the name invalidates passes already issued: each visitor holding one
is challenged once more.

### Giving a rule opening hours

Any rule can declare when it is awake, under **When this rule is awake** on the
rule screen: a timezone, a set of days, one or more hour ranges, and optionally
a first and last date. Leave it all alone and the rule is awake always, which is
what nearly every rule wants.

"Block this country outside business hours." "Turn this rate limit on for the
campaign." "Allow the deploy pipeline during the maintenance window." Each of
those is otherwise a rule somebody disables and remembers to re-enable — or
does not.

A range whose end is earlier than its start runs over midnight, so `18:00-06:00`
is the evening and the night that follows it. Several ranges can be given at
once, separated by commas — `09:00-12:00, 13:00-17:00` — and are compiled as a
list, because the library reads one string as one range and refuses a line of
several as malformed. A bare `until` date closes at the end of that day, so a
one-day campaign runs for the day. Ticking every day is the same as ticking
none, and a timezone on its own is not a window: neither is written into the
compiled file.

**The window is checked before the rule is evaluated**, not after. A sleeping
geolocation rule costs a comparison rather than a database lookup, and — more
usefully — a sleeping rate limit does not spend a request out of somebody's
budget for a window it was never going to enforce.

**The rule list says which rules are asleep, and when they wake.** A sleeping
rule matches nothing, which from the outside looks exactly like a broken one, so
the Response column answers it directly — *Block — asleep now (until Mon 18:00
PDT)* — in the rule's own timezone, rather than leaving you to work out what
time it is somewhere else. A window whose last date has passed says so, and one
the library cannot read says the rule is not running. An observing rule says
both: *Block — observing only, awake now (until …)*.

#### Daylight saving is followed, not corrected for

Comparisons are wall-clock time in the rule's own zone, so a window means what
somebody standing in that timezone would say it means:

- **Spring forward.** On the day the clocks jump from 02:00 to 03:00, a
  `01:00-03:00` window is simply shorter — no local time inside the gap
  happens, so none is matched.
- **Fall back.** On the day 01:30 happens twice, a window covering it is active
  both times, because both are 01:30 locally.

Neither is a bug being worked around. A rule about business hours should follow
the clock on the wall of the business.

#### Three things worth knowing

**The timezone defaults to your site's**, from *Settings → General*, not to UTC.
The library defaults an unnamed zone to UTC on purpose, so a rule means the same
thing wherever it is deployed — right for a library, wrong for this screen,
where somebody typing business hours means their own. The zone is always
written out, so the compiled file and the screen never disagree.

**A window that cannot be read stops the rule.** The library does not guess:
treating a schedule it cannot read as always-on would silently over-block, and
always-off would silently stop protecting, so the rule fails to start. The rule
screen hands the window to the library before saving and refuses what it
refuses, in the library's words. A window that arrives another way — an import,
WP-CLI — is caught by the compiler, which skips the rule and names it on the
Status screen.

**It needs the library to keep it.** Windows arrived in `kanopi/firewall`
2.27.0. On an older library — possible when a site's own Composer autoloader
wins the race — the window is not offered, a stored one is kept rather than
cleared by an unrelated edit, and the compiler skips a scheduled rule rather
than letting it run at all hours.

### Observing a rule before letting it act

Any rule can be set to **Observe only**, on the rule screen. It is evaluated
normally and every match is logged at `warning`, then treated as no match — so
evaluation carries on and every other rule enforces exactly as before.

This is the answer to the question every new rule raises: *what will this
actually catch?* Without it the options are enforcing a rule nobody has measured
and finding out from visitors, or setting the whole firewall to log mode and
stopping every other rule enforcing with it. Neither is a reasonable thing to
ask somebody, which is why unsure rules get left disabled, where they say
nothing at all.

The workflow it exists for:

1. Add the rule and tick **Observe only**.
2. Leave it a week.
3. Open the **Log** screen and set the enforcement filter to *Observed only*,
   with the rule chosen. That is exactly what this rule would have done.
4. Look at what it caught. If it is what you expected, clear the box.

Worth knowing:

- **It is independent of the response.** A block rule set to observe refuses
  nobody; a challenge rule set to observe challenges nobody. The response
  records what the rule *would* do, which is the thing you are measuring.
- **The rule list says so.** An observing rule's Response column reads
  *Block — observing only* rather than *Block*, because a page you opened to
  check what your firewall does should not tell you the opposite.
- **The Test screen says so too.** A request an observing rule matches is
  reported as *Matched, but only observed* rather than as allowed — otherwise
  testing the rule you just set to observe would report that it does not work.
- **It fails towards doing nothing.** The box is only offered when the installed
  library honours it. On a library that would ignore the key — possible when a
  site's own Composer autoloader wins the race — the compiler skips an observing
  rule and says so on the Status screen, rather than letting it enforce while
  the screen says it is watching.
- **A typo enforces.** The library accepts `log`, `block` and `enforce` in the
  underlying `metadata.mode` and warns about anything else, then enforces. That
  is deliberate upstream: `mode: observe` and `mode: lgo` are both easy to write
  and neither observes anything. The screen only ever stores a value the library
  accepts, so this concerns a hand-edited compiled file or Advanced YAML, not
  the interface.

### Adding your own rule type

Drupal discovers rule types by scanning for a PHP attribute. WordPress has no
discovery at all, so `basic_firewall_rule_types` is the whole extension story:

```php
add_filter( 'basic_firewall_rule_types', function ( array $types ): array {
    $types['acme_tarpit'] = new Acme_Tarpit(); // implements Rule_Type
    return $types;
} );
```

A contributed type is first-class. It appears in the rule type chooser labelled
*Added by another plugin*, sorts by its own weight alongside the shipped ones,
compiles into the same firewall configuration, and **its credentials are
stripped from an export** — because a type declares which of its own settings
are secret, and the exporter reads that declaration rather than a list of its
own. That is the only way the redaction guarantee can hold for code written
after the exporter was.

Two things it cannot do. It cannot take the id of a shipped type: the shipped
one wins and the collision is recorded, because silently replacing a type would
let a plugin change what an existing rule compiles to without anything in the
interface changing. And it cannot make the firewall library do something it
cannot do — `library_class()` has to name a plugin class the installed library
actually has, or the type reports itself unavailable and its rules are skipped
at compile time with a warning.

Removing a type is equally legitimate. A site that must not offer geolocation
can `unset( $types['geolocation'] )`, and the screen 404s accordingly.

### Referencing a list instead of copying it

An **IP address** rule can reference published lists by URL instead of carrying
copies of them. Add as many as the rule needs; each is fetched and shaped
independently.

The simple case is a URL and nothing else:

```yaml
- name: uptimerobot
  upstream: 'https://cdn.uptimerobot.com/api/IPv4andIPv6.txt'
  format: txt
  validate: cidr
  ttl: 86400
  on_error: last_known_good
  max_delta: 0.5
```

Most published lists are not that. AWS publishes ten thousand prefixes as JSON
and you want one service's:

```yaml
- name: aws-cloudfront
  upstream: 'https://ip-ranges.amazonaws.com/ip-ranges.json'
  format: json
  select: 'prefixes.*'            # the .* iterates; without it you get one record
  template: '{value[ip_prefix]}'  # {value} is the record; index into it
  validate: cidr
  max_delta: 0.25
  where:
    - service@equals:CLOUDFRONT   # 10,517 prefixes in, 211 out
```

Every field above has a control on the rule screen except `where`, nested
`template` maps, `header_row`/`delimiter`/`comment`, and `upstream` extras —
those go in a per-list **Advanced** YAML box that is merged into the definition.

| field | what it is for |
|---|---|
| **Format** / **Compression** | `txt`, `json`, `ndjson`, `yaml`, `csv`, `tsv`; gzip. Detected from the URL by default |
| **Select** | dot-path to the records, ending `.*` to iterate them |
| **Template** | `{value}` is the record — `{value[ip_prefix]}`, `{value[0]}` for a headerless CSV column, `{value[ip_prefix\|ipv6_prefix]}` for whichever key exists |
| **Check each entry is** | asserted per entry, so a feed that starts emitting hostnames is rejected rather than contributing entries that match nothing |
| **Refresh every** | how stale a cached copy may get |
| **If it cannot be fetched** | keep the last good copy (default), drop the list, or refuse to start |
| **Reject a change larger than** | a fraction: `0.5` refuses a refresh moving the entry count by more than half. The guard against a provider serving a truncated file — without it, an allow list that briefly returns empty silently stops allowing |
| **Required** | a load failure stops the firewall starting, overriding the policy above |

Three spellings are worth getting right, because each one fails *silently*:
`select` needs its trailing `.*`, `template` indexes through `{value[...]}`
rather than naming the key directly, and the declaration keys are snake_case —
`on_error`, not `onError`. A camelCase key is not rejected; it is ignored, and
the default quietly applies.

**Nothing is fetched while a visitor waits.** The request path runs with the
library's offline flag set: it reads a cached copy and nothing else, so an
outage at the provider cannot become latency here. The cache is filled out of
band, by a WP-Cron job on the interval set on the General screen, or by hand:

```bash
wp basic-firewall refresh-sources            # refresh anything stale
wp basic-firewall refresh-sources --force    # revalidate everything
wp basic-firewall refresh-sources --dry-run  # what is referenced, and what the cache holds
```

On a host where WP-Cron is disabled, set the interval to **Never** and call the
command from your own scheduler or deploy. The General screen reports when the
last refresh ran and how many entries each list contributed, because "this allow
rule stopped allowing" is otherwise a hard thing to trace.

A list behind a credential goes in the Advanced box as `upstream.auth`, and is
stripped from an export like every other credential the plugin holds — the
token, password or value, and every `upstream.headers` entry, on every rule type
that takes a list. A credential typed into the URL itself
(`https://user:pass@…`, or a parameter named `token`, `key`, `api_key`,
`password`, `secret`, `signature` and the like) is replaced with `***` and the
URL kept; a key in a parameter with any other name is not recognised, which is
one more reason to use `upstream.auth`. Prefer an `%env()%` token over the
literal value. On the rule screen the Advanced box shows a stored credential
and every header value as `[redacted]`: leave it to keep what is stored, or
type over it. The stored value is kept only while the list's URL is unchanged,
so changing the URL asks for the credential again. A credential in the URL is
shown as `***` there too, and kept by a save that leaves the URL as shown. Two things are refused outright when you
type them: an absolute path, and any scheme other than `http`/`https` — a source
is read at the web server's privilege, and this setting travels in an imported
configuration document. A relative filename resolves inside the private
directory.

### On rules that match conditions

The same editor appears on the **Request / URL**, **User agent**, **ASN** and
**Geolocation** rules, with one field more: what to compare each entry against.

```
List URL                  lists/crawlers.txt
Match each entry against  [header.user-agent ▾] [contains ▾] ☐ Invert
```

Each line of the list becomes one condition, so a file holding

```
GPTBot
CCBot
ClaudeBot
```

blocks all three by user agent, and adding a fourth name to the file changes
what the firewall enforces without touching the rule. That is the case worth
having: crawler names, scanner agents and probe paths all change on somebody
else's schedule.

The entry is compiled into the same structured condition a typed one produces,
rather than the `variable@operator:{value}` shorthand the library also accepts —
so a condition from a list and a condition from the form are evaluated by
identical code, including negation and the operator names this plugin uses. Set
**Template** by hand if you want something the two selects cannot express, such
as an AND group; it wins over the selects.

**A list of autonomous system numbers** compared with *is equal to*, *is one of*
or *is not equal to* is matched number by number. The library reads both the
visitor's number and each entry as a number (kanopi/firewall 2.35.0 and later),
so an entry can be written `16509` or `AS16509`, and a JSON list of integers
works as it is. For names, use *contains* on `asn_org`. Earlier versions of this
plugin compiled such a list into a digits-only pattern and skipped an entry
written `AS16509`; that workaround is gone, and a stored rule needs no change.

**A list compared for equality with `port` or `query_count`** works as
written, from kanopi/firewall 2.36.1, which this plugin requires: the library
compares a numeric entry with the visitor's number as a number
([kanopi/firewall#443](https://github.com/kanopi/firewall/issues/443)), so
"port is one of" a list matches and "port is not equal to" a list no longer
matches every request.

Before 2.36.1 every entry was compared as text against a number, so such a list
never matched, or, negated, matched every visitor. The plugin guards against
that rather than trusting a version: it evaluates a string port against a
request on that port, and only if the library still compares strictly does it
refuse the rule on the rule screen and skip it at compile time (naming it on the
Status screen and in Site Health). With the bundled library that check passes,
so the guard stays out of the way; it remains for a site whose own Composer tree
supplies an older library. A rule type declares which of its variables are
integers, so the same applies to any added later.

One difference from the IP rule is worth knowing: **a relative file reference is
resolved to an absolute path at compile time.** The library resolves
`storage.config.*` and log paths against the directory holding the config file,
and does *not* do the same for `metadata.sources.*.upstream`. Left relative it
would resolve against the process working directory — a different answer under
php-fpm, WP-CLI and cron, and all three wrong — so the list would load nothing
while the error policy hid the reason.

Not offered on rate limiting, IP reputation or the Core Rule Set: none of those
matches a list of values. The rule screen asks each type
whether it supports references and only offers the fields when it does.

### Naming a header, cookie or query parameter

A condition reads a named value through a **Look at** / **Name** pair, the same
split the Drupal module uses:

| Look at | Name | reads |
|---|---|---|
| `query` | `test` | `?test=…` |
| `header` | `x-api-key` | the `X-Api-Key` request header |
| `cookie` | `wordpress_logged_in` | that cookie |
| `post` | `log` | that posted field |
| `query_count` | `f` | how many values of `f` were sent; blank, how many parameters |

The Name column appears only for those families, and a family without a name
is refused — `query` on its own reads nothing, so a condition on it would save,
report itself active, and match nothing. `query_count` is the exception: blank,
it counts every parameter, so the bare name is stored as it is. A name written
with nothing after the dot (`query_count.` from WP-CLI or an import) is refused.

Stored as one string, `query.test`, which is what the library reads and what
every export, import and CLI command already carries; the two columns are a
display of it. A dotted variable that is not one of these families — the user
agent type's `client.name`, `bot.category` — is left whole.

This is a quick way to see a challenge without pretending to be a scanner: a
rule on `query` / `test` equals `1`, response **challenge**, and `?test=1` on
any URL raises the interstitial.

### Use `automated`, not `bot`

The user agent rule offers both, and the difference decides whether the rule
stops scanners:

| Agent | `bot:true` | `automated:true` |
|---|---|---|
| `sqlmap/1.7` | allowed | **blocked** |
| Nikto's default agent | **blocked** | **blocked** |
| `curl/8.0` | allowed | **blocked** |
| `python-requests/2.31` | allowed | **blocked** |
| `Googlebot/2.1` | blocked | blocked |
| iPhone Safari | allowed | allowed |

`bot` is backed by a curated crawler database that does not classify most scanners
or generic HTTP client libraries. **A rule written as `bot equals true` lets
sqlmap, curl and python-requests straight through.** The rule screen says so
where the variable is chosen. Nikto is the exception: its default agent
(`Mozilla/5.00 (Nikto/2.5.0) ...`) is in the database from
`matomo/device-detector` 6.5.2, which `kanopi/firewall` 2.34.0 requires, so
`bot` matches it on every install.

### Verifying a crawler is the crawler it claims to be

A user agent is whatever the client typed. An allow rule for `bot equals true`
is therefore a skeleton key: anyone can send `Googlebot/2.1` and be let past
every rule below it. Since that is a rule people are actively encouraged to
write, the hole is worth closing.

Tick **Verify the crawler** on a user agent rule and list the domains you
accept — `googlebot.com`, `search.msn.com`, `applebot.apple.com`,
`duckduckgo.com`. The firewall then does the round trip Google, Bing, Apple and
DuckDuckGo all document: reverse-resolve the address, check the hostname sits in
a domain you named, then forward-resolve that hostname and confirm it comes back
to the address it started from. Reverse DNS alone proves nothing — anyone
controlling an address can put any name on it — so the forward confirmation is
the part that makes it proof.

Matching is on a label boundary, so `googlebot.com` does not accept
`evilgooglebot.com`. The screen refuses anything that is not a domain — a URL, a
wildcard, a bare `com` — and refuses verification with no domain listed, since
the library treats that as matching nobody.

An import, WP-CLI or a hand edit is not refused, so it keeps what the screen
would have: the entries that are not domains are dropped and the verify box
stays ticked. A rule left verifying against no domain at all — every entry was
`*.googlebot.com`, say — is **skipped when the configuration is compiled**, and
named on the Status screen and in Site Health. It is never compiled without its
verification, because an allow rule on the agent alone lets anyone through who
sends `Googlebot/2.1`.

It **fails closed**: no PTR record, a hostname outside your list, a forward
lookup that does not return, or DNS being unreachable all mean the rule does not
match. On an allow rule that is the safe direction — an unverified client is
simply treated as ordinary traffic.

**A local caching resolver is a prerequisite.** Verification was measured
upstream at about 112 ms cold — 38 ms reverse plus 74 ms forward — against
3.5–5 ms for the firewall's entire evaluation. `systemd-resolved`, `dnsmasq` or
`unbound` takes that to roughly 2 ms. A cached verdict costs 0.02 ms, and
verification only runs *after* the rule's conditions have matched, so most
requests never pay it. But the cold figure is what a cache miss costs, and PHP
cannot put a timeout on a DNS lookup — neither `gethostbyaddr()` nor
`dns_get_record()` accepts one — so without a local resolver a slow nameserver
is bounded only by the system resolver's own retries. The library trips a
breaker after one slow lookup, and fails closed until it resets. Where the host
has no local resolver and you can't add one, use a provider instead (below).

#### Who makes the lookups

From `kanopi/firewall` 2.38.0, the lookups can go to a DNS-over-HTTPS
**provider** instead of PHP, and each one is then cut off at a time limit
([kanopi/firewall#473](https://github.com/kanopi/firewall/issues/473)). Choose
it under **Crawler verification** on the General screen:

| Choice | What it does |
|---|---|
| **PHP's own lookups** (the default) | `gethostbyaddr()` and `dns_get_record()`, through the host's resolver. Nothing is sent anywhere, and there is no time limit. Right with a local caching resolver. |
| **Cloudflare** | `cloudflare-dns.com`, connecting to `1.1.1.1` |
| **Google Public DNS** | `dns.google`, connecting to `8.8.8.8` |

**Choosing a provider is the opt-in, and it sends the provider personal data.**
For each address a verifying rule asks about, the provider receives the
address's reverse-DNS name (the visitor's IP address, written backwards) and the
hostname being confirmed. That happens only for requests that claim to be a
crawler a rule verifies, and a verdict is cached, so an address is sent at most
once an hour. Under the GDPR an IP address is personal data: read the provider's
terms and privacy policy, which the library's
[Reverse DNS](https://kanopi.github.io/firewall/2.38/configuration/reverse-dns/)
page summarises, and check your privacy notice covers it. An untouched site
compiles no `reverse_dns` at all.

**Time limit per lookup** defaults to 300 ms and applies to a provider only. It
includes connecting and the TLS handshake, so set it well above the provider's
usual answer time. Upstream measured a first verification at 66–93 ms and later
ones at 19–40 ms, since each PHP worker keeps its connection open. A verification
makes up to three lookups, and the breaker's threshold follows the limit (twice
it, plus 50 ms), so lookups that worked don't trip it.

A user agent rule can choose a different provider, or a different limit, for
itself alone. It can't choose PHP's own lookups while the site uses a provider:
the library has no way to say that. A provider needs PHP's curl extension.

To use a resolver you run, define it as a provider in the advanced YAML and name
it there; the library's docs give the shape:

```yaml
global:
  reverse_dns:
    provider: internal
    providers:
      internal:
        resolver: "Kanopi\\Firewall\\Utility\\ReverseDns\\DnsOverHttpResolver"
        options:
          endpoint: "https://resolver.internal/dns-query?name={{ dns.name }}&type={{ dns.type }}"
          address: 10.0.0.53
```

That class name is the one a Composer install uses. In a release zip the library
is namespace-scoped, so write it as
`Kanopi\\BasicFirewall\\Vendor\\Kanopi\\Firewall\\Utility\\ReverseDns\\DnsOverHttpResolver`.
A class that doesn't exist is caught as below, not left to stop the firewall.

**A choice the library can't use is left out, not compiled.** The library
refuses to start on an unknown provider, `provider` and `resolver` both set, or a
provider on a PHP without curl, and this plugin fails open when it refuses: every
rule would stop, to fix a slow lookup. So the screens refuse such a value when it
is saved, in the library's words. When one arrives another way (an import, the
advanced YAML), the compiler leaves out the whole lookup configuration, reports
why, and verification uses PHP's own lookups. Site Health reads the compiled file
back from a web request, says where each verifying rule's lookups go, and raises
it as critical if the library would still refuse it there, such as when curl is
loaded for WP-CLI but not for the web server's PHP.

Switching starts afresh: the library caches verdicts per provider, so a crawler
PHP's failing lookups refused isn't still refused a day later.

#### It is not switched off by keeping rule lists offline

The plugin keeps every rule-list refresh off the request path, by defining
`KANOPI_FIREWALL_SOURCES_OFFLINE` on both evaluation paths. Until
`kanopi/firewall` 2.33.0 the verifier read that same switch, so on a default
install every verifying rule matched nobody, with nothing but a debug line to say
so. The Drupal module answered that by refusing to save verification until the
site opted out of offline sources — which also lets rule lists refresh while a
visitor waits.

2.33.0 gave verification its own switch, and the compiler writes
`verify_offline: false` on every rule that verifies: ticking the box is asking
for the lookups. `BASIC_FIREWALL_SOURCES_OFFLINE` goes on meaning only what its
name says.

On an older library — possible when a site's own Composer autoloader wins the
race — the old behaviour is refused rather than faked. The screen will not save
verification that cannot run, and Site Health reports an existing rule in that
state as critical, because such a rule silently matches nobody. On a library too
old to verify at all, the setting is not offered and the compiler skips a rule
carrying it: that library would ignore the key and let every self-declared
crawler through.

### Reading what the CDN worked out

The **Edge signal** rule matches on what a CDN computed at the edge and this
site cannot: a **TLS fingerprint** — `ja3`, `ja4` — which identifies the client
stack rather than what it claims to be, so a script wearing a browser's user
agent still negotiates TLS like a script; and a **bot score**, the edge's own
verdict from signals that never reach the origin. Arrived in
`kanopi/firewall` 2.27.0, which the plugin's ^2.34.1 requirement covers.

Choose the CDN — Cloudflare, Fastly, or *something else* with the header names
typed as `signal: Header-Name`. Akamai and CloudFront are not named on purpose:
Akamai's headers are configured per property and CloudFront computes no bot
signal, so a named profile for either would be invented header names that look
authoritative and match nothing.

Three things to know before writing one:

- **An edge header is a claim, not a fact.** Anything that can reach the site
  directly can send `Cf-Bot-Score: 99`, so the library believes these headers
  only on a request that arrived through a trusted proxy. Without
  [trusted proxies](#proxies-and-the-client-ip) the rule matches nothing and
  logs a warning on every request, and the rule screen says so.
- **None of the headers arrive by default.** Cloudflare's need Managed
  Transforms switched on per zone; Fastly's are set in VCL. A missing header
  matches nothing rather than matching wrongly.
- **Cloudflare's bot score runs backwards.** 1 is certainly a bot and 99
  certainly a human — the opposite of every other score in the firewall. The
  rule that blocks bots is `bot_score` *is less than or equal to* `5`. Written
  the habitual way round, `bot_score` *is greater than* `30` on a block rule
  blocks the humans, and it looks like it is working: what it lets through is
  the automation. Try it with **Observe only** first.

A custom CDN naming no header the library can read, or a signal it does not
know, is refused on the screen and skipped by the compiler: the library refuses
to start on either, and a firewall that cannot start fails open on every rule.

### Where a location or a network comes from

A **Geolocation** rule reads from one of two places, chosen on the rule under
*Reader*; an **ASN** rule reads only the first.

- **A MaxMind database**, looked up on this server. Authoritative, needs no
  proxy configuration, and fills every field — but MaxMind databases cannot be
  redistributed, so the plugin never ships one. Give the path to the `.mmdb`
  file: relative resolves inside the private directory, absolute is used as
  given. A path to a file that is not there yet saves with a warning, because the
  download job may not have run; until it does, the rule matches nothing.
  Keeping the file current is up to you: the plugin reads it and never downloads
  it, so it has no use for a MaxMind license key and does not ask for one. (An
  earlier version stored one that nothing read; it is deleted on upgrade, and an
  import that still carries it leaves it out and says so.)
  **The database has to be the right kind.** Geolocation looks every field up —
  country included — in a City database (GeoLite2-City or GeoIP2-City); ASN needs
  GeoLite2-ASN. The reader refuses any other kind on every lookup, so a Country
  database behind a geolocation rule would match nobody. The database's own type
  is checked, and the wrong one is reported on the rule, on the Status screen and
  in Site Health.
- **The lookup your CDN already did**, read from a request header. Nothing to
  license and no lookup cost — but a geo header is a claim, not a fact. Anything
  that can reach the site directly can send `CF-IPCountry: US`, so the firewall
  believes it only from a trusted proxy, and the rule warns when the site has not
  said it is behind one. Only Cloudflare sends anything unasked, and only the
  country; a field the CDN does not send matches nothing rather than wrongly. For
  a CDN not in the list, map each field to its header, one `field: Header-Name`
  per line. The fields are the library's — `country`, `country.name`,
  `continent`, `city`, `postal`, `region`, `location.latitude`,
  `location.longitude` — and any other is refused, because the library refuses
  to start on it and the firewall then fails open on every rule.

Switching source keeps the other one's settings, so switching back loses nothing.

Conditions use the library's names for what a lookup returns, whichever
source answers: `country`, `country.name`, `continent`, `city`, `postal`,
`location.timeZone`, `location.latitude` and `location.longitude` on a
geolocation rule; `asn` and `asn_org` on an ASN rule. Anything else resolves to
nothing, which is why the rule screens offer no other. Earlier releases offered
`country_name`, `timezone`, `latitude`, `longitude` and `organization`, which
matched nothing; they are rewritten on upgrade and translated if one arrives in
an import. `network`, once offered on the ASN rule, is not something the library
reads at all — a rule still carrying it says so, and a network block belongs in
an IP address rule. An autonomous system number can be typed with or without
its `AS`.

**Coordinates are numbers.** "Is greater than" and "is less than" draw an area,
and work from either source. "Is equal to", "is not equal to" and "is one of"
match only the exact coordinate — a city's, since that is what a lookup
returns. A MaxMind database answers with floats and the library compares those
operators strictly, so on a database-backed rule the value is compiled as a
number: `51.5142` matches a visitor at 51.5142, and `not equal to` no longer
matches everyone. A CDN sends the coordinate as text, which already compares
as typed, so a header-backed rule compiles it unchanged. Coordinates in a
referenced list are filled in after compiling and stay text, so an exact match
against a database belongs in the rule's own conditions.

### Adding up suspicion: the vulnerability score type

Some requests are only suspicious in combination — a `DELETE` carrying a
scanner's user agent, from a hosting network, to a path with an encoded
`<script`. The vulnerability score type adds a score for each thing a request
looks like, and matches on the total. It is the library's `VulnerabilityScore`
plugin, and the form holds exactly what that plugin reads and nothing else.

**Risk levels** decide what a total means. One per line:

```
medium 20 pass
high 40 match 0 3600
critical 60 match 403 86400
```

A request's level is the one with the highest threshold its total reaches. The
rule matches only when that level says `match` (the library's `block: true`),
and then does whatever the rule's response is: block, challenge, record, and
so on. A `match` level may name a status code and a ban length in seconds that
override the rule's — `0` keeps the rule's code. A `pass` level only names the
score in the log. Refused, because the library would read them as something
nobody means: no level that matches; a matching level at zero or below (every
plain request scores zero); two levels with one name or one threshold (the
library keeps one); and a `pass` level above a `match` level, which would let
the highest-scoring requests through.

**Scores**, each its own field:

| Field | One per line | Notes |
|---|---|---|
| Request method | `DELETE: 25` | A method not listed scores nothing |
| Attack patterns | `score type where pattern` — `30 contains uri /.env` | `regex`, `contains` or `exact` (the last two ignore case); where is any of `uri`, `query_string`, `body`, `headers`, comma separated. Every pattern that matches adds its score once |
| User agent | `score type pattern` — `50 contains sqlmap` | Only the **first** line that matches counts, so put the highest first. `20 regex /^$/` scores a missing user agent |
| Country | `CN: 30` | Needs a MaxMind **Country** database; a City one is refused by the lookup this uses |
| Network (ASN) | `4134: 30` | Needs a GeoLite2-ASN database. Negative scores lower the total, which is how a trusted network offsets a country |
| Network organisation | `hosting: 15` | Anywhere in the organisation name, ignoring case; only the first line that matches counts. Needs the ASN database |

A regular expression needs the same delimiter at both ends — the library
refuses `(abc)i` and `^$` and the pattern would never match, so the form refuses
them too. The query string is read URL-encoded, so a space there is `%20`: the
default SQL injection pattern allows for `%20` and `+` as well as a space.
Country and network scores with no database path are refused rather than
saved, because the library skips a signal it has no reader for without a word.
A database that is missing, unreadable or the wrong kind is reported on the
rule, on the Status screen and in Site Health.

The defaults are a working subset of the library's `malicious-requests` preset:
its method scores and risk levels, six attack patterns and four scanner user
agents, chosen so a request needs a clear attack signature, or several weaker
signals, to reach the first level that matches. Start it observing (see
[Observing a rule before letting it act](#observing-a-rule-before-letting-it-act)) to see
what it would match before letting it act. At the `info` log level the library
also logs every request's `total_score`, `risk_level` and the scores that made
it up.

**Rules saved before 1.1.** The withdrawn type stored a threshold and a set of
weights, which the library never read, and 1.0 skipped those rules and named
them in Site Health. Upgrading translates each one it soundly can: a threshold
with no weights becomes one level that matches at that threshold, with the
default scores, and the rule keeps its response and whether it was switched
on. A weight was one number for a whole signal, and the library scores each
method, pattern and country separately, so there is nothing to map one to
without guessing. A rule with weights is kept exactly as it was, switched off,
and named on the Status screen, in Site Health and in the rule list until you
set its scores and levels and save it, or delete it.

### How a rate limit counts

The counter is keyed on the visitor's **address and the pattern that matched** —
not on the path they asked for. That one detail decides how every limit behaves,
and it is the opposite of what "requests per path" suggests:

| You configure | What it actually limits |
|---|---|
| `/api/*` at 100/min | 100 per address across **everything below `/api/` combined** |
| `/wp-login.php` at 5/min | 5 per address for that exact path |
| the fallback | **one** count per address across all uncovered paths together |

**Visitors sharing an address share a count** — one office behind one NAT, a
corporate VPN, a school, a mobile carrier's gateway. And a path that both opens
and closes with a slash (`/api/`) satisfies the library's "is this a regex?" test
and matches any path *containing* `api`. Use `/api/*` or `/api`. The rule screen
rejects the ambiguous form.

#### Counting something other than the address

A fourth field on a limit line names what to count, comma separated, using the
vocabulary the Request / URL rule uses — `path`, `method`, `host`, `scheme`,
`port`, `query`, `query_count`, `header.x`, `post.y`, `cookie.z`, `query.q`,
`query_count.q` — plus `client_ip` and `rule_pattern`, which are what a line
without one counts:

```
/wp-login.php 5 300 post.log                  # the account being tried, from anywhere
/wp-json/* 100 60 client_ip,path              # each endpoint, rather than the API as a whole
/search* 30 60 client_ip,query_count.f        # each address, per number of facets applied
```

`query_count.f` is the number of values of `f` the request sent, counted as the
URL rule counts it (`kanopi/firewall` 2.36.0).

`log` is the username field on WordPress's own login form. Arrived in
`kanopi/firewall` 2.27.0, which the plugin's ^2.34.1 requirement covers.

The prefix (`post`, `POST`) and a header name are read in any case: headers are
case-insensitive, so `header.User-Agent` and `header.user-agent` are the same
count. A form field, cookie, query or query count name is **case-sensitive** and is read
exactly as written — `post.userName` counts the field `userName`, not
`username` — because that is how the form, the browser and PHP all name it.
That needs `kanopi/firewall` 2.33.2; before it the library lower-cased every
component, and the screen refused a capitalised name rather than store one that
could never be found.

**Read this before reaching for it:** the two key shapes catch opposite attacks,
and swapping one for the other removes protection while looking like it adds
some.

| Keyed by | Catches | Misses |
|---|---|---|
| address | one client hammering many accounts | a botnet against one account |
| identity, such as a posted username | many clients against one account | one client walking a list of usernames, which gets a fresh budget per name |

An identity-keyed limit also **never bans**. The library records no offense for a
key without `client_ip` in it, and the reason is stronger than "the address is not
what misbehaved": the block list is keyed on the address, so banning there would
let an attacker spend a victim's account budget from their own machines and get
the *victim's* address banned — for everything, lengthening each time if
escalation is on. The request is still refused; only the durable ban is
withheld.

So an identity-keyed limit alone leaves brute force unprotected and nothing on
the block list. Keep the address-keyed limit and add the identity-keyed one
beside it, rather than replacing it. The rule screen says so when you save one
without a companion, and Site Health says so for as long as it stays that way.
A key that *includes* `client_ip` — `client_ip, post.log` — is still
address-keyed as far as banning goes, and is not warned about.

**The companion has to be a separate rule.** Within one rate limit rule the
library uses the first line whose pattern matches and never looks further, so
two lines for `/wp-login.php` in the same rule leave the second doing nothing:

```
# Rule "Login accounts"
/wp-login.php 5 300 post.log

# Rule "Login addresses" — a second rate limit rule
/wp-login.php 50 300
```

The screen refuses the same pattern twice in one rule for that reason, and
warns (and saves) when a line can never run because an earlier line in the same
rule covers it: `/log*` before `/login`, `/api*` before `/api/v1/*`, or
`/login` before `/LOGIN`, since patterns ignore case. The warning names the line
that takes the requests. Patterns written as a regular expression are left
alone, because whether one arbitrary regex covers another cannot be decided.
These are the same cases `firewall-check --lint` reports from kanopi/firewall
2.35.1, asked of the library's own pattern matcher
(`RateLimit::patternToRegex()`), so the two cannot disagree.

The pairing check (on save and in Site Health) judges coverage the way the
library does since 2.35.1: by the line that actually runs. A line an earlier one
covers neither needs a companion nor counts as one; a companion is the line of
another **enabled** rule that takes the request, so a switched-off address
limit no longer silences the warning; and paths are compared without regard to
case, so `/LOGIN` in another rule pairs `/login`. For an exact path the check
asks which line of the other rule matches it first, so an address-keyed
`/wp-*` in another rule is recognised as covering `/wp-login.php` (the library's
lint, which compares paths as written, still warns about that one). A wildcard
or regex pattern is paired only by the same pattern.

It also counts every attempt against the named account from anywhere, which
means anyone can spend that account's budget for it: five failed logins as
`alice` lock `alice` out for the window. That is the classic account-lockout
trade — choose it when credential stuffing is the bigger worry. Setting
**Record the client** to *Yes* on such a rule overrides the library's refusal to
ban, and hands the ban to whichever address trips the limit next — usually the
account's owner. The screen warns when you do.

A component the library cannot resolve (`pots.log`, a bare `post`) is refused
outright, because it would put every request in one bucket and let one visitor
spend the allowance for the whole site. A name spelled in the wrong case is not
something the screen can catch — `post.username` on a form that posts `userName`
is a field that is never there, with the same result — so copy the field name
from the form exactly.

#### Where the counts are kept

Each rate limit rule keeps its own counters — in a file in the private
directory, a database table, or Redis — chosen with **Keep the counters in** on
the rule. A file is enough for one web server; several servers behind a load balancer
each keep their own file and each allow the full limit, so use the database or
Redis there. The Redis password and a DSN are typed and never shown: the field is
always empty, leaving it blank keeps what is stored, and *Remove the stored
value* clears it. Both are stripped from an export and shown as `[redacted]` on
the Compiled screen, and a password is kept by an import only while the Redis
host and port are unchanged.

### Regular expressions

**Write the pattern only.** No delimiters, no flags:

```
^/wp-admin              not   #^/wp-admin#
(sqlmap|nikto|wpscan)   not   #(sqlmap|nikto|wpscan)#i
```

The delimiters are added when the rule compiles, and the *Case sensitive* box
beside the field becomes the `i` flag — so it means the same thing on this
operator as on every other one. A delimiter that appears in your pattern is
handled: the plugin picks one that does not, and escapes if it has to.

A pattern pasted with its own delimiters is unwrapped rather than refused,
because anyone who has written regular expressions before will type them out of
habit. The box still decides the case, so `#foo#i` saved with *Case sensitive*
ticked compiles to `#foo#`.

**Slashes are the exception.** A pattern that opens and closes with `/` is
taken as written, because `/` is the path separator: `/wp-admin/` means the
wp-admin directory and compiles to `#/wp-admin/#`, matching
`/wp-admin/options.php` and not `/wp-admin-guide`. Only with flags after the
closing slash — `/wp-admin/i` — is it read as delimiters and unwrapped. Saving
the rule, or anything else, never changes the pattern you wrote.

Two problems disappear with this, both of which were silent:

**An undelimited pattern used to match nothing.** The field accepted
`^/wp-admin`, the library rejected it, and the rule saved and reported itself
active. There was a validation message about it; now there is nothing to warn
about.

**Case-insensitivity used to rewrite the pattern.** The library implements it by
lowercasing both sides of the comparison — and for this operator one side is the
pattern. Lowercasing a pattern does not make it case-insensitive:

| written | would have run as | |
|---|---|---|
| `\D` non-digit | `\d` digit | **inverted** |
| `\W` non-word | `\w` word | **inverted** |
| `\S` non-whitespace | `\s` whitespace | **inverted** |
| `[A-Z]` | `[a-z]` | different class |

So `#\D+#` matched only numbers. The pattern now reaches the library exactly as
assembled, with case carried by its flag, which is where a regular expression
has always expressed it.

Patterns stored by an earlier version are rewritten on upgrade — the delimiters
come off, slashes included since they were delimiters then, and an `i` flag
becomes an unticked box, so nothing changes about what a rule matches or in
which case. A value delimited any other way is also unwrapped wherever one
turns up, so a document that skipped the upgrade still loads.

## Presets

A preset is a rule set the firewall library ships — AI crawlers, malicious URLs,
honeypot paths, rate limiting, headless browsers, the Pantheon storage convention.
Tick one on the Presets screen and it is included **by reference**, not copied,
so it updates when the library does. `wp basic-firewall sources` lists what is
available, and the Compiled screen is the only place that shows what a preset
actually contributed.

The reference is `{presets_dir}/<name>.yml`, the library's own token for its
presets directory, not an absolute path. The compiled file lives in the uploads
directory, which gets copied between environments (pull a live site's files into
a local one and its compiled file comes along), and an absolute path names the
other environment's plugin directory. From kanopi/firewall 2.39.0 an include
that names a missing file stops the firewall starting while **Report a
configuration that fails to load** is on
([kanopi/firewall#516](https://github.com/kanopi/firewall/issues/516)), so:

- an enabled preset that no longer exists is left out, and reported as a compile
  problem;
- Site Health's **Basic Firewall compiled configuration** check is critical if
  the compiled file includes anything that isn't there, such as a file compiled
  before this release and copied from another environment. **Rebuild the
  firewall** fixes it.

From `kanopi/firewall` 2.40.0 every rule in a shipped preset is named after its
file (`ai-crawlers`, `malicious-requests`, …), so the **Log** screen's *Rule*
column and filter say which preset matched instead of `Url`. Rows written
before keep the old value. Avoid giving a rule of your own a preset's name: the
library warns about duplicate names.

The Compiled screen shows every credential in the file as `[redacted]` —
passwords, secret keys, tokens, API keys, a list's headers and the credential in
a list URL — along with anything the settings hold at a secret path, wherever it
was compiled. The file itself keeps them, because the library reads it. An
`%env()%` token is shown as written.

### The `wordpress` preset is withheld

The library ships a `wordpress` preset written for sites that do **not** run
WordPress, where `/wp-admin`, `/wp-login.php`, `/xmlrpc.php` and `/wp-json` are
only ever probes. Enabling it on a WordPress site locks every administrator out
and breaks the block editor.

It is therefore not offered: the Presets screen lists it under *Not available on
this site* with that reason, and the compiler refuses it with the same reason
recorded as a problem if it arrives some other way — an imported document, or a
hand-edited option.

### Retired, challenge-only and storage-only presets are withheld

More presets the library ships are withheld the same way, listed under
*Not available on this site* with the reason and refused by the compiler:

- **A retired preset**: any whose file says `retired:` at the top, as
  `logging-pantheon.yml` does from kanopi/firewall 2.39.0
  ([kanopi/firewall#500](https://github.com/kanopi/firewall/issues/500)). It
  configures nothing, and the library would record a warning each time it
  loaded. The reason shows the library's own note on what to use instead. A site
  that already had it enabled compiles without it, and it is dropped from the
  saved list the next time the Presets screen is saved.
- **A preset that only sets challenge settings**, such as
  `challenge-pantheon.yml`. The Challenge screen owns the provider and the pass
  cookie name. An included file overrides the file that includes it, so the
  preset would replace the screen's values while the screen kept showing its
  own.
- **A preset that only sets storage**, such as `storage-pantheon.yml`, and the
  same for any preset that sets nothing but keys a screen owns (`challenge`,
  `storage`, `logger`, `global`). `storage-pantheon` replaced the Storage
  screen's block list while the Storage screen, Site Health and **Blocked
  clients** kept describing the screen's (#86). Its block list is a database
  table reached through Pantheon's `PRESSFLOW_SETTINGS`, which on a Pantheon
  WordPress site is WordPress's own database, so the Storage screen's
  equivalent is **Database** storage with **Reuse WordPress's credentials**.
  A site that had it enabled is moved there on upgrade: the preset is turned
  off, and the blocks still in force and the offense history are copied from
  its tables (`firewall_storage`, `firewall_offenses`) into the Storage
  screen's, so no block stops applying. The old tables are left in place, and
  the Storage screen says so until they are dropped.

Every other preset is unaffected.

### Contributing a preset

`basic_firewall_presets` takes either a path to a YAML file or an inline array:

```php
add_filter( 'basic_firewall_presets', function ( array $presets ): array {
    // A YAML file shipped with your plugin.
    $presets['acme_edge'] = array(
        'label' => 'Acme edge rules',
        'file'  => plugin_dir_path( __FILE__ ) . 'firewall/acme-edge.yml',
    );

    // Or the same thing inline, written out to the private directory on rebuild.
    $presets['acme_inline'] = array(
        'label'  => 'Acme inline rules',
        'config' => array(
            'plugins' => array(
                array(
                    'plugin'   => 'Kanopi\\Firewall\\Plugins\\Url',
                    'response' => 'block',
                    'weight'   => 50,
                    'enable'   => true,
                    'metadata' => array( 'name' => 'acme_probe' ),
                    'config'   => array(
                        array(
                            'variable' => 'path',
                            'operator' => 'equals',
                            'value'    => '/acme-probe',
                        ),
                    ),
                ),
            ),
        ),
    );

    return $presets;
} );
```

Contributed presets appear in the list, are ticked and unticked like any other,
and compile into the same `configs:` includes. As with rule types, a contributed
preset cannot take the name of one the library ships — the shipped one wins and
the collision is recorded, so a plugin cannot change what an already-ticked
preset does without anything in the interface changing.

One thing to know about the merge: an included preset is layered **over** the
document that includes it, so a preset that writes `storage:` or `global:`
replaces what the screens produced. Keep a contributed preset to `plugins:`
unless replacing those is the point.

## Storage

| Backend | Use when |
|---|---|
| File | Single web node. No credentials needed |
| Database | Multiple web nodes, or a block list of any size. Flat lookup cost |
| Redis | Multiple web nodes, and you would rather expiry cost nothing. Needs `ext-redis` |

Clients are keyed by IP address. **Switching backends does not move the block
list** — each keeps its own, so a client blocked under file storage is not
blocked after a switch, and is blocked again if you switch back.

**WordPress's database credentials are never written into the compiled file.**
The compiled storage section carries the two table names and nothing else; the
connection is injected at request time. That buys three things: an export cannot
leak them, a plaintext password never reaches disk in a directory that may be
web-readable, and a rotated password takes effect on the next request rather than
at the next rebuild. That last one is the reason it is a requirement rather than
a nicety — Pantheon rotates credentials per environment and on container
operations, and a baked snapshot goes stale silently:

```
block()  -> false          the client is not recorded
request  -> allowed        the firewall fails open
```

Database storage can connect four ways, all chosen on the Storage screen:
WordPress's credentials, a DSN, individual parameters (driver, host, port,
database, user, password), or nothing at all so that an enabled preset supplies
the connection. A DSN and a password are typed and never shown: the field is
always empty, leaving it blank keeps what is stored, and *Remove the stored
value* clears it. A stored password is kept only while the driver, host, port
and user are unchanged. Saving the screen without touching the connection keeps
it exactly as it is, however it was set.

### Redis, and why expiry is the interesting part

File and database storage both sweep expired blocks as they go. Redis does not
need to: a block is stored with a TTL and Redis evicts it itself, so the sweep
has nothing to do at all. The cost is not reduced, it is gone — and that matters
most during an attack, which is exactly when the block list is largest and when
you least want a lapsed batch landing on one unlucky visitor.

The option appears on the Storage screen only where it can work: the library has
the backend and this PHP has `ext-redis`. The library lists the extension as a
Composer *suggest* rather than a *require*, so it installs without it, and since
kanopi/firewall 2.29.0 the backend degrades rather than crashing when it is
missing — which keeps the site up and leaves a block list that stores nothing.
No client is recorded, no repeat offender recognised, nothing escalates. So:

- The Storage screen says which half is missing when Redis is not offered — the
  library or the extension — because they are different fixes.
- A site **already on Redis** that loses the extension keeps the setting, with
  an error on the Storage screen, rather than being quietly moved to file
  storage the next time anything there is saved.
- **Site Health reports it as critical**, as it does in-memory storage, because
  it amounts to the same thing.
- The compiler does not fall back. The compiled file is often written from
  WP-CLI on a box that is not a web node, so the extension being absent there
  says nothing about the nodes serving requests. It warns instead.

**The key prefix.** Left empty it is `firewall:`, which is what the library
would use on its own — and on a network, `firewall:<table prefix>:`, so sites
sharing one Redis do not share one block list. Anything typed is used exactly,
so give each site its own.

**Authentication.** A password alone is the ordinary `requirepass` case; fill in
the username as well only for a server using ACLs. The password is kept as typed
— not trimmed — and never echoed back into the page: leave the field blank to
keep the stored one, or tick *Remove the stored password*.

Where the password comes from decides where it ends up. Best first:

1. **`BASIC_FIREWALL_REDIS_PASSWORD` in wp-config.php**, above the firewall
   snippet. It is handed to the library at request time on **both** evaluation
   paths, the way WordPress's database credentials are, and written to no file
   at all: the compiler leaves `auth` out of the compiled file and records only
   *where* it belongs — in an option for the runner, and in
   `redis-auth-paths.json` beside the compiled file for the wp-config.php path
   (paths and the ACL username; never the password). It applies to every Redis
   connection — the block list and every rate limit counting in Redis — and
   while it is defined the Storage screen shows the field as set in
   wp-config.php. Defining it takes effect on the next request; rebuild to take
   an older password out of the file, which Site Health prompts for.
2. **`%env(YOUR_VARIABLE)%` in the field.** Only the name reaches the database
   and the compiled file, and the library resolves it each time it loads the
   file (its parse cache, a PHP file readable only by its owner, holds the
   resolved value). It survives an export. The block list screen and WP-CLI
   resolve it the same way.
3. **The password typed as is.** It still works, and it is still written into
   the compiled file, because the wp-config.php path cannot read the settings and
   putting it in a sidecar would be the same plaintext on the same disk. Site
   Health marks this *recommended*: define the constant or use `%env()%`.

```php
// wp-config.php, above the Basic Firewall snippet.
define( 'BASIC_FIREWALL_REDIS_PASSWORD', getenv( 'REDIS_PASSWORD' ) );
```

An empty constant counts as not defined. Removing the constant without
rebuilding leaves a compiled file with no password in it, and every Redis
connection fails to authenticate; Site Health reports that as critical.

Redis needs no WordPress credentials, so it works on the wp-config.php
evaluation path exactly as it does on the mu-plugin path. If the server cannot be
reached, the firewall carries on enforcing every rule and Site Health names the
backend it is running without. `ext-redis` also emits a PHP warning of its own
when a connection fails, which the library cannot suppress, so a wrong host is
noisy in the log as well as reported.

### What a block record keeps

When a rule blocks a request, the request is recorded alongside the address. That
record outlives the request by the length of the ban, and the block list is the
artifact people paste into tickets — so each part of the request is kept by
**allowlist**, on the Storage screen. One name per line; a single `*` keeps
everything in that bucket, an empty field keeps nothing.

| Bucket | Default | Why |
|---|---|---|
| Cookies | none | A session cookie is not the firewall's to hold |
| Headers | a short list | The ones that describe a client rather than authenticate it |
| Query parameters | **everything** | For a scanner, the query string *is* the attack |
| Request body | none | A blocked login attempt has the password in it |

Query is the one to think about, and the reason is WordPress rather than the
firewall: `wp-login.php?action=rp&key=…` is a working password reset and
`wp-activate.php?key=…` is an account, so a blocked request to either stores a
usable credential. Narrowing the bucket is not much of an answer — an allowlist
cannot say "everything except this", and enumerating what a scanner might send is
exactly what allowlists are bad at. **Site Health counts how many of your current
records hold one**, which is the actionable version of the same warning.

Redaction happens on the way in, so records written before this existed are
unaffected by the setting. They expire with their bans; clearing the block list
removes them sooner, at the cost of unblocking whoever is in it.

## Caching on hosting where shared storage is slow

The block list is one thing the firewall writes; the other is what it *works
out* — parsed user agents and verified crawler names. All of that is cached, and
by default all of it is cached in files in the private directory, under uploads.

On hosting where uploads is a network mount — most managed WordPress hosting —
this is usually where the firewall spends its time: not one slow read but many
small ones through the request. The Storage screen offers three answers:

| Backend | Use when |
|---|---|
| Files | The default. Leave the directory empty for the private directory, or name somewhere local such as `/tmp/basic-firewall` |
| The WordPress object cache | The site has a persistent object cache — an `object-cache.php` drop-in for Redis or Memcached |
| APCu | No shared cache. Memory per web node, not shared between them |

Everything here can be worked out again. Losing it costs a rebuild, never a
client going unblocked, so a volatile backend is a legitimate choice: APCu is cold
after PHP restarts and a container-local directory is empty after a redeploy, and
neither costs correctness.

**The object cache means a persistent one.** Without a drop-in, WordPress's
object cache is an array that forgets everything when the request ends, and
handing that to the firewall would rebuild the agent detection corpus — the
better part of a second — on every request. So the option is offered only where
the object cache is persistent; a site that chose it and then lost its drop-in
caches in files instead, and Site Health says so. Entries live in a
`basic_firewall` group of their own, per site on a network, and clearing them
never flushes the rest of the site's cache.

**APCu means enabled in the web server's PHP.** It is offered only where it is,
because the library does not fall back to files when the pool it was told to
build cannot be built — it runs detection uncached, roughly 600 ms a request.
Site Health reports that as critical.

**Three reach the wp-config.php path; one cannot.** Files and APCu are written
into the compiled configuration as a pool class and its arguments, which is all
that path has. The object cache is handed to the library as a live object while
WordPress loads, and on the wp-config.php path there is no WordPress to take it
from — so a site using that path keeps files there, and only there.

**One setting covers agent detection and crawler verification together.** A user
agent rule does not say where it caches; the Storage screen does, for every
rule at once. The AbuseIPDB rule is the exception: the library takes a directory
for it and no pool, so it stays on files whatever is chosen.

### The two caches that can only be files

The parsed configuration and the bodies of imported rule lists cannot use the
backend above: both are read on the wp-config.php path before WordPress exists.
They are small — one PHP file the opcode cache then serves from memory, plus one
file per list — but on a network mount they are still reads. Move them with a
constant, which both evaluation paths read:

```php
define( 'BASIC_FIREWALL_CACHE_DIR', '/tmp/basic-firewall' );
```

A constant, not a field on the Storage screen, on purpose. A setting would reach
the mu-plugin path and WP-CLI but not the early path, so cron would refresh the
list bodies into one directory while requests looked for them in another — and
every rule built on a list would match nothing there, without a word. With the
constant set, the AbuseIPDB cache and the files backend's default follow it too,
so nothing the firewall caches touches uploads. What remains there is the
compiled configuration itself, which is read once per request and cannot move,
and whatever the block list and the log are configured to use.

**The block list is not a cache.** Do not reach for this section to make *it*
faster — use database or Redis storage for that, and the database log handler
instead of the file one. Those are the write-heavy settings, and they are where
a site on slow shared storage should look first.

### Building it ahead of time

The agent corpus is the one expensive thing here: identifying an agent means
compiling a 1.7 MB pattern set, and the first request to reach a user agent rule
after a deploy, a clear or a PHP restart pays for it — the better part of a
second. `wp basic-firewall warm-cache` pays it now instead, which is worth a
place in a deployment step. The Storage screen has **Build cached data now**
beside the clear button, and every rebuild — a settings save, an activation, an
upgrade — schedules one on WP-Cron thirty seconds later, so an administrator
saving a form does not pay for it either.

On APCu the button is the only thing that works. APCu memory belongs to the
process pool that filled it, so a warm from the command line fills the command
line's own and leaves the web server's cold; the command says so rather than
reporting a success that means nothing. A scheduled warm reaches it only when
WP-Cron runs in a web request — not with `DISABLE_WP_CRON` and a system cron
calling WP-CLI.

It builds only what the rules read. The library stops parsing at the deepest
phase the conditions ask for, so a site whose rules only ask `automated` gets the
bot corpus and not the client, OS and device corpora it never looks at. A rule
with *Cache agent detection* off is left alone.

Only the agent corpus can be built ahead of time. Everything else the firewall
caches — reverse-DNS and AbuseIPDB verdicts — is keyed on the visitor's address,
and there is nothing to work out for an address that has not arrived.

### Clearing it

**Clear cached data** on the Storage screen discards what the firewall has
cached, on every backend rather than only the current one — switching backends
leaves the old one warm. Two things are kept: the parsed configuration and the
imported list bodies, because the firewall is weaker until they come back.
`wp basic-firewall clear-cache` does the same, with one exception it cannot fix:
APCu memory belongs to the process pool that filled it, so a clear from the
command line empties the command line's own APCu and leaves the web server's
untouched. The button runs in a web request, which is the only place that clear
can reach. WordPress has no "clear all caches" moment to hook, and
`wp cache flush` reaches neither files nor APCu.

## Logging

The firewall logs through Monolog, not through WordPress, because it runs before
WordPress's logger exists. Blocks and served challenges — and, in log-only mode,
would-be blocks and would-be challenges — are recorded at `warning`.

Served challenges moved up from `notice` in kanopi/firewall 2.39.0
([kanopi/firewall#490](https://github.com/kanopi/firewall/issues/490)), so the
Log screen can count a challenge rule's work as it counts a block rule's. Every
handler at `warning`, the default, now gets a line or a row for every challenge
page served. On a site that challenges search or crawlers that can be most of
what it logs. Expect a bigger file or table, and if the PHP error log
(`error_log` handler) or an alerting handler from the Advanced YAML (Slack,
email) sits at `warning`, consider moving it to `error`. Each line carries an
`outcome` (`challenged`, `blocked`, `would_block`, …) that tells them apart.

There is no "send events to WordPress" option: WordPress has no log to send them
to. Every decision is announced as an action instead — see
[Reacting to a decision](#reacting-to-a-decision) — which is what an activity
log plugin, or a few lines of your own, can record. (An earlier build showed
such an option and never acted on it; upgrading removes the stored setting.)

Keep logs in the private directory. A log under a public directory is
downloadable by anyone and discloses exactly which addresses you are blocking.

The **Database table** handler writes each event as a row and the **Log** screen
reads them back. It connects the way database storage does — WordPress's
credentials, a DSN, or individual parameters — chosen on the handler's card,
with the DSN and the password typed and never shown. A stored DSN is kept while
the handler's type and table are unchanged, and a password while the driver,
host, port and user are, so saving the Logging screen never repoints a handler
at another database. A file answers "what happened just now" if you can reach a
shell; a table answers the questions that actually get asked — which rule has
blocked the most clients this week, whether a rule has matched anything at all
since it was added, what the firewall did to an address before its owner
complained.

The **Log** screen shows each verdict's **Outcome** (`blocked`, `challenged`,
`would block`, `observed`, …) and filters on it. The values are the library's
own, from kanopi/firewall 2.39.0
([kanopi/firewall#490](https://github.com/kanopi/firewall/issues/490)), so it
can tell a block from a challenge, and either from what log mode only would
have done. The outcome comes from the table's `outcome` column, or, for a row
written while the table lacked it, from `context`, where the library puts it
instead. Rows from before 2.39.0 carry none and show a dash. The *Observed
only* / *Enforced only* filter still works from the message, so it covers
those rows too.

### Keeping the table small

**Keep history for** sets how many days of rows a database handler keeps. Old
rows are deleted now and then as records are written, inside a visitor's
request, so each delete is kept small: **Delete old rows in batches of** 1,000
rows, at most 10 batches per write, by default (`kanopi/firewall` 2.37.0).
Before 2.37.0 the first delete after retention was switched on deleted the
whole backlog in one statement: 2.17 million rows took 26 seconds on MariaDB,
holding locks on the table every other request was writing to.

The defaults keep up with about 100 records per write. Past that, the PHP error
log says `Firewall log retention is behind`. Raise the batch settings, or
switch retention on at a quiet moment so the first catch-up isn't a visitor's.

### Columns and indexes a newer release adds

The library creates a table the first time it writes to it and never alters it
after, so a column or index a later release adds reaches only new sites.

- **2.37.0** indexes the log table by rule, once rule-first and once time-first,
  so "what has this rule done" and "which rules did the most this week" are both
  answered from an index.
- **2.39.0** adds an `outcome` column (`blocked`, `challenged`, `would_block`, …)
  and an index on it
  ([kanopi/firewall#490](https://github.com/kanopi/firewall/issues/490)). Until
  the column is added, every request that logs a verdict makes one failed insert,
  retried without the column, with the outcome written into `context`, and a
  warning goes to the PHP error log.

A table written before these lacks them, and the firewall's log says
`Database table is behind the schema this release declares` until they are
added. Site Health's **Basic Firewall database tables** check lists anything
missing, and the Logging screen says so above its button:

```bash
wp basic-firewall migrate --dry-run   # what is missing, and the SQL
wp basic-firewall migrate             # add it
```

**Bring tables up to date** on the Logging screen does the same from the admin.
Either one covers every table the firewall writes to (the block list, rate-limit
counters and each database log handler), only ever adds, and is safe to run
twice. Altering a table locks it while the change is made, which is why neither
the library nor this plugin does it on its own during a visitor's request.

### What is kept out of the log

At `debug` the library records the value each condition compared, so a rule
reading a header or a cookie would write it into the log. It redacts a sensible
set on its own — the `cookie`, `authorization`, `proxy-authorization`,
`x-api-key`, `x-auth-token`, `x-csrf-token` and `x-session-token` headers, and
every cookie. **Additional variables to redact** on the Logging screen adds to
that set, never replaces it: one name per line the way the firewall names it —
`header.x-session-id`, `query.token` — or a prefix ending in `.*`, such as
`query.*`. The names apply on both evaluation paths (the `wp-config.php` path
reads them from `runtime.json`) and to the Test screen's log. Redaction changes
what is written, never what is evaluated.

### Off the request path

Every handler has a **Send after the visitor has their response** option. It holds
records in memory and flushes them after the response has been sent, so a slow
destination is not a slow page. It buys nothing for a local file, which is already
fast; it earns itself on anything that makes a network round trip — a database on
another host, or a handler you add through the advanced YAML that posts to a log
service. The cost is that a fatal error before shutdown loses the buffer, which is
the right trade for a firewall log and the wrong one for an audit log.

The advanced YAML can now nest handlers, which the library gained in 2.31.0 —
before it, a wrapping handler could not be expressed in configuration at all:

```yaml
logger:
  # Hold debug records in memory; write them only if something goes wrong.
  - class: Monolog\Handler\FingersCrossedHandler
    args:
      - class: Monolog\Handler\StreamHandler
        args: [/var/log/firewall/firewall.log, Monolog\Level::Debug]
      - Monolog\Level::Error
```

## Reacting to a decision

Every verdict is announced as a WordPress action, so a plugin can react to one
without polling the block list or parsing the log:

```php
add_action( 'basic_firewall_decision_blocked', function ( $event ) {
    if ( ! $event->isEnforced() ) {
        return; // Log mode: the rule matched, but nothing was refused.
    }

    $rule   = $event->getPlugin()?->getName() ?? 'block list';
    $status = $event->getStatusCode();
    $ip     = $event->getRequest()->getClientIp();
} );

// Or every decision, with its kind:
add_action( 'basic_firewall_decision', function ( $event, string $type ) {
    // $type is one of the names below.
}, 10, 2 );
```

| `$type` | Announced when |
| --- | --- |
| `allowed` | Nothing matched, or an allow rule matched |
| `blocked` | A blocking rule matched, or the client was already on the block list |
| `challenged` | A visitor was asked to solve a challenge |
| `challenge_solved` | They solved it |
| `challenge_failed` | They did not |
| `recorded` | A rule recorded the client without refusing them |
| `redirected` | A rule sent the visitor elsewhere |
| `marked` | A rule marked the request for downstream code |
| `tarpitted` | A rule held the request before letting it continue |

The Drupal module hands the library Drupal's own event dispatcher, which is
already PSR-14. WordPress's equivalent is an action, so this plugin passes a
small PSR-14 dispatcher that turns each decision into the two actions above. A
few things follow from that, and are worth knowing before you build on it:

- **Switch on `$type`, and duck-type the event.** Do not type-hint
  `Kanopi\Firewall\Event\RequestBlocked`: in a release zip the library is
  namespace-scoped, so that class name does not exist there and the callback
  fatals. `getRequest()` and `isEnforced()` are on every event; `getPlugin()` and
  `getStatusCode()` on a block.
- **`getStatusCode()` is the rule's own code.** A rule left on the site-wide code
  reports `0`: the library announces before it resolves that to the General
  screen's status code. Set a code on the rule if a listener needs the number.
- **A listener cannot change the verdict.** The events carry no setters and an
  action's return value is discarded. Blocking decisions belong to rules.
- **A listener that throws is not an outage.** The exception is written to the
  PHP error log and the request carries on exactly as it would have — though
  WordPress stops the rest of that action's callbacks for that decision. It also
  means a listener is not the place for anything the request depends on: if it
  fails, traffic will not tell you.
- **`isEnforced()` is how log mode is visible.** In log mode a decision is still
  announced, carrying the rule and the status it *would* have returned, with
  `isEnforced()` false. That is what lets you measure a new rule against live
  traffic before switching it on.

**When they arrive.** The firewall evaluates at `muplugins_loaded`, before any
regular plugin or theme has loaded, so an action fired there would reach only
mu-plugins. Decisions are held and announced at `plugins_loaded` instead, once
plugins have had the chance to listen. A refusal ends the request before that,
so it is announced at shutdown — by which point WordPress has only loaded
mu-plugins, so **to hear refusals, listen from an mu-plugin**. On the
[wp-config.php path](#the-one-line-that-matters) the decisions that let a
request through wait for WordPress in the same way, but a refusal exits before
WordPress loads at all and is **never announced**.

`basic_firewall_request_marked`, [above](#responses), predates this and fires as
the mark is made — on the ordinary path, at `muplugins_loaded`. From a regular
plugin, listen for `basic_firewall_decision_marked` or ask `Runner::is_marked()`
instead.

For metrics, prefer the library's own StatsD listener, declared under
`metrics.statsd` in the Advanced YAML: it runs inside the library, on both
paths, refusals included, and a Prometheus counter would not survive the
PHP-FPM process that incremented it anyway.

## Export and import

WordPress has no `drush config:export`, so this **is** the deployment story and
it carries more weight here than it does in Drupal.

```bash
wp basic-firewall export --file=firewall.yml
wp basic-firewall import firewall.yml --dry-run
wp basic-firewall import firewall.yml --mode=replace --yes
```

### A document with a rule that cannot work is refused

An import checks what it is about to store (#72):

- **A rule of a type this site does not have** (`type: request`, say) is
  refused outright, and the message lists the types there are. Such a rule
  loads no plugin and does nothing.
- **A rule setting its type refuses**, such as a condition on a variable the
  rule type does not read, is named in the preview. It used to be dropped
  and reported only after the import.
- **The library's own lint** (`ConfigLinter`, behind kanopi/firewall's
  `bin/firewall-check`) runs over the configuration the import would
  produce, compiled exactly as a save would compile it, presets and Advanced
  YAML included. Only what the document *introduces* is reported, so the
  site's existing warnings don't block every import.

`wp basic-firewall import` prints all of these, `--dry-run` included, and
refuses an import with an error unless `--force` is given; a dry run exits
non-zero when the import would be refused. The Import screen shows them in the
preview, before you confirm.

### An import that changes the mode is refused unless agreed to

A committed document goes stale. One written while a site was in log mode,
imported once the site enforces, switches enforcement off, and the summary
used to say only "Sections changed: global" (#73). Now the preview names it —
`This import changes the mode from block to log.`, or `turns the firewall off`
— on the Import screen, as the first thing in the preview, and from
`wp basic-firewall import`, `--dry-run` included. When the site's running mode
differs from its settings (the Advanced YAML or `BASIC_FIREWALL_MODE`), or a
panic file is forcing one, the command says that too.

The command then refuses the import, **even with `--yes`**, because `--yes` is
what every deploy script passes. Agree to it by name:

```bash
wp basic-firewall import firewall.yml --yes --accept-mode-change
```

### One rule at a time

A single rule travels on its own, which is how a rule written on one site
reaches another without carrying that site's storage, logging and challenge
settings with it:

```bash
wp basic-firewall export --rule=login-rate-limit --file=login-rate-limit.yml
wp basic-firewall import login-rate-limit.yml --yes
```

The Rules screen has both ends of this: **Export** on each row, and **Import a
rule** below the table, taking a pasted document or an uploaded file. That
import is always a merge — a document arriving there holds one rule, and the
mode that empties every other section is not something anyone reaches for from a
list of rules. A rule whose identifier is already in use is replaced, and you
are told which rules were added and which were replaced rather than given a
count.

A single-rule document is an ordinary configuration document with one rule in
it, so the full Import screen accepts it too.

Three behaviours are guaranteed, and each has a test that fails if it regresses:

**Credentials are stripped, and the document says which.** Every rule type
declares which of its own settings are secret, so a type contributed by another
plugin has its API key redacted without the exporter knowing the type exists.
Every type that takes a referenced list has the list's credentials stripped as
well, and a list URL is exported with any credential in it replaced by `***`;
the header names those URLs separately.

**`%env(NAME)%` tokens are references, not secrets, and survive intact.** A token
names an environment variable rather than holding one, so stripping it would
break the receiving site and protect nothing.

**An empty credential on import means "not carried", never "set to nothing".**
This is the direction that does damage: writing a stripped export over a
receiving site would erase its challenge secret — and a firewall that cannot
start fails open, so every rule silently stops being enforced while the interface
goes on reporting "Blocking".

**A kept credential goes only where it went before.** A stored password is kept
only while the settings it belongs with are unchanged: the Redis host, port and
username, a database connection's driver, host, port and user, a log handler's
type and table, a CAPTCHA's site key, a list's URL. A document that points any of
those somewhere new without carrying the credential gets it blanked instead, and
the preview — on the screen and from `wp basic-firewall import` — names each one
and what changed. A URL exported with `***` is restored from the stored copy when
the two match apart from the credential. Rules are matched by identifier, so
reordering them moves nothing to the wrong rule.

### Writing the option directly

`wp option update basic_firewall_settings`, a deploy script or a restored backup
skips the screens and the importer, and with them every rule type's validator.
The compiler runs each rule through its type's validator anyway, so settings in
the shape a person types them — addresses as one string, a rate limit's lines as
text — compile as the rule screen would have stored them. A rule that could only
be read by dropping part of it — a condition list written as one shorthand
string, a condition with an operator the firewall does not know — is skipped
rather than compiled into a different rule, and named on the Status screen and
in Site Health. Open it and save it.

## During an incident

### Lockdown: refuse everyone but a list

Under attack and want only the office in? Tick **Lockdown** near the bottom of
the General screen and name the addresses to keep serving. Every other rule stops
mattering: a client not on that list is refused before any rule is consulted,
with a 503 and `Retry-After` — temporary, which is what a CDN needs to hear
rather than caching the refusal as a verdict.

The part that makes this worth having rather than building it from an allow rule
and a block-everything rule: **nobody is recorded**. That pairing refuses the
same traffic and writes every refused client to the block list — an internet's
worth of addresses, during exactly the incident when your storage is under the
most pressure, each left on an escalating ban once the lockdown is lifted.

Four things to know before you reach for it:

- **An empty allowlist serves nobody.** The library treats absent and empty
  alike, which is the honest reading of the word. The General screen refuses to
  save that combination, and the compiler refuses it from an import or WP-CLI
  too — reported, and not applied.
- **Addresses, CIDR blocks and `start-end` ranges**, the forms an IP rule
  takes. Ranges match from kanopi/firewall 2.33.1, which is why the plugin
  requires it; before that the library kept a range here and matched nobody. A
  range written backwards (`.20-.10`) or mixing IPv4 and IPv6 is refused on
  save, because the library refuses it too rather than guess.
- **Check your own address is on the list.** The screen shows the address the
  firewall sees for you — after trusted proxies, so behind a CDN it is yours and
  not the CDN's — and warns if the list does not cover it. A warning rather than
  an error, because allowlisting the office range from a laptop elsewhere is a
  real thing to want. `define( 'BASIC_FIREWALL_ENABLED', false )` is the way back
  in if you get it wrong.
- **The panic file can arm it too**, with `echo lockdown > /path/to/panic`,
  which is the no-deploy route into it and out again. See below.

While it is on, Site Health reports it as critical, the Status screen leads with
it and `wp basic-firewall status` carries a `Lockdown` row.

### Turning the firewall down without a deploy

`BASIC_FIREWALL_MODE` works, but it lives in `wp-config.php`, and on most
hosting changing that file is a release — which is the wrong speed when a rule is
refusing real customers.

Set a **panic file** at the bottom of the General screen, then during an
incident:

```console
echo log > /path/to/panic    # stop enforcing, keep recording
rm /path/to/panic            # back to the configured mode
```

No deploy, no cache flush, no restart, on either evaluation path. It costs one
`is_file()` per request while a path is set, and nothing at all while it is not.
A relative path resolves inside the private directory, which is guarded against
web access; wherever it goes, keep it out of anything a deploy recreates. A file
that turns the firewall down is worth exactly as much as write access to its
path, which is also why there is no default.

The file has to **name** a mode — `block`, `log`, `exception`, `disabled`, or
`lockdown`, which refuses everyone but the [lockdown
allowlist](#lockdown-refuse-everyone-but-a-list), so fill that in first. An
empty file, a typo, or one that cannot be read changes **nothing** and is
reported as a problem. That is deliberate: if any file at all meant "off", one
left behind from an incident last month would disable the firewall and nothing
would say so.

While it is active, Site Health reports it as critical and names both the
effective and the configured mode — which also puts it in an admin notice on
every screen — the Status screen leads with it, and `wp basic-firewall status`
reports it on the `Mode` and `Panic file` rows. The realistic failure here is not
somebody flipping it; it is nobody noticing three weeks later that the site has
been in log mode since the incident.

`BASIC_FIREWALL_MODE` still wins over the panic file, so an environment that pins
the mode keeps it pinned. The request tester ignores the file too: it answers
what the rules decide, not what an incident has them doing.

## wp-config.php options

### The one line that matters

Everything below is optional. **This is not.** Without it the firewall still
works, but it runs from an mu-plugin — after `advanced-cache.php` has already
served and exited on a cache hit, which on a busy cached site is most of your
traffic. The snippet is what moves evaluation ahead of WordPress entirely:

```php
require_once ABSPATH . 'wp-content/plugins/basic-firewall/bootstrap.php';
basic_firewall_evaluate( array(
    'private_path' => '/path/to/uploads/basic-firewall-private-abc123',
) );
```

Four ordering rules, and each one has a failure attached to it:

| Put it | Or else |
|---|---|
| **below** the `DB_` constants | database block storage cannot build a connection and fails open |
| **below** `define( 'ABSPATH', … )` | fatal error on every request — the snippet uses `ABSPATH` |
| **below** any `BASIC_FIREWALL_*` constants | the bootstrap reads them at call time, so ones defined after it are ignored on this path and silently apply only to the mu-plugin one |
| **above** `require_once ABSPATH . 'wp-settings.php'` | WordPress has already booted; there is nothing left to skip |

The Status screen prints it with your site's real private path filled in. You
cannot write it yourself: the directory carries a random per-site suffix.

### Everything else

All optional, all added by hand. This plugin never writes to `wp-config.php`.

```php
// Switch the firewall off entirely. Needs no database access.
define( 'BASIC_FIREWALL_ENABLED', false );

// Force a mode regardless of what is configured: block, log, exception, disabled.
// Wins over a panic file too.
define( 'BASIC_FIREWALL_MODE', 'log' );

// Where the site's Composer autoloader is, for a vendor-dir that is not
// beside the WordPress root. Read by the wp-config.php bootstrap only, and
// only when the plugin has no vendor/ of its own; the snippet's 'autoloader'
// option wins over it. __DIR__, not ABSPATH: this sits above the line that
// defines ABSPATH. See "Finding the Composer autoloader".
define( 'BASIC_FIREWALL_AUTOLOADER', __DIR__ . '/wp-content/mu-plugins/vendor/autoload.php' );

// Supply the challenge signing secret without storing it in the database.
define( 'BASIC_FIREWALL_CHALLENGE_SECRET', getenv( 'FIREWALL_CHALLENGE_SECRET' ) );

// The password for every Redis connection -- the block list and rate limit
// counters -- injected on each request and never written to the compiled
// file. Read on both paths. See "Redis, and why expiry is the interesting part".
define( 'BASIC_FIREWALL_REDIS_PASSWORD', getenv( 'REDIS_PASSWORD' ) );

// Addresses permitted to declare the client address.
define( 'BASIC_FIREWALL_TRUSTED_PROXIES', array( '10.0.0.0/8' ) );

// Allow %file(...)% tokens to read secrets from these directories, and only
// these. Off entirely when unset.
define( 'BASIC_FIREWALL_SECRET_DIRECTORIES', array( '/etc/firewall' ) );

// Never rewrite the installed mu-plugin loader when a release ships a new one.
// For mu-plugins deployed from version control; Site Health still says when
// the copy there is out of date.
define( 'BASIC_FIREWALL_MU_LOADER_REFRESH', false );

// Which forwarding headers a trusted proxy may set. Defaults to
// X-Forwarded-For, -Proto and -Port; deliberately NOT -Host, because the host
// decides which site a request belongs to and which URLs get generated, and
// trusting a forwarded host is how cache poisoning and malicious
// password-reset links start. Only override it if your proxy needs something
// else, and pass Symfony's Request::HEADER_* bitmask.
define( 'BASIC_FIREWALL_TRUSTED_HEADERS', Request::HEADER_X_FORWARDED_FOR );

// Keep the parsed configuration and imported list bodies somewhere other than
// uploads -- local disk, where uploads is a network mount. Read on both paths.
define( 'BASIC_FIREWALL_CACHE_DIR', '/tmp/basic-firewall' );

// Add an X-Basic-Firewall-Early response header describing how the request
// was evaluated. Troubleshooting only: it tells anybody who can make a request
// how the firewall is deployed. See "Is the early path evaluating on the web
// server?".
define( 'BASIC_FIREWALL_DEBUG', true );

// Let rule sources fetch over the network during a request. Off unless
// explicitly false: a firewall that makes an outbound HTTP call while a
// visitor waits is a firewall that fails when the network does.
define( 'BASIC_FIREWALL_SOURCES_OFFLINE', false );
```

The last four are read on **both** evaluation paths, so they belong above the
bootstrap snippet like the rest.

The interface reports when any of these is in effect, so nobody wonders why the
setting they saved is being ignored.

### Keeping secrets out of the database

Every field that can hold a secret accepts a token instead, resolved by the
library each time it loads the compiled configuration:

```
api_key:  %env(ABUSEIPDB_API_KEY)%
password: %env(FW_DB_PASSWORD)%
secret:   %file(/etc/firewall/hmac.key)%
```

`${VAR}` does **not** work — only the `%env(...)%` form is substituted.

The Redis password has a constant as well, `BASIC_FIREWALL_REDIS_PASSWORD`,
which keeps it out of the compiled file entirely rather than putting a token
there; see *Redis, and why expiry is the interesting part*.

One token naming a variable that does not exist means **the entire configuration
fails to load** — every rule, not just the setting the token appeared in — and
the firewall then allows all traffic. Site Health reports it and
`wp basic-firewall rebuild` refuses to claim success.

`%file()%` reads a file and is **off until you name the directories it may read
from**. Only the `file` processor is ever enabled, never `require`: the library
offers both behind one switch, and `require` executes the path it is given, which
would turn any environment-variable injection into remote code execution.

### Rules in the Advanced YAML

A list in the Advanced YAML **replaces** the matching list in the compiled
configuration rather than adding to it. A `plugins:` list there is the whole
list of rules, so none of the Rules screen's rules are evaluated. The Rules
screen says so in a warning above the table. To run rules from both, either
move the screen's rules into that list, or add yours without one (a legacy
`block:` or `bypass:` section adds to them).

`wp basic-firewall rules` lists what the firewall actually runs, read from the
compiled file, in evaluation order. That includes the Rules screen's rules,
plugins written in the Advanced YAML, and every enabled preset's rules. The
`source` column says where each rule came from: `rules`, `advanced_yaml` or
`preset:<name>`. Rules on the Rules screen that aren't running are listed last
with no position, and `status` says why. `wp basic-firewall status` shows the
compiled count by source next to "Rules configured".

### Credentials in the Advanced YAML

The Advanced screen's YAML is free-form, so no declared secret path reaches
inside it. Its credentials are recognised by the key they sit under instead, and
shown as `[redacted]` in the box, stripped from an export, and hidden on the
Compiled screen. Key names are compared case-insensitively, with `-` read as
`_`, at any depth:

- a name containing `password`, `passwd`, `secret` or `token` — unless it ends
  in a suffix that makes it a description of one, such as `_name`, `_ttl`,
  `_header`, `_cookie`, `_param`, `_field`, `_length`, `_file` or `_path`, so
  `cookie_name` and `token_ttl` stay visible;
- exactly `pass`, `pwd`, `auth`, `api_key`, `apikey`, `access_key`,
  `private_key`, `secret_key` or `license_key`; everything under `auth` or
  `credentials`, except an auth map's `type`, `header` and `username`;
- under `headers`, a header whose name mentions `auth`, `token`, `secret`,
  `cookie`, `password` or `api-key` (`Authorization`, `X-Api-Key`, `Cookie`);
- in any string: the password in `scheme://user:pass@host` (or the user part
  when it has no colon, which is how a token goes in a URL), a query parameter
  named like a credential, and a `password=` segment of a PDO-style DSN. Only
  that part is masked, so the host stays readable.

A bare `key` is **not** a credential — it is what a rate limit counts — and
neither are `site_key`, `public_key` or `default_key`. `%env()%` and `%file()%`
tokens are always shown.

Leave a `[redacted]` as it is and the save keeps the stored value, provided it is
still at the same place with the same host, port or URL beside it. A placeholder
that has moved, or whose connection changed, is refused with a message naming
it: a stored `[redacted]` would be a credential that silently stopped working.
The box keeps your comments and layout, except where a credential also appears
somewhere the substitution cannot safely reach (a comment, a block scalar, an
anchor), in which case it is shown re-written from its parsed form.

An export lists each one as `advanced_yaml: <path>`. Importing it on the same
site restores them; elsewhere a placeholder with nothing to restore from is
dropped and named in the preview. An imported document whose Advanced YAML
carries credentials in the clear is stored as written, and the preview names
them.

## WP-CLI commands

```bash
wp basic-firewall status            # what the firewall is doing right now
wp basic-firewall early-report      # the last web request's evaluation report, and the last anomaly
wp basic-firewall rules             # every running rule in evaluation order, with its source
wp basic-firewall rebuild           # recompile the configuration
wp basic-firewall sources           # available presets
wp basic-firewall refresh-sources   # re-fetch the lists rules reference

wp basic-firewall check IP          # is this address blocked?
wp basic-firewall block IP          # block it
wp basic-firewall unblock IP        # unblock it
wp basic-firewall blocked           # list every blocked client
wp basic-firewall clear-blocked     # empty the block list
wp basic-firewall clear-cache       # discard parsed agents and verified crawlers
wp basic-firewall warm-cache        # build the agent corpus before a visitor has to
wp basic-firewall migrate          # add indexes a newer release declares, --dry-run to preview
wp basic-firewall find-reference REF # which rule produced this block reference

wp basic-firewall export            # portable document, credentials stripped
wp basic-firewall import FILE       # read one back, --dry-run to preview
wp basic-firewall lint              # the library's lint of the compiled file, --format=json for CI

wp basic-firewall log export        # the database log, oldest first, without visitors' addresses
```

`log export` reads the database log handler's table, read-only, so checking what
a live site's firewall does needs no `wp db query` (#73). `--since` and
`--until` take anything `strtotime()` reads (`2026-12-01`, `"-7 days"`),
`--rule` narrows to one rule's logged name, and `--format` is `tsv` (the
default; tabs and newlines in a value are escaped, so each entry is one line),
`csv` or `json`. By default it writes `logged_at` (UTC, ISO 8601), `level`,
`outcome`, `message`, `plugin_name`, `method`, `path` and `user_agent`.
**`client_ip` and `context` are left out** unless `--fields` names them, so the
output can be handed around without exposing visitors' addresses:

```bash
wp basic-firewall log export --since="-1 day" --rule=ai-crawlers
wp basic-firewall log export --fields=logged_at,outcome,path,client_ip --format=csv
```

`lint` runs the library's `ConfigLinter` over the compiled file, the
configuration the library actually reads, and exits non-zero on an error, so a
CI job can run it after a deploy. It reports what a configuration says that it
doesn't mean: a rule on a variable its plugin does not read, a challenge rule
that takes requests from a block rule, an undeclared connection, and so on.
The same lint runs after every save in the admin. An error or warning that
the save introduced shows as a notice to the administrator who made it, so a
rule in the Advanced YAML on `frobnicate` instead of a real variable is caught
when it is saved, not when somebody notices it never fires.

`check` exits 0 whether or not the address turned out to be blocked — the exit
status reports whether the *query* ran. Read the `blocked` field.

Anything destructive refuses to run without `--yes` and exits non-zero when it
refuses. It will never exit 0 having done nothing.

`sources` lists **presets**; `refresh-sources` re-fetches the **lists a rule
references**. Two different things, and the names do not currently say so.

All of it is covered by `tests/cli/commands.sh`, which runs `wp` for real rather
than calling PHP, and so is the only place the subcommand registration and the
exit statuses are checked:

```bash
BFW_WP="ddev wp" bash tests/cli/commands.sh
```

Agreeing to a destructive command is opt-in through `BFW_CLI_DESTRUCTIVE=1`, so
running it against a site you care about does not empty its block list. CI opts
in, because its site goes away with the runner.

## Exempting a role

The **General** screen can exempt roles from evaluation. No rule runs for a
member of an exempt role, and nothing is logged for them. It is the tool for a
rule set that is right but keeps catching editors doing legitimate work, and it
is off by default: while no role is ticked, both evaluation paths are exactly
what they would be without the feature.

**Prefer something narrower.** An allow rule scoped to an office range, or
observing the one rule that misfires, leaves the rest of the firewall at full
strength. A role exemption does not: anyone who can grant the role can exempt
themselves, and an account takeover is unfiltered from then on. Site Health
reports a configured exemption for that reason.

### Why it needs a second evaluation point

Roles do not exist where the firewall runs. The `wp-config.php` path runs before
WordPress does, and the mu-plugin runs at `muplugins_loaded`, before the
functions that check a login cookie are loaded — which is exactly what makes
refusing a request cheap. So, like the Drupal module with its session cookie,
the plugin splits on a question it *can* answer that early: does the request
carry a WordPress login cookie?

| Request | Where it is evaluated |
| --- | --- |
| No login cookie | Where it always was. It cannot belong to anyone. |
| Login cookie present | At `plugins_loaded`, once the cookie can be validated. |

The cookie is *validated* then, not just read — without making anybody the
current user, so plugins that authenticate another way still get their say. A
forged, expired or logged-out cookie belongs to nobody, and the request is
evaluated like any other, just later. Naming a cookie buys an attacker a later
evaluation, never a skipped one.

### What it costs

- **A page cache that serves logged-in visitors.** A request with a login cookie
  is left for WordPress, so on the `wp-config.php` path it reaches
  `advanced-cache.php` unevaluated. WP Super Cache, W3 Total Cache, Batcache,
  WP Rocket and LiteSpeed Cache do not serve cached pages to requests carrying
  a login cookie by default, so it goes on to the runner. A cache configured to
  serve them would serve those requests without the firewall seeing them.
- **Code that answers a request while plugins are loading** — before
  `plugins_loaded` — sees a cookie-bearing request before the firewall does.
- **Cookie logins only.** An application password or token is checked by
  WordPress later still, so those requests are evaluated as usual.

## Multisite

Per-site. Each site gets its own settings, its own block list, its own counters
and its own logs, and nothing is shared unless you deliberately point two sites
at the same place. That falls out of WordPress: `get_option()` is per site,
`wp_upload_dir()` is `uploads/sites/N/`, and `$wpdb->prefix` carries the blog id.

The prefix has to be applied by hand, because the firewall reaches the database
through Doctrine DBAL rather than through `$wpdb` and nothing else would apply
it. Without that, every site in a network writes to `basic_firewall_blocked`:
blocking a client on one site blocks them everywhere, offense counts merge so
escalation triggers sooner than configured, and one site's block list is readable
from another. A prefix you typed yourself is not doubled, and the Storage screen
shows the resulting table names.

The one shared piece is the mu-plugin loader, because mu-plugins is shared. Every
site of a network runs the same copy of the plugin and so wants the same loader:
whichever site refreshes it first leaves the others finding it current, and a
refresh that cannot write the directory is recorded as a network option rather
than against the site that noticed. Deactivating on one site leaves it in place
while any other site still runs the plugin.

There is no network-wide settings screen. Configuring 200 sites means
`wp site list --field=url` and a loop.

**The `wp-config.php` path is for single sites.** One `wp-config.php` serves
every site of a network, and it runs before WordPress has worked out which site
a request is for — so it cannot know whose rules to apply. When it sees
`MULTISITE` or `SUBDOMAIN_INSTALL` defined above it (or the snippet passes
`'multisite' => true`), the bootstrap returns without evaluating and without
marking the request, and the mu-plugin evaluates each site against its own
rules. The Status screen prints no snippet on a network, and Site Health says
to remove one that is there, since it only costs a function call. The trade is
the one the snippet exists to avoid: a page cache in front of the network
serves cache hits before the firewall sees them, so anything that must see
every request belongs at the CDN or the web server.

## Uninstalling

Deactivating is reversible: it removes the mu-plugin loader and the compiled
file and keeps everything else. On a network the loader is shared, so
deactivating on one site leaves it for the sites still running the plugin — it
checks per site whether the plugin is active there — and it goes when the last
site deactivates, or on network deactivation. **Delete** is not. It removes, on every site of
a network:

- every `basic_firewall_*` option and transient, the scheduled events, and the
  `basic_firewall_blocked`, `_offenses`, `_log` and `_ratelimit` tables;
- the private directory — under uploads, the `WP_CONTENT_DIR` fallback, and
  wherever the `basic_firewall_private_path` filter puts it;
- the block list, offense history, rate limit counters and log files at every
  path the settings name, with their `.lock` files and rotated copies;
- the files cache backend's pools, and what the library wrote into
  `BASIC_FIREWALL_CACHE_DIR`;
- the Redis block list and Redis rate limit counters, by `SCAN` and `DEL` under
  their prefix — never `KEYS`, never `FLUSHDB`;
- the `basic_firewall` object cache group and the plugin's APCu entries;
- the mu-plugin loader and the capabilities.

### What it will not delete

A stored path can point anywhere — `/var/log/syslog` is a valid log handler
path — so uninstall only deletes inside a directory it can tell is the plugin's:

- one the plugin **created**, which carries a `.basic-firewall-owner` file.
  Only these are removed as directories;
- one the plugin **guards**, which carries its `.htaccess` or `web.config`. The
  plugin's own files come out; the directory, and anything else in it, stays;
- the private directory itself, which its random suffix identifies.

Symlinks are removed as links and never followed. Everything else is left in
place, and WP-CLI prints a warning for each thing left:

```
wp plugin uninstall basic-firewall --deactivate
```

The Plugins screen deletes over Ajax and has nowhere to show those warnings, so
these are the cases to check by hand:

- **A stored file outside any directory the plugin created or guards** — an
  absolute log or storage path you chose. Delete it yourself.
- **A filtered private directory that existed before the plugin used it**, or
  that an older release created: emptied of the plugin's files and left.
- **`BASIC_FIREWALL_CACHE_DIR`**, unless the plugin created it or it is named for
  the plugin (as `/tmp/basic-firewall` is). A directory such as `/tmp` is not
  touched; remove its `compiled`, `sources`, `device-detector`,
  `kanopi_firewall_rdns` and `abuseipdb` directories yourself.
- **Redis, when the server is unreachable or ext-redis is missing** at uninstall
  time. Block records expire with their ban; offense histories and permanent
  bans do not. A Redis backend that is configured but no longer selected is not
  contacted at all: on a single site its default prefix is the library's bare
  `firewall:`, which another application on the same server could share.
- **The object cache**, when the drop-in cannot flush a single group
  (`wp_cache_supports( 'flush_group' )`, WordPress 6.1 or later and a drop-in
  that implements it). Entries are left to expire.
- **APCu, when uninstalling from WP-CLI.** APCu belongs to the process that
  filled it; the web server's entries expire on their own, or restart PHP-FPM.
- **A table renamed on the Storage screen, or kept in another database** through
  a DSN. Only the four default names are dropped, because a `DROP` built from a
  stored name is one an imported settings document could aim anywhere.
- **`firewall_rate_limit_storage`**, unprefixed. A pre-release build counted
  database-backed rate limits into it by mistake; so can anything else using
  kanopi/firewall on the same database, and nothing in it says which. Uninstall
  names it when a rule could have written to it.
- **Networks larger than 500 sites.** Uninstall visits the first 500; beyond
  that, run `wp plugin uninstall` per site.

## Continuous integration

CircleCI, in `.circleci/config.yml`. Thirteen jobs on every push, a fourteenth
on a release tag, and none of them advisory:

| Job | Runs |
|---|---|
| `static` | `check-platform-reqs --no-dev`, PHPCS, PHPStan — on 8.1, the declared floor |
| `unit-php-*` | The unit suite on 8.1, 8.2, 8.3, 8.4 and 8.5 |
| `integration-*` | Integration, end-to-end over real HTTP, and the WP-CLI suite, against WP 6.4/PHP 8.1, WP latest/PHP 8.3, and WP nightly on both PHP 8.4 and 8.5. Every cell has a password-protected Redis service container; WP latest/PHP 8.3 and nightly/PHP 8.4 also install ext-redis and ext-apcu (with `apc.enable_cli=1`), so the live Redis block list, uninstall's Redis SCAN/DEL and the APCu cache tests run there, while the other two keep running the tests that need those extensions absent |
| `integration-multisite-wplatest-php8.3` | The same three suites on a subdirectory network with a second site and the plugin network-activated: the early path stepping aside, the network-wide mu-loader surviving a site's deactivation, Site Health on a network, and uninstall visiting every site |
| `versions` | `build/check-versions.sh`: the plugin header, `BASIC_FIREWALL_VERSION` and `readme.txt`'s `Stable tag` agree. On a tag, the tag and the newest CHANGELOG heading must agree too |
| `package` | Builds the zip, then `tests/package/smoke.sh` on a clean WordPress with the Composer binary removed from `PATH`: installs and activates the zip, checks it loaded scoped, imports a block rule, asserts over HTTP that an unmatched request gets 200 and the matched one a 403 with the configured message, then deactivates and uninstalls and checks both exit 0 and leave nothing behind |
| `release` | Tags only, after every job above has passed. Publishes the zip `package` tested to a GitHub Release; see [Releasing](#releasing) |

The two nightly rows differ only in PHP, which is the point: a failure on 8.5
that passes on 8.4 says "PHP 8.5" rather than "WordPress trunk moved".

A test that needs Redis, APCu or a network skips where they are absent, which
is right on a laptop and would be wrong in CI: a Redis container that failed to
start would go green with the Redis tests skipped. So the jobs declare what they
provide -- `BASIC_FIREWALL_TEST_REDIS=host:port` (with
`BASIC_FIREWALL_TEST_REDIS_PASSWORD` when it needs one), `BASIC_FIREWALL_TEST_APCU=1`,
`BASIC_FIREWALL_MULTISITE=1` -- and a declared service that is missing fails the
test instead. Set the same variables to run those tests locally, for instance
against a throwaway `redis-server`.

`static` runs on the floor deliberately: the lock is resolved for PHP 8.1 by
`config.platform`, and `check-platform-reqs` there is what stops a dependency
bump quietly raising the version the plugin claims to support. `package` runs on
8.3 because PHP-Scoper needs it — the builder's PHP never reaches the zip, since
the tree it rewrites comes from the plugin's own lock.

Every job can be reproduced locally in the image CI uses:

```bash
docker run --rm -v "$PWD":/src:ro cimg/php:8.1 bash -c \
  'cp -a /src/. /w/ && cd /w && composer install && composer lint && composer analyse'
```

## Building a release

```bash
composer install
bash build/build-zip.sh
```

Produces `build/dist/basic-firewall-<version>.zip`. The build scopes the vendor
tree under `Kanopi\BasicFirewall\Vendor` and then **proves the result works**
rather than assuming it: it loads the built autoloader and resolves the classes
the library will actually ask for, checks the classmap is complete under an
authoritative dump, reads the library's own presets for class names that scoping
should have rewritten, and confirms the functions `wp-config.php` calls by name
are still global.

That verification is not ceremony. `kanopi/firewall` resolves class names out of
configuration data — it calls `class_exists()` on a string from the config and
instantiates it — and when that string names a class scoping renamed, the library
does not throw. It **skips the plugin and carries on**. A scoping mistake
therefore produces a firewall that installs, activates, shows every preset as
enabled, reports itself healthy, and enforces nothing. Seven distinct defects of
exactly that shape were found while building this, each of which produced a zip
that installed and activated perfectly; they are documented in the commit
history and in `DECISIONS.md`.

`BFW_SKIP_SCOPING=1` builds unscoped, for local testing only.

The build proves the zip's classes resolve; it does not prove the zip works as
a plugin. `tests/package/smoke.sh` does, and CI runs it on every push. To run it
yourself you need a WordPress you can throw away, with no copy of this plugin,
served over HTTP — the script installs the zip, changes the site's settings, and
uninstalls at the end:

```bash
BFW_WP="wp --path=/tmp/clean" BFW_SMOKE_URL=http://127.0.0.1:8081 \
  bash tests/package/smoke.sh build/dist/basic-firewall-1.0.0.zip
```

Not against the ddev site: it is the one you develop on, and the plugin is
already on it.

## Releasing

Releases are published to
[GitHub Releases](https://github.com/kanopi/basic-firewall-wp/releases), with
the zip attached and the changelog entry as the notes, by CircleCI when a
version tag is pushed. Composer users get the same release from the tag itself
(see [With Composer](#with-composer)). Nothing is published to wordpress.org;
see [Deliberately out of scope](#deliberately-out-of-scope).

### Procedure

1. **Bump every stated version, together**, on a branch, to the new version
   (`1.1.0`, or `1.1.0-rc.1` for a pre-release):
   - `Version:` in the header of `basic-firewall.php`
   - `define( 'BASIC_FIREWALL_VERSION', ... )` in the same file
   - `Stable tag:` in `readme.txt`
2. **Changelog.** In `CHANGELOG.md`, rename `## [Unreleased]` to `## [1.1.0]`
   (a trailing ` - YYYY-MM-DD` is fine) and start a fresh, empty
   `## [Unreleased]` above it. Update `== Changelog ==` in `readme.txt` to match.
   The `## [1.1.0]` section, up to the next heading, becomes the release notes
   word for word.
3. **Check it** before opening the pull request:

   ```bash
   bash build/check-versions.sh --release 1.1.0
   bash build/release-notes.sh 1.1.0     # the notes, as they will be published
   ```

4. **Merge** once CI is green.
5. **Tag the merge commit on `main` and push the tag:**

   ```bash
   git checkout main && git pull
   git tag -a v1.1.0 -m "Basic Firewall 1.1.0"
   git push origin v1.1.0
   ```

   `1.1.0` and `v1.1.0` both work. Anything matching `/^v?\d+\.\d+\.\d+.*/`
   is a release tag.

### What CI does with the tag

The tag runs the whole workflow again, on the tagged commit: `versions`,
`static`, the full unit and integration matrix, and `package`. Then, only if
every one of them passed, `release`:

- runs `build/check-versions.sh` against the tag, and refuses if the tag, the
  header, the constant, the Stable tag and the newest CHANGELOG heading do not
  all say the same version — the usual cause is a tag pushed before the bump;
- takes the zip `package` just built and exercised, byte for byte, rather than
  rebuilding it;
- cuts the notes with `build/release-notes.sh`;
- creates the GitHub Release with `gh`, attaching the zip twice: as
  `basic-firewall-<version>.zip`, and as `basic-firewall.zip` so the
  `releases/latest/download/basic-firewall.zip` URL in
  [With WP-CLI](#with-wp-cli-recommended) always means the current release.
  A version with a pre-release suffix (`1.1.0-rc.1`) is published as a GitHub
  **pre-release**, so it is never shown as Latest and that URL never serves it. Re-running the job for a tag
  that already has a release replaces the zip and the notes instead of failing.

A branch build never publishes: the `release` job's filters ignore every branch,
and the job itself refuses to run without `CIRCLE_TAG`.

A red nightly-WordPress job holds a release like any other job. Re-run the
workflow once trunk settles rather than releasing past it.

### The token

The `release` job authenticates as the Kanopi GitHub App rather than with a
stored personal token. It runs with the `kanopi-code` CircleCI context, and the
`ci-tools/github-app-token` step from the `kanopi/ci-tools` orb exchanges the
App's credentials there (`GH_APP_ID`, `GH_APP_KEY`) for an installation token
that lasts about an hour, exported as `GITHUB_TOKEN` and `GH_TOKEN` for the
publish step. Nothing long-lived is stored for this repository, and no other job
runs with that context.

What it needs:

- The App **installed on `kanopi/basic-firewall-wp`** with **Contents: Read and
  write**, which is what creating a release and uploading its assets takes.
- The `kanopi-code` context available to this project.

If the exchange fails, the step leaves the environment as it was and
`build/publish-release.sh` stops before publishing anything, naming what to
check. Everything before the `release` job stays green, so the fix is a re-run
of that one job.

## Deliberately out of scope

Listed rather than omitted, so you know they were considered.

- **A network-wide settings screen.** Configuration is per site; see
  [Multisite](#multisite). A network policy would be additive and is not in 1.0.
- **WordPress.org distribution.** Releases are self-hosted, because a plugin
  release is how a library update reaches sites and coupling that to a review
  queue is the wrong dependency. `readme.txt` is maintained so the decision stays
  cheap to reverse. See `DECISIONS.md` section 4.
- **Editing preset rules.** Presets are included by reference so they update with
  the library. To carve out an exception, add an allow rule with a lower weight.
- **Per-user rate limits.** Not expressible; see
  [How a rate limit counts](#how-a-rate-limit-counts).

## Licence

GPL-2.0-or-later. See `LICENSE`.
