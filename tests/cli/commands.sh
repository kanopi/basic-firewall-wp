#!/usr/bin/env bash
#
# Every WP-CLI subcommand, exercised against a real site.
#
# The integration suite calls PHP; this calls `wp`. Between the two sits
# everything WP-CLI itself owns and PHPUnit cannot reach: whether a method is
# registered as a subcommand at all, whether its `## OPTIONS` block parses,
# whether a flag the docblock advertises is accepted, and what the process
# exits with. A command can be perfectly correct PHP and still be unreachable
# from a shell, which is the only place anybody actually runs it.
#
# Exit status is the point of several of these. `check` exits 0 whether or not
# the address was blocked, because the status reports whether the query ran --
# a deploy script that reads a non-zero exit as "blocked" would be wrong. And
# anything destructive must exit NON-zero when it refuses, because the failure
# this guards against is a command that prints a prompt nobody answers and then
# exits 0 having changed nothing.
#
# Usage:
#
#     BFW_WP="ddev wp" bash tests/cli/commands.sh
#     BFW_WP="wp --path=/tmp/wp --allow-root" bash tests/cli/commands.sh
#
# Nothing here reads a file back from the script's own filesystem, and that is
# deliberate rather than tidy: `ddev wp` runs inside a container, so a path this
# script can see is not a path the command can write to. Assertions are made on
# what the command printed, and the one file involved is named in BFW_TMP as the
# *command* sees it.
#
# Destructive coverage -- `clear-blocked --yes` and `import --mode=replace
# --yes` -- is opt-in through BFW_CLI_DESTRUCTIVE=1, and CI opts in because its
# site is thrown away afterwards. Without it the refusals are still asserted,
# which is the half that has actually broken before; what is skipped is only
# the confirmation that agreeing works. Running this against a site you care
# about therefore does not empty its block list.

set -uo pipefail

WP=${BFW_WP:-wp}
DESTRUCTIVE=${BFW_CLI_DESTRUCTIVE:-0}

# A writable directory as the `wp` process sees it, which under ddev is inside
# the container and not this shell's /tmp.
TMP=${BFW_TMP:-/tmp}
readonly EXPORT_FILE="$TMP/bfw-cli-commands.yml"

# RFC 5737 reserves this range for documentation, so it can never be an address
# this site legitimately has an opinion about.
readonly ADDRESS=203.0.113.242

passed=0
failed=0

cleanup() {
	# Best effort, and quiet: the address is ours, and leaving it blocked would
	# make a second run of this script start from a different place than the
	# first.
	$WP basic-firewall unblock "$ADDRESS" >/dev/null 2>&1

	printf '\n%s\n' "----------------------------------------------------------------"

	if [ "$failed" -gt 0 ]; then
		printf 'wp-cli: %d passed, %d FAILED\n' "$passed" "$failed"
		exit 1
	fi

	printf 'wp-cli: %d passed\n' "$passed"
}
trap cleanup EXIT

# Record a result. Keeps the reason next to the assertion rather than leaving a
# bare "failed" for somebody to go and reproduce.
report() {
	local outcome=$1 description=$2 detail=${3:-}

	if [ "$outcome" = pass ]; then
		passed=$(( passed + 1 ))
		printf '  ok    %s\n' "$description"

		return
	fi

	failed=$(( failed + 1 ))
	printf '  FAIL  %s\n' "$description"
	[ -n "$detail" ] && printf '        %s\n' "$detail"
}

# Run a subcommand, asserting the exit status and optionally what it printed.
#
# Arguments: <expected status> <description> <substring or ''> <command...>
# Stdin is closed, because a command that waits for an answer nobody is there
# to give must fail rather than hang the run.
expect() {
	local want=$1 description=$2 needle=$3
	shift 3

	local output status
	output=$($WP basic-firewall "$@" </dev/null 2>&1)
	status=$?

	if [ "$want" = ok ] && [ "$status" -ne 0 ]; then
		report fail "$description" "expected exit 0, got $status: $(printf '%s' "$output" | head -1)"

		return
	fi

	if [ "$want" = fail ] && [ "$status" -eq 0 ]; then
		report fail "$description" 'expected a non-zero exit, got 0'

		return
	fi

	if [ -n "$needle" ] && ! printf '%s' "$output" | grep -qF "$needle"; then
		report fail "$description" "output did not contain '$needle': $(printf '%s' "$output" | head -1)"

		return
	fi

	report pass "$description"
}

printf 'wp-cli: reporting commands\n'

expect ok 'status reports the library version' 'Library' status
expect ok 'status renders as json' '"Enabled"' status --format=json
# The last web request's report, saved by the runner, because WP-CLI's own
# process is not a web request and may not even be on a web server (#34).
expect ok 'status reports the last web request' 'Last web request' status
expect ok 'status reports the last anomaly' 'Last anomaly' status
expect ok 'early-report dumps both reports as json' '"last_anomaly"' early-report
expect ok 'early-report renders as yaml' 'last_request:' early-report --format=yaml
expect fail 'early-report refuses an unknown format' '' early-report --format=table
# The listing claims evaluation order, so it has to carry the library's
# partitioning -- position and stage -- rather than a weight sort, and say
# where each rule came from, because it lists the compiled configuration:
# Advanced YAML and preset rules included (#96). A site with no rules says so
# instead, which is also a pass.
expect ok 'status counts the compiled rules' 'Rules compiled' status
rules_listing=$($WP basic-firewall rules --format=csv </dev/null 2>&1)
if printf '%s' "$rules_listing" | grep -qF 'No rules are configured' \
	|| printf '%s' "$rules_listing" | grep -qF 'order,stage,source,id,type,response,weight,enabled,status'; then
	report pass 'rules lists by position, stage and source'
else
	report fail 'rules lists by position, stage and source' "$(printf '%s' "$rules_listing" | head -1)"
fi
expect ok 'rules renders as json' '' rules --format=json
expect ok 'sources lists the presets' '' sources
expect ok 'blocked lists the block list' '' blocked
expect ok 'blocked renders as csv' '' blocked --format=csv
expect ok 'rebuild recompiles' 'Compiled to' rebuild

printf '\nwp-cli: the block list\n'

expect ok 'check answers for an address that is not blocked' 'false' check "$ADDRESS"
expect ok 'block takes a duration and a reason' 'is blocked' \
	block "$ADDRESS" --duration=600 --reason='CLI coverage'
expect ok 'check sees the block it just made' 'true' check "$ADDRESS"
expect ok 'check reports the reason back' 'CLI coverage' check "$ADDRESS"

# find-reference looks a reference up in the block list, so the block just made
# is the one reference this script can be sure exists. Read from `check`, which
# prints it, rather than from storage the script cannot see under ddev.
reference=$($WP basic-firewall check "$ADDRESS" --format=json </dev/null 2>/dev/null \
	| sed -n 's/.*"reference":"\([^"]*\)".*/\1/p')
if [ -n "$reference" ]; then
	expect ok 'find-reference names the address a reference belongs to' "$ADDRESS" find-reference "$reference"
	expect ok 'find-reference names the rule that blocked it' 'Manual' find-reference "$(printf '%s' "$reference" | tr '[:upper:]' '[:lower:]')"
else
	report fail 'find-reference names the address a reference belongs to' 'check printed no reference to look up'
fi
expect ok 'blocked lists the blocked address' "$ADDRESS" blocked
expect ok 'unblock releases it' 'unblocked' unblock "$ADDRESS"
expect ok 'check sees it released' 'false' check "$ADDRESS"

# The exit status reports whether the query ran, not what the answer was. A
# deploy script reading non-zero as "this address is blocked" would be wrong on
# every run, so this is pinned rather than left to read like an accident.
expect ok 'check exits 0 for an address that is not blocked' '' check 198.51.100.7

printf '\nwp-cli: references and lists\n'

expect fail 'find-reference refuses a reference that does not exist' 'was not found' \
	find-reference BFW-NO-SUCH-REFERENCE
# The preview reports the cache, not only the declarations. It read a key
# nothing writes for the error policy and printed no cache state at all, so the
# columns are asserted on rather than only the exit status. A site with no
# referenced list prints a success line instead, which is also a pass.
refresh_preview=$($WP basic-firewall refresh-sources --dry-run --format=csv </dev/null 2>&1)
if printf '%s' "$refresh_preview" | grep -qF 'nothing to refresh' \
	|| printf '%s' "$refresh_preview" | head -1 | grep -qF 'name,upstream,ttl,on_error,cached,entries,fetched,state'; then
	report pass 'refresh-sources --dry-run reports the cache for each list'
else
	report fail 'refresh-sources --dry-run reports the cache for each list' "$(printf '%s' "$refresh_preview" | head -1)"
fi
expect ok 'refresh-sources --dry-run renders as json' '' refresh-sources --dry-run --format=json

printf '\nwp-cli: caches\n'

# Neither needs --yes -- losing a cache costs a rebuild and nothing else -- so
# both must run to completion with stdin closed and exit 0. Each has two honest
# outcomes (something cleared or nothing to clear; rules to warm or none), and
# both are success lines.
expect ok 'clear-cache runs without confirmation' 'Success:' clear-cache
expect ok 'warm-cache builds the agent corpus, or says there is none to build' 'agent corpus' warm-cache
expect ok 'warm-cache is safe to run twice' 'agent corpus' warm-cache
expect ok 'migrate --dry-run reports without changing anything' 'Success:' migrate --dry-run
expect ok 'migrate is safe to run twice' 'Success:' migrate
expect ok 'migrate leaves nothing pending' 'up to date' migrate --dry-run

printf '\nwp-cli: export and import\n'

expect ok 'export writes to standard output' 'Basic Firewall configuration export' export

# The invariant the whole export path exists to hold, asserted on the document
# itself rather than on a unit test's idea of it: a credential is removed, and
# the document says which, so a receiving site knows what it has to supply.
expect ok 'the export names the credentials it stripped' 'REMOVED from this export' export

expect ok 'export writes a document to a file' 'Written to' export --file="$EXPORT_FILE"
expect fail 'export refuses a rule that does not exist' 'no rule with the identifier' \
	export --rule=bfw-no-such-rule

expect ok 'import previews without changing anything' 'nothing was changed' \
	import "$EXPORT_FILE" --dry-run

# A rule of a type nothing registers does nothing; the import refuses it and
# names the types there are (#72).
readonly TYPE_FILE="$TMP/bfw-cli-unknown-type.yml"
printf 'rules:\n  - id: bfw-cli-unknown-type\n    type: request\n    response: block\n' > "$TYPE_FILE"

expect fail 'import refuses an unknown rule type' 'The rule types are' \
	import "$TYPE_FILE" --dry-run

# A stale document switching enforcement off (#73): the same document with the
# mode flipped. The preview names the change, and the import refuses it, even
# with --yes, unless --accept-mode-change agrees to it by name.
readonly MODE_FILE="$TMP/bfw-cli-mode.yml"

if grep -q '^      mode: block$' "$EXPORT_FILE"; then
	sed 's/^      mode: block$/      mode: log/' "$EXPORT_FILE" > "$MODE_FILE"
else
	sed 's/^      mode: [a-z]*$/      mode: block/' "$EXPORT_FILE" > "$MODE_FILE"
fi

expect ok 'import --dry-run names a mode change' 'changes the mode from' \
	import "$MODE_FILE" --dry-run
expect fail 'import refuses a mode change even with --yes' 'accept-mode-change' \
	import "$MODE_FILE" --yes

printf '\nwp-cli: lint\n'

# The library's ConfigLinter over the compiled file, as JSON for CI. Exits
# non-zero only on an error, which a site's own configuration should not have.
expect ok 'lint reports the library lint as JSON' '[' lint --format=json

printf '\nwp-cli: destructive commands refuse without --yes\n'

# The one that has actually gone wrong. WP_CLI::confirm() calls halt(0) when it
# reads EOF, so with stdin closed the old behaviour was a prompt nobody answered
# and an exit 0 that a deploy script reads as success.
expect fail 'import --mode=replace refuses without --yes' 'Nothing was changed' \
	import "$EXPORT_FILE" --mode=replace
expect fail 'clear-blocked refuses without --yes' 'Nothing was changed' clear-blocked

if [ "$DESTRUCTIVE" != 1 ]; then
	printf '  skip  agreeing to a destructive command (set BFW_CLI_DESTRUCTIVE=1)\n'

	exit 0
fi

printf '\nwp-cli: destructive commands proceed with --yes\n'

expect ok 'import --mode=replace proceeds with --yes' 'Imported and recompiled' \
	import "$EXPORT_FILE" --mode=replace --yes
expect ok 'clear-blocked proceeds with --yes' 'Released' clear-blocked --yes
