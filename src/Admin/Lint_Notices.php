<?php
/**
 * The library's lint findings, as admin notices.
 *
 * @package Kanopi\BasicFirewall
 */

declare( strict_types = 1 );

namespace Kanopi\BasicFirewall\Admin;

use Kanopi\Firewall\Diagnostics\Diagnosis;

/**
 * Show an administrator what their save introduced (#72).
 *
 * Errors and warnings only. A notice-level finding -- a heads-up about a
 * future release -- is for `wp basic-firewall lint`, not for every save.
 */
final class Lint_Notices {

	/**
	 * Queue a notice for each error and warning.
	 *
	 * @param list<array{status: string, title: string, detail: string}> $findings Findings a save introduced.
	 */
	public static function queue( array $findings ): void {
		foreach ( $findings as $finding ) {
			if ( Diagnosis::ERROR !== $finding['status'] && Diagnosis::WARNING !== $finding['status'] ) {
				continue;
			}

			Notices::add(
				sprintf(
					'<strong>%s</strong> %s',
					esc_html(
						sprintf(
							/* translators: %s: the finding's title. */
							__( 'Basic Firewall: %s.', 'basic-firewall' ),
							rtrim( $finding['title'], '.' )
						)
					),
					esc_html( $finding['detail'] )
				),
				Diagnosis::ERROR === $finding['status'] ? 'error' : 'warning'
			);
		}
	}
}
