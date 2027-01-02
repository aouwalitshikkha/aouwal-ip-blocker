<?php
/**
 * WordPress dashboard interface.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Admin settings page and action handlers.
 */
final class Aouwal_IP_Blocker_Admin {

	/**
	 * Register dashboard hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'register_menu' ) );
		add_action( 'admin_post_aouwal_ip_blocker_add', array( __CLASS__, 'handle_add' ) );
		add_action( 'admin_post_aouwal_ip_blocker_delete', array( __CLASS__, 'handle_delete' ) );
		add_action( 'admin_post_aouwal_ip_blocker_toggle_rule', array( __CLASS__, 'handle_toggle_rule' ) );
		add_action( 'admin_post_aouwal_ip_blocker_toggle_global', array( __CLASS__, 'handle_toggle_global' ) );
		add_action( 'admin_post_aouwal_ip_blocker_add_allowlist', array( __CLASS__, 'handle_add_allowlist' ) );
		add_action( 'admin_post_aouwal_ip_blocker_delete_allowlist', array( __CLASS__, 'handle_delete_allowlist' ) );
		add_action( 'admin_post_aouwal_ip_blocker_toggle_allowlist', array( __CLASS__, 'handle_toggle_allowlist' ) );
		add_action( 'admin_post_aouwal_ip_blocker_enable_server_integration', array( __CLASS__, 'handle_enable_server_integration' ) );
		add_action( 'admin_post_aouwal_ip_blocker_disable_server_integration', array( __CLASS__, 'handle_disable_server_integration' ) );
		add_action( 'admin_post_aouwal_ip_blocker_sync_server_integration', array( __CLASS__, 'handle_sync_server_integration' ) );
		add_action( 'admin_post_aouwal_ip_blocker_restore_server_backup', array( __CLASS__, 'handle_restore_server_backup' ) );
	}

	/**
	 * Add the settings page.
	 *
	 * @return void
	 */
	public static function register_menu() {
		add_options_page(
			__( 'Aouwal IP Blocker', 'aouwal-ip-blocker' ),
			__( 'IP Blocker', 'aouwal-ip-blocker' ),
			'manage_options',
			'aouwal-ip-blocker',
			array( __CLASS__, 'render_page' )
		);
	}

	/**
	 * Require an administrator capability.
	 *
	 * @return void
	 */
	private static function authorize() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to manage IP blocking rules.', 'aouwal-ip-blocker' ), '', array( 'response' => 403 ) );
		}
	}

	/**
	 * Redirect to the settings page with a status notice.
	 *
	 * @param string $notice Notice key.
	 * @return void
	 */
	private static function redirect( $notice ) {
		$allowed = array( 'added', 'deleted', 'updated', 'invalid', 'duplicate', 'not_found', 'save_failed', 'allow_added', 'allow_deleted', 'allow_updated', 'allow_invalid', 'allow_duplicate', 'allow_not_found', 'allow_save_failed', 'server_enabled', 'server_enable_failed', 'server_disabled', 'server_disable_failed', 'server_synced', 'server_sync_failed', 'server_confirm_required', 'server_restored', 'server_restore_failed' );
		if ( ! in_array( $notice, $allowed, true ) ) {
			$notice = 'updated';
		}

		$url = add_query_arg(
			array(
				'page'             => 'aouwal-ip-blocker',
				'aouwal_ip_notice' => $notice,
			),
			admin_url( 'options-general.php' )
		);

		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * Add a rule.
	 *
	 * @return void
	 */
	public static function handle_add() {
		self::authorize();
		check_admin_referer( 'aouwal_ip_blocker_add' );

		$type  = isset( $_POST['rule_type'] ) ? sanitize_key( wp_unslash( $_POST['rule_type'] ) ) : '';
		$value = isset( $_POST['rule_value'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['rule_value'] ) ) ) : '';

		$result = Aouwal_IP_Blocker_Rules_Repository::add_rule( $type, $value );

		if ( is_wp_error( $result ) ) {
			if ( 'duplicate_rule' === $result->get_error_code() ) {
				self::redirect( 'duplicate' );
			}

			self::redirect( 'save_failed' === $result->get_error_code() ? 'save_failed' : 'invalid' );
		}

		self::redirect( 'added' );
	}

	/**
	 * Delete a rule.
	 *
	 * @return void
	 */
	public static function handle_delete() {
		self::authorize();
		check_admin_referer( 'aouwal_ip_blocker_delete' );

		$rule_id = isset( $_POST['rule_id'] ) ? sanitize_text_field( wp_unslash( $_POST['rule_id'] ) ) : '';
		$result  = Aouwal_IP_Blocker_Rules_Repository::delete_rule( $rule_id );
		if ( is_wp_error( $result ) ) {
			self::redirect( 'save_failed' );
		}
		self::redirect( $result ? 'deleted' : 'not_found' );
	}

	/**
	 * Toggle an individual rule.
	 *
	 * @return void
	 */
	public static function handle_toggle_rule() {
		self::authorize();
		check_admin_referer( 'aouwal_ip_blocker_toggle_rule' );

		$rule_id = isset( $_POST['rule_id'] ) ? sanitize_text_field( wp_unslash( $_POST['rule_id'] ) ) : '';
		$enabled = isset( $_POST['enabled'] ) && '1' === sanitize_text_field( wp_unslash( $_POST['enabled'] ) );

		$result = Aouwal_IP_Blocker_Rules_Repository::set_rule_enabled( $rule_id, $enabled );
		if ( is_wp_error( $result ) ) {
			self::redirect( 'save_failed' );
		}
		self::redirect( $result ? 'updated' : 'not_found' );
	}

	/**
	 * Add an allowlist entry.
	 *
	 * @return void
	 */
	public static function handle_add_allowlist() {
		self::authorize();
		check_admin_referer( 'aouwal_ip_blocker_add_allowlist' );
		$type   = isset( $_POST['allowlist_type'] ) ? sanitize_key( wp_unslash( $_POST['allowlist_type'] ) ) : '';
		$value  = isset( $_POST['allowlist_value'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['allowlist_value'] ) ) ) : '';
		$result = Aouwal_IP_Blocker_Rules_Repository::add_allowlist_rule( $type, $value );
		if ( is_wp_error( $result ) ) {
			if ( 'duplicate_rule' === $result->get_error_code() ) {
				self::redirect( 'allow_duplicate' );
			}
			self::redirect( 'save_failed' === $result->get_error_code() ? 'allow_save_failed' : 'allow_invalid' );
		}
		self::redirect( 'allow_added' );
	}

	/**
	 * Delete an allowlist entry.
	 *
	 * @return void
	 */
	public static function handle_delete_allowlist() {
		self::authorize();
		check_admin_referer( 'aouwal_ip_blocker_delete_allowlist' );
		$rule_id = isset( $_POST['rule_id'] ) ? sanitize_text_field( wp_unslash( $_POST['rule_id'] ) ) : '';
		$result  = Aouwal_IP_Blocker_Rules_Repository::delete_allowlist_rule( $rule_id );
		if ( is_wp_error( $result ) ) {
			self::redirect( 'allow_save_failed' );
		}
		self::redirect( $result ? 'allow_deleted' : 'allow_not_found' );
	}

	/**
	 * Enable or disable an allowlist entry.
	 *
	 * @return void
	 */
	public static function handle_toggle_allowlist() {
		self::authorize();
		check_admin_referer( 'aouwal_ip_blocker_toggle_allowlist' );
		$rule_id = isset( $_POST['rule_id'] ) ? sanitize_text_field( wp_unslash( $_POST['rule_id'] ) ) : '';
		$enabled = isset( $_POST['enabled'] ) && '1' === sanitize_text_field( wp_unslash( $_POST['enabled'] ) );
		$result  = Aouwal_IP_Blocker_Rules_Repository::set_allowlist_rule_enabled( $rule_id, $enabled );
		if ( is_wp_error( $result ) ) {
			self::redirect( 'allow_save_failed' );
		}
		self::redirect( $result ? 'allow_updated' : 'allow_not_found' );
	}

	/**
	 * Toggle global blocking.
	 *
	 * @return void
	 */
	public static function handle_toggle_global() {
		self::authorize();
		check_admin_referer( 'aouwal_ip_blocker_toggle_global' );

		$enabled = isset( $_POST['enabled'] ) && '1' === sanitize_text_field( wp_unslash( $_POST['enabled'] ) );
		$result  = Aouwal_IP_Blocker_Rules_Repository::set_global_enabled( $enabled );

		self::redirect( $result ? 'updated' : 'save_failed' );
	}

	/**
	 * Enable opt-in server integration after explicit confirmation.
	 *
	 * @return void
	 */
	public static function handle_enable_server_integration() {
		self::authorize();
		check_admin_referer( 'aouwal_ip_blocker_enable_server_integration' );

		$confirmed = isset( $_POST['confirm_server_integration'] ) && '1' === sanitize_text_field( wp_unslash( $_POST['confirm_server_integration'] ) );

		if ( ! $confirmed ) {
			self::redirect( 'server_confirm_required' );
		}

		$result = Aouwal_IP_Blocker_Server_Sync::enable();

		self::redirect( ! empty( $result['ok'] ) ? 'server_enabled' : 'server_enable_failed' );
	}

	/**
	 * Disable server integration and remove only the managed section.
	 *
	 * @return void
	 */
	public static function handle_disable_server_integration() {
		self::authorize();
		check_admin_referer( 'aouwal_ip_blocker_disable_server_integration' );

		$result = Aouwal_IP_Blocker_Server_Sync::disable();

		self::redirect( isset( $result['status'] ) && 'ok' === $result['status'] ? 'server_disabled' : 'server_disable_failed' );
	}

	/**
	 * Manually synchronize server integration rules.
	 *
	 * @return void
	 */
	public static function handle_sync_server_integration() {
		self::authorize();
		check_admin_referer( 'aouwal_ip_blocker_sync_server_integration' );

		$result = Aouwal_IP_Blocker_Server_Sync::sync_rules();

		self::redirect( isset( $result['status'] ) && 'ok' === $result['status'] ? 'server_synced' : 'server_sync_failed' );
	}

	/**
	 * Restore a verified server integration backup.
	 *
	 * @return void
	 */
	public static function handle_restore_server_backup() {
		self::authorize();
		check_admin_referer( 'aouwal_ip_blocker_restore_server_backup' );

		$backup_file = isset( $_POST['backup_file'] ) ? sanitize_text_field( wp_unslash( $_POST['backup_file'] ) ) : '';
		$result      = Aouwal_IP_Blocker_Server_Sync::restore_backup( $backup_file );

		self::redirect( isset( $result['status'] ) && 'ok' === $result['status'] ? 'server_restored' : 'server_restore_failed' );
	}

	/**
	 * Render the settings screen.
	 *
	 * @return void
	 */
	public static function render_page() {
		self::authorize();

		$settings = Aouwal_IP_Blocker_Rules_Repository::get_settings();
		$notices  = array(
			'added'       => __( 'IP blocking rule added.', 'aouwal-ip-blocker' ),
			'deleted'     => __( 'IP blocking rule deleted.', 'aouwal-ip-blocker' ),
			'updated'     => __( 'Settings updated.', 'aouwal-ip-blocker' ),
			'invalid'     => __( 'Enter a valid IP address or CIDR network.', 'aouwal-ip-blocker' ),
			'duplicate'   => __( 'That rule already exists.', 'aouwal-ip-blocker' ),
			'not_found'   => __( 'The requested rule could not be found.', 'aouwal-ip-blocker' ),
			'save_failed' => __( 'The rule could not be saved. Please try again.', 'aouwal-ip-blocker' ),
		);

		$notices = array_merge(
			$notices,
			array(
				'allow_added'             => __( 'Allowlist entry added.', 'aouwal-ip-blocker' ),
				'allow_deleted'           => __( 'Allowlist entry deleted.', 'aouwal-ip-blocker' ),
				'allow_updated'           => __( 'Allowlist entry updated.', 'aouwal-ip-blocker' ),
				'allow_invalid'           => __( 'Enter a valid IP address or CIDR network for the allowlist.', 'aouwal-ip-blocker' ),
				'allow_duplicate'         => __( 'That allowlist entry already exists.', 'aouwal-ip-blocker' ),
				'allow_not_found'         => __( 'The requested allowlist entry could not be found.', 'aouwal-ip-blocker' ),
				'allow_save_failed'       => __( 'The allowlist entry could not be saved. Please try again.', 'aouwal-ip-blocker' ),
				'server_enabled'          => __( 'Server integration enabled. The managed section was synchronized.', 'aouwal-ip-blocker' ),
				'server_enable_failed'    => __( 'Server integration could not be enabled. See the Server integration status for details.', 'aouwal-ip-blocker' ),
				'server_disabled'         => __( 'Server integration disabled and managed rules removed where possible.', 'aouwal-ip-blocker' ),
				'server_disable_failed'   => __( 'Server integration was disabled, but the managed rules could not be removed automatically. See the Server integration status for details.', 'aouwal-ip-blocker' ),
				'server_synced'           => __( 'Server integration synchronized.', 'aouwal-ip-blocker' ),
				'server_sync_failed'      => __( 'Server integration synchronization did not complete successfully. See the Server integration status for details.', 'aouwal-ip-blocker' ),
				'server_confirm_required' => __( 'Confirm the server integration warning before enabling.', 'aouwal-ip-blocker' ),
				'server_restored'         => __( 'The selected backup was restored. A safety backup of the previous state was created first.', 'aouwal-ip-blocker' ),
				'server_restore_failed'   => __( 'The backup could not be restored. See the Server integration status for details.', 'aouwal-ip-blocker' ),
			)
		);

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only notice display parameter; state-changing handlers verify their own nonces.
		$notice_key = isset( $_GET['aouwal_ip_notice'] ) ? sanitize_key( wp_unslash( $_GET['aouwal_ip_notice'] ) ) : '';
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'Aouwal IP Blocker', 'aouwal-ip-blocker' ); ?></h1>
			<p><?php esc_html_e( 'Block individual IP addresses and CIDR networks from accessing this WordPress website.', 'aouwal-ip-blocker' ); ?></p>

			<?php if ( isset( $notices[ $notice_key ] ) ) : ?>
				<div class="notice <?php echo in_array( $notice_key, array( 'invalid', 'duplicate', 'not_found', 'save_failed', 'allow_invalid', 'allow_duplicate', 'allow_not_found', 'allow_save_failed', 'server_enable_failed', 'server_disable_failed', 'server_sync_failed', 'server_confirm_required', 'server_restore_failed' ), true ) ? 'notice-error' : 'notice-success'; ?> is-dismissible">
					<p><?php echo esc_html( $notices[ $notice_key ] ); ?></p>
				</div>
			<?php endif; ?>

			<h2><?php esc_html_e( 'Blocking status', 'aouwal-ip-blocker' ); ?></h2>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="aouwal_ip_blocker_toggle_global">
				<?php wp_nonce_field( 'aouwal_ip_blocker_toggle_global' ); ?>
				<input type="hidden" name="enabled" value="<?php echo empty( $settings['enabled'] ) ? '1' : '0'; ?>">
				<p>
					<strong><?php echo ! empty( $settings['enabled'] ) ? esc_html__( 'Blocking is enabled.', 'aouwal-ip-blocker' ) : esc_html__( 'Blocking is disabled.', 'aouwal-ip-blocker' ); ?></strong>
					<button type="submit" class="button"><?php echo ! empty( $settings['enabled'] ) ? esc_html__( 'Disable blocking', 'aouwal-ip-blocker' ) : esc_html__( 'Enable blocking', 'aouwal-ip-blocker' ); ?></button>
				</p>
			</form>

			<hr>

			<h2><?php esc_html_e( 'Add an IP blocking rule', 'aouwal-ip-blocker' ); ?></h2>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="aouwal_ip_blocker_add">
				<?php wp_nonce_field( 'aouwal_ip_blocker_add' ); ?>
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><label for="aouwal-rule-type"><?php esc_html_e( 'Rule type', 'aouwal-ip-blocker' ); ?></label></th>
						<td>
							<select name="rule_type" id="aouwal-rule-type">
								<option value="single"><?php esc_html_e( 'Single IP address', 'aouwal-ip-blocker' ); ?></option>
								<option value="cidr"><?php esc_html_e( 'CIDR network', 'aouwal-ip-blocker' ); ?></option>
							</select>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="aouwal-rule-value"><?php esc_html_e( 'IP address or CIDR', 'aouwal-ip-blocker' ); ?></label></th>
						<td>
							<input name="rule_value" id="aouwal-rule-value" type="text" class="regular-text" required placeholder="203.0.113.25 or 203.0.113.0/24">
							<p class="description"><?php esc_html_e( 'Supports IPv4 and IPv6. CIDR examples: 203.0.113.0/24 and 2001:db8::/32.', 'aouwal-ip-blocker' ); ?></p>
						</td>
					</tr>
				</table>
				<?php submit_button( __( 'Add blocking rule', 'aouwal-ip-blocker' ) ); ?>
			</form>

			<hr>

			<h2><?php esc_html_e( 'Blocked IP addresses and networks', 'aouwal-ip-blocker' ); ?></h2>
			<?php if ( empty( $settings['rules'] ) ) : ?>
				<p><?php esc_html_e( 'No IP blocking rules have been added.', 'aouwal-ip-blocker' ); ?></p>
			<?php else : ?>
				<table class="widefat striped">
					<thead>
						<tr>
							<th><?php esc_html_e( 'Address / Network', 'aouwal-ip-blocker' ); ?></th>
							<th><?php esc_html_e( 'Type', 'aouwal-ip-blocker' ); ?></th>
							<th><?php esc_html_e( 'Status', 'aouwal-ip-blocker' ); ?></th>
							<th><?php esc_html_e( 'Actions', 'aouwal-ip-blocker' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $settings['rules'] as $rule ) : ?>
							<?php
							if ( empty( $rule['id'] ) || empty( $rule['value'] ) || empty( $rule['type'] ) ) {
								continue;
							}
							$is_enabled = ! empty( $rule['enabled'] );
							?>
							<tr>
								<td><code><?php echo esc_html( $rule['value'] ); ?></code></td>
								<td><?php echo 'cidr' === $rule['type'] ? esc_html__( 'CIDR network', 'aouwal-ip-blocker' ) : esc_html__( 'Single IP', 'aouwal-ip-blocker' ); ?></td>
								<td><?php echo $is_enabled ? esc_html__( 'Enabled', 'aouwal-ip-blocker' ) : esc_html__( 'Disabled', 'aouwal-ip-blocker' ); ?></td>
								<td>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block">
										<input type="hidden" name="action" value="aouwal_ip_blocker_toggle_rule">
										<input type="hidden" name="rule_id" value="<?php echo esc_attr( $rule['id'] ); ?>">
										<input type="hidden" name="enabled" value="<?php echo $is_enabled ? '0' : '1'; ?>">
										<?php wp_nonce_field( 'aouwal_ip_blocker_toggle_rule' ); ?>
										<button type="submit" class="button button-small"><?php echo $is_enabled ? esc_html__( 'Disable', 'aouwal-ip-blocker' ) : esc_html__( 'Enable', 'aouwal-ip-blocker' ); ?></button>
									</form>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block">
										<input type="hidden" name="action" value="aouwal_ip_blocker_delete">
										<input type="hidden" name="rule_id" value="<?php echo esc_attr( $rule['id'] ); ?>">
										<?php wp_nonce_field( 'aouwal_ip_blocker_delete' ); ?>
										<button type="submit" class="button button-small" onclick="return confirm('<?php echo esc_js( __( 'Delete this IP blocking rule?', 'aouwal-ip-blocker' ) ); ?>')"><?php esc_html_e( 'Delete', 'aouwal-ip-blocker' ); ?></button>
									</form>
								</td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>

			<hr>

			<h2><?php esc_html_e( 'Allowlisted IP addresses and networks', 'aouwal-ip-blocker' ); ?></h2>
			<p><?php esc_html_e( 'Allowlist entries take precedence over blocking rules. Matching visitors are allowed through even if their IP also matches a block rule.', 'aouwal-ip-blocker' ); ?></p>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="aouwal_ip_blocker_add_allowlist">
				<?php wp_nonce_field( 'aouwal_ip_blocker_add_allowlist' ); ?>
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><label for="aouwal-allowlist-type"><?php esc_html_e( 'Entry type', 'aouwal-ip-blocker' ); ?></label></th>
						<td>
							<select name="allowlist_type" id="aouwal-allowlist-type">
								<option value="single"><?php esc_html_e( 'Single IP address', 'aouwal-ip-blocker' ); ?></option>
								<option value="cidr"><?php esc_html_e( 'CIDR network', 'aouwal-ip-blocker' ); ?></option>
							</select>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="aouwal-allowlist-value"><?php esc_html_e( 'IP address or CIDR', 'aouwal-ip-blocker' ); ?></label></th>
						<td><input name="allowlist_value" id="aouwal-allowlist-value" type="text" class="regular-text" required placeholder="203.0.113.25 or 2001:db8::/32"></td>
					</tr>
				</table>
				<?php submit_button( __( 'Add allowlist entry', 'aouwal-ip-blocker' ) ); ?>
			</form>

			<?php if ( empty( $settings['allowlist'] ) ) : ?>
				<p><?php esc_html_e( 'No allowlist entries have been added.', 'aouwal-ip-blocker' ); ?></p>
			<?php else : ?>
				<table class="widefat striped">
					<thead>
						<tr>
							<th><?php esc_html_e( 'Address / Network', 'aouwal-ip-blocker' ); ?></th>
							<th><?php esc_html_e( 'Type', 'aouwal-ip-blocker' ); ?></th>
							<th><?php esc_html_e( 'Status', 'aouwal-ip-blocker' ); ?></th>
							<th><?php esc_html_e( 'Actions', 'aouwal-ip-blocker' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $settings['allowlist'] as $rule ) : ?>
							<?php
							if ( empty( $rule['id'] ) || empty( $rule['value'] ) || empty( $rule['type'] ) ) {
								continue;
							}
							$is_enabled = ! empty( $rule['enabled'] );
							?>
							<tr>
								<td><code><?php echo esc_html( $rule['value'] ); ?></code></td>
								<td><?php echo 'cidr' === $rule['type'] ? esc_html__( 'CIDR network', 'aouwal-ip-blocker' ) : esc_html__( 'Single IP', 'aouwal-ip-blocker' ); ?></td>
								<td><?php echo $is_enabled ? esc_html__( 'Enabled', 'aouwal-ip-blocker' ) : esc_html__( 'Disabled', 'aouwal-ip-blocker' ); ?></td>
								<td>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block">
										<input type="hidden" name="action" value="aouwal_ip_blocker_toggle_allowlist">
										<input type="hidden" name="rule_id" value="<?php echo esc_attr( $rule['id'] ); ?>">
										<input type="hidden" name="enabled" value="<?php echo $is_enabled ? '0' : '1'; ?>">
										<?php wp_nonce_field( 'aouwal_ip_blocker_toggle_allowlist' ); ?>
										<button type="submit" class="button button-small"><?php echo $is_enabled ? esc_html__( 'Disable', 'aouwal-ip-blocker' ) : esc_html__( 'Enable', 'aouwal-ip-blocker' ); ?></button>
									</form>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block">
										<input type="hidden" name="action" value="aouwal_ip_blocker_delete_allowlist">
										<input type="hidden" name="rule_id" value="<?php echo esc_attr( $rule['id'] ); ?>">
										<?php wp_nonce_field( 'aouwal_ip_blocker_delete_allowlist' ); ?>
										<button type="submit" class="button button-small" onclick="return confirm('<?php echo esc_js( __( 'Delete this allowlist entry?', 'aouwal-ip-blocker' ) ); ?>')"><?php esc_html_e( 'Delete', 'aouwal-ip-blocker' ); ?></button>
									</form>
								</td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>

			<hr>

			<?php
			$server_capability = Aouwal_IP_Blocker_Server_Capability::inspect();
			$server_sync_state = Aouwal_IP_Blocker_Server_Sync::get_state();
			$server_gate       = Aouwal_IP_Blocker_Server_Sync::can_sync( $server_capability );
			echo wp_kses_post( Aouwal_IP_Blocker_Server_Status::render( $server_capability, $server_sync_state ) );
			?>
			<div class="aouwal-ip-blocker-server-actions">
				<?php if ( ! empty( $server_sync_state['enabled'] ) ) : ?>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block">
						<input type="hidden" name="action" value="aouwal_ip_blocker_sync_server_integration">
						<?php wp_nonce_field( 'aouwal_ip_blocker_sync_server_integration' ); ?>
						<button type="submit" class="button"><?php esc_html_e( 'Synchronize now', 'aouwal-ip-blocker' ); ?></button>
					</form>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block">
						<input type="hidden" name="action" value="aouwal_ip_blocker_disable_server_integration">
						<?php wp_nonce_field( 'aouwal_ip_blocker_disable_server_integration' ); ?>
						<button type="submit" class="button" onclick="return confirm('<?php echo esc_js( __( 'Disable server integration and remove the managed .htaccess rules?', 'aouwal-ip-blocker' ) ); ?>')"><?php esc_html_e( 'Disable integration and remove managed rules', 'aouwal-ip-blocker' ); ?></button>
					</form>
				<?php elseif ( ! empty( $server_gate['ok'] ) ) : ?>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
						<input type="hidden" name="action" value="aouwal_ip_blocker_enable_server_integration">
						<?php wp_nonce_field( 'aouwal_ip_blocker_enable_server_integration' ); ?>
						<p>
							<label>
								<input type="checkbox" name="confirm_server_integration" value="1" required>
								<?php esc_html_e( 'I understand that PHP cannot verify Apache AllowOverride or authorization module support before writing. Enabling may cause HTTP 500 errors if unsupported, PHP blocking remains the fallback, and recovery means removing the plugin marker block from .htaccess through a file manager or FTP.', 'aouwal-ip-blocker' ); ?>
							</label>
						</p>
						<button type="submit" class="button button-primary"><?php esc_html_e( 'Enable server integration', 'aouwal-ip-blocker' ); ?></button>
					</form>
				<?php else : ?>
					<p class="description"><?php echo esc_html( $server_gate['reason'] ); ?></p>
				<?php endif; ?>
			</div>

			<?php
			$server_backups = Aouwal_IP_Blocker_Server_Sync::backups();
			if ( ! empty( $server_backups ) ) :
				?>
				<div class="aouwal-ip-blocker-server-backups">
					<h3><?php esc_html_e( 'Server integration backups', 'aouwal-ip-blocker' ); ?></h3>
					<p class="description"><?php esc_html_e( 'Restoring a backup overwrites the current .htaccess file with the selected backup. A new verified safety backup of the current state is created first.', 'aouwal-ip-blocker' ); ?></p>
					<table class="widefat striped">
						<thead>
							<tr>
								<th scope="col"><?php esc_html_e( 'Created (UTC)', 'aouwal-ip-blocker' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Size (bytes)', 'aouwal-ip-blocker' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Verified', 'aouwal-ip-blocker' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Actions', 'aouwal-ip-blocker' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php foreach ( $server_backups as $server_backup ) : ?>
								<tr>
									<td><?php echo esc_html( '' !== $server_backup['created_at'] ? $server_backup['created_at'] : __( 'Unknown', 'aouwal-ip-blocker' ) ); ?></td>
									<td><?php echo esc_html( (string) $server_backup['size'] ); ?></td>
									<td><?php echo $server_backup['verified'] ? esc_html__( 'Yes', 'aouwal-ip-blocker' ) : esc_html__( 'No', 'aouwal-ip-blocker' ); ?></td>
									<td>
										<?php if ( $server_backup['verified'] ) : ?>
											<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block">
												<input type="hidden" name="action" value="aouwal_ip_blocker_restore_server_backup">
												<input type="hidden" name="backup_file" value="<?php echo esc_attr( $server_backup['file'] ); ?>">
												<?php wp_nonce_field( 'aouwal_ip_blocker_restore_server_backup' ); ?>
												<button type="submit" class="button button-small" onclick="return confirm('<?php echo esc_js( __( 'Restore this backup over the current .htaccess file?', 'aouwal-ip-blocker' ) ); ?>')"><?php esc_html_e( 'Restore', 'aouwal-ip-blocker' ); ?></button>
											</form>
										<?php else : ?>
											<?php esc_html_e( 'Unavailable (failed integrity check)', 'aouwal-ip-blocker' ); ?>
										<?php endif; ?>
									</td>
								</tr>
							<?php endforeach; ?>
						</tbody>
					</table>
				</div>
			<?php endif; ?>

			<?php if ( isset( $server_capability['server'] ) && 'nginx' === $server_capability['server'] ) : ?>
				<?php $nginx_lines = Aouwal_IP_Blocker_Server_Status::nginx_guidance_lines( $settings ); ?>
				<div class="aouwal-ip-blocker-nginx-guidance">
					<h3><?php esc_html_e( 'Nginx manual configuration', 'aouwal-ip-blocker' ); ?></h3>
					<p class="description"><?php esc_html_e( 'This plugin never edits Nginx configuration. Add the following lines inside the server or http block of your Nginx configuration, then run nginx -t and reload Nginx manually. PHP blocking remains active as the fallback.', 'aouwal-ip-blocker' ); ?></p>
					<?php if ( ! empty( $nginx_lines ) ) : ?>
						<textarea readonly rows="<?php echo esc_attr( (string) ( count( $nginx_lines ) + 1 ) ); ?>" class="large-text code"><?php echo esc_textarea( implode( "\n", $nginx_lines ) ); ?></textarea>
					<?php else : ?>
						<p class="description"><?php esc_html_e( 'No enabled blocking rules are available to generate Nginx directives.', 'aouwal-ip-blocker' ); ?></p>
					<?php endif; ?>
				</div>
			<?php endif; ?>

			<p class="description"><?php esc_html_e( 'A matching block rule returns HTTP 403 Forbidden. Requests for static files served directly by the web server are not processed by WordPress and cannot be blocked by this plugin.', 'aouwal-ip-blocker' ); ?></p>
		</div>
		<?php
	}
}
