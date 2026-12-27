<?php
/**
 * WordPress dashboard interface.
 *
 * @package Aouwal_IP_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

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
		$allowed = array( 'added', 'deleted', 'updated', 'invalid', 'duplicate', 'not_found', 'save_failed' );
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
		$result = Aouwal_IP_Blocker_Rules_Repository::delete_rule( $rule_id );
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
	 * Toggle global blocking.
	 *
	 * @return void
	 */
	public static function handle_toggle_global() {
		self::authorize();
		check_admin_referer( 'aouwal_ip_blocker_toggle_global' );

		$enabled = isset( $_POST['enabled'] ) && '1' === sanitize_text_field( wp_unslash( $_POST['enabled'] ) );
		$result = Aouwal_IP_Blocker_Rules_Repository::set_global_enabled( $enabled );

		self::redirect( $result ? 'updated' : 'save_failed' );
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
			'added'     => __( 'IP blocking rule added.', 'aouwal-ip-blocker' ),
			'deleted'   => __( 'IP blocking rule deleted.', 'aouwal-ip-blocker' ),
			'updated'   => __( 'Settings updated.', 'aouwal-ip-blocker' ),
			'invalid'   => __( 'Enter a valid IP address or CIDR network.', 'aouwal-ip-blocker' ),
			'duplicate' => __( 'That rule already exists.', 'aouwal-ip-blocker' ),
			'not_found'  => __( 'The requested rule could not be found.', 'aouwal-ip-blocker' ),
			'save_failed' => __( 'The rule could not be saved. Please try again.', 'aouwal-ip-blocker' ),
		);

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only notice display parameter; state-changing handlers verify their own nonces.
		$notice_key = isset( $_GET['aouwal_ip_notice'] ) ? sanitize_key( wp_unslash( $_GET['aouwal_ip_notice'] ) ) : '';
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'Aouwal IP Blocker', 'aouwal-ip-blocker' ); ?></h1>
			<p><?php esc_html_e( 'Block individual IP addresses and CIDR networks from accessing this WordPress website.', 'aouwal-ip-blocker' ); ?></p>

			<?php if ( isset( $notices[ $notice_key ] ) ) : ?>
				<div class="notice <?php echo in_array( $notice_key, array( 'invalid', 'duplicate', 'not_found', 'save_failed' ), true ) ? 'notice-error' : 'notice-success'; ?> is-dismissible">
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

			<?php echo wp_kses_post( Aouwal_IP_Blocker_Server_Status::render( Aouwal_IP_Blocker_Server_Capability::inspect() ) ); ?>

			<p class="description"><?php esc_html_e( 'A matching request receives HTTP 403 Forbidden. Requests for static files served directly by the web server are not processed by WordPress and cannot be blocked by this plugin.', 'aouwal-ip-blocker' ); ?></p>
		</div>
		<?php
	}
}
