<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CloudSecureWP_Admin_Two_Factor_Authentication extends CloudSecureWP_Admin_Common {
	private $two_factor_authentication;

	/**
	 * 画面に表示する権限グループの種別（権限グループ => 種別）
	 *
	 * @var array
	 */
	private $role_modes = array();

	function __construct( array $info, CloudSecureWP_Two_Factor_Authentication $two_factor_authentication ) {
		parent::__construct( $info );
		$this->two_factor_authentication = $two_factor_authentication;

		$this->prepare_view_data();

		$this->render();
	}

	/**
	 * 画面表示用のデータを準備
	 */
	public function prepare_view_data(): void {
		$this->datas      = $this->two_factor_authentication->get_settings();
		$this->role_modes = $this->two_factor_authentication->get_role_modes();

		if ( ! empty( $_POST ) && check_admin_referer( $this->two_factor_authentication->get_feature_key() . '_csrf' ) ) {

			foreach ( $this->datas as $key => $val ) {

				if ( 'two_factor_authentication' === $key ) {
					$tmp = sanitize_text_field( $_POST[ $key ] ?? '' );
					if ( ! $this->is_selected( $tmp, self::TF_VALIES ) ) {
						$this->errors[] = '有効・無効の値が不正です';
					}

					if ( ! $this->check_environment() ) {
						$tmp = 'f';
					}

					$this->datas[ $key ] = $tmp;
				}

				if ( 'two_factor_authentication_xmlrpc_login' === $key ) {
					$this->datas[ $key ] = isset( $_POST['two_factor_authentication_xmlrpc_login_deny'] ) ? '1' : '0';
				}

				if ( 'two_factor_authentication_skip_ips' === $key ) {
					$tmp = $this->two_factor_authentication->get_posted_skip_ips();
					if ( ! $this->two_factor_authentication->are_valid_skip_ips( $tmp ) ) {
						$this->errors[] = '除外IPアドレスの形式が不正です';
					}

					$this->datas[ $key ] = $tmp;
				}
			}

			$posted_modes = ( isset( $_POST['role_modes'] ) && is_array( $_POST['role_modes'] ) ) ? wp_unslash( $_POST['role_modes'] ) : array();
			$posted_modes = $this->two_factor_authentication->parse_posted_role_modes( $posted_modes );
			if ( null === $posted_modes ) {
				$this->errors[] = '権限グループごとの2段階認証の値が不正です';
			} else {
				$this->role_modes = $posted_modes;
			}

			if ( empty( $this->errors ) ) {
				$this->two_factor_authentication->save_role_modes( $this->role_modes );

				if ( 't' === $this->datas['two_factor_authentication'] ) {
					$this->messages[] = '2段階認証機能が有効になりました。';
				} else {
					$this->messages[] = '2段階認証機能が無効になりました。';
				}

				$this->two_factor_authentication->save_settings( $this->datas );

				// 保存した結果、自分の区分が「必須」で未設定の場合は、自分の認証方法の設定を促す
				// 設定画面（メニュー）は機能が有効のときだけあるので、有効で保存したときだけ出す
				if ( 't' === $this->datas['two_factor_authentication']
					&& CloudSecureWP_Two_Factor_Authentication::ROLE_MODE_REQUIRED === $this->two_factor_authentication->get_user_role_mode( wp_get_current_user() )
					&& ! $this->two_factor_authentication->is_2fa_registered( get_current_user_id() )
				) {
					$this->warning_messages[] = 'ご自身の2段階認証が未設定のため、<a href="' . esc_url( admin_url( 'admin.php?page=cloudsecurewp_two_factor_authentication_registration' ) ) . '">「2段階認証の設定」</a>から設定してください。';
				}
			}
		}

		$this->datas = $this->get_checked( $this->datas, array( 'two_factor_authentication' ) );

		$this->datas['two_factor_authentication_skip_ips'] = is_array( $this->datas['two_factor_authentication_skip_ips'] ) ? implode( "\n", array_filter( $this->datas['two_factor_authentication_skip_ips'], 'is_string' ) ) : '';
	}

	/**
	 * ディスクリプション
	 */
	protected function admin_description(): void {
		?>
		<nav>
			<ul class="breadcrumb">
				<li class="breadcrumb__list"><a href="?page=cloudsecurewp">ダッシュボード</a></li>
				<li class="breadcrumb__list">2段階認証</li>
			</ul>
		</nav>
		<div class="title-block mb-12">
			<p class="title-block-small-text">この機能のマニュアルは<a class="title-block-link" target="_blank" href="https://wpplugin.cloudsecure.ne.jp/cloudsecure_wp_security/two_factor_authentication.php">こちら</a></p>
			<h1 class="title-block-title">2段階認証</h1>
		</div>
		<div class="title-bottom-text">
			ログイン時にユーザー名とパスワードの入力に加え、別のコードで追加認証を行い、ログイン時の安全性を高めます。<br />
			本機能を利用するには、利用するユーザー本人が個別に認証方法の設定を行う必要があります。<br />
		</div>
		<?php
	}

	/**
	 * ページコンテンツ
	 */
	protected function page(): void {
		$mode_labels = CloudSecureWP_Two_Factor_Authentication::MODE_LABELS;
		$role_index  = 0;

		?>
		<form method="post">
			<div class="enabled-or-disabled">
				<input class="enabled-or-disabled__btn" id="enabled" type="radio" name="two_factor_authentication"
						value="t" <?php echo esc_html( $this->datas['two_factor_authentication_t'] ?? '' ); ?> /><label for="enabled">有効</label>
				<input class="enabled-or-disabled__btn" id="disabled" type="radio" name="two_factor_authentication"
						value="f" <?php echo esc_html( $this->datas['two_factor_authentication_f'] ?? '' ); ?> /><label for="disabled">無効</label>
			</div>
			<div class="box">
				<div class="box-bottom">
					<div class="box-row flex-start">
						<div class="box-row-title not-label">権限グループごとの2段階認証</div>
						<div class="box-row-content">
							<table class="role-mode-table">
								<thead>
									<tr>
										<td></td>
										<?php foreach ( $mode_labels as $mode_label ) : ?>
											<th scope="col"><?php echo esc_html( $mode_label ); ?></th>
										<?php endforeach; ?>
									</tr>
								</thead>
								<tbody>
									<?php foreach ( $this->role_modes as $role => $mode ) : ?>
										<?php
										++$role_index;
										$role_label = $this->two_factor_authentication->get_role_label( (string) $role );
										?>
										<tr class="role-mode-row" data-role="<?php echo esc_attr( $role ); ?>">
											<th scope="row"><?php echo esc_html( $role_label ); ?></th>
											<?php foreach ( $mode_labels as $mode_value => $mode_label ) : ?>
												<?php $input_id = 'role-mode-' . $role_index . '-' . $mode_value; ?>
												<td>
													<input type="radio" class="circle-radio role-mode-radio" id="<?php echo esc_attr( $input_id ); ?>"
															name="role_modes[<?php echo esc_attr( $role ); ?>]"
															value="<?php echo esc_attr( $mode_value ); ?>"<?php checked( $mode, $mode_value ); ?> />
													<label for="<?php echo esc_attr( $input_id ); ?>"><span class="screen-reader-text"><?php echo esc_html( $role_label . '：' . $mode_label ); ?></span></label>
												</td>
											<?php endforeach; ?>
										</tr>
									<?php endforeach; ?>
								</tbody>
							</table>
							<p class="description role-mode-description">
								「必須」にすると、認証方法が未設定のユーザーは、次回ログイン時にメールで届くリンクからの設定が必要になります。<a class="title-block-link" target="_blank" href="https://wpplugin.cloudsecure.ne.jp/manual/two_factor_authentication_user#section-2">詳細はこちら</a><br />
								ユーザーごとの設定状況は<a href="<?php echo esc_url( admin_url( 'users.php' ) ); ?>">ユーザー一覧</a>画面で確認できます。
							</p>
						</div>
					</div>
					<div class="box-row flex-start">
						<div class="box-row-title not-label">2段階認証の適用範囲</div>
						<div class="box-row-content">
							<input type="checkbox" class="checkbox" id="two_factor_authentication_xmlrpc_login_deny"
									name="two_factor_authentication_xmlrpc_login_deny"
									value="1"<?php checked( $this->datas['two_factor_authentication_xmlrpc_login'] === '1' ); ?> />
							<label for="two_factor_authentication_xmlrpc_login_deny">XML-RPC経由のログインを遮断する</label>
							<br/>
							<p class="description">
								チェックを外すとXML-RPC経由のログインが可能になりますが、2段階認証は適用されません。<a class="title-block-link" target="_blank" href="https://wpplugin.cloudsecure.ne.jp/cloudsecure_wp_security/two_factor_authentication.php#two_factor_authentication-scope">詳細はこちら</a>
							</p>
						</div>
					</div>
					<div class="box-row flex-start">
						<div class="box-row-title not-label"><label for="two_factor_authentication_skip_ips">除外IPアドレス</label></div>
						<div class="box-row-content">
							<textarea class="two-fa-skip-ips-textarea" id="two_factor_authentication_skip_ips" name="two_factor_authentication_skip_ips"><?php echo esc_textarea( $this->datas['two_factor_authentication_skip_ips'] ); ?></textarea>
							<p class="description two-fa-skip-ips-description">
								ここに入力したIPアドレスからのログインでは、権限グループの区分にかかわらず2段階認証を行いません。<br />
								複数登録する場合は、改行して入力してください。
							</p>
						</div>
					</div>
				</div>
			</div>
			<div id="submit-btn-area">
				<?php $this->nonce_wp( $this->two_factor_authentication->get_feature_key() ); ?>
				<?php $this->submit_button_wp(); ?>
			</div>
		</form>
		<?php
	}

}
