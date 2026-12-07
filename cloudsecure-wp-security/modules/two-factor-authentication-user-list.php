<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * WordPress 標準のユーザー一覧の「2段階認証」列と、管理者による登録情報のリセット（削除）
 */
class CloudSecureWP_Two_Factor_Authentication_User_List {
	public const COLUMN            = 'is_2factor';
	public const DELETE_ACTION     = 'cloudsecurewp_delete_2fa_registration';
	private const RESULT_QUERY     = 'cloudsecurewp_2fa_deleted';
	private const ERROR_QUERY      = 'cloudsecurewp_2fa_delete_error';
	private const MODE_LABELS      = CloudSecureWP_Two_Factor_Authentication::MODE_LABELS;
	// リセットの確認で表示する、区分ごとの説明
	private const MODE_NOTES       = array(
		CloudSecureWP_Two_Factor_Authentication::ROLE_MODE_REQUIRED => 'このユーザーは次回ログイン時に、メールでの本人確認と認証方法の再設定が必要になります。',
		CloudSecureWP_Two_Factor_Authentication::ROLE_MODE_OPTIONAL => 'このユーザーが認証方法を再び設定するまで、ログイン時に2段階認証は行われません。',
		CloudSecureWP_Two_Factor_Authentication::ROLE_MODE_DISABLED => 'このユーザーの権限グループが「必須」または「任意」に変更された場合、2段階認証を利用するには、認証方法の再設定が必要になります。',
	);
	private const MESSAGE_DELETED  = '%s の2段階認証の登録情報をリセットしました。';
	private const MESSAGE_FAILED   = 'エラーが発生しました。しばらく待ってから再度お試しください。';

	/**
	 * @var CloudSecureWP_Two_Factor_Authentication
	 */
	private $two_factor_authentication;

	/**
	 * 一覧に「登録情報をリセット」のリンクを1つでも出したかどうか（確認のモーダルを出力するかの判断用）
	 *
	 * @var bool
	 */
	private $has_delete_link = false;

	function __construct( CloudSecureWP_Two_Factor_Authentication $two_factor_authentication ) {
		$this->two_factor_authentication = $two_factor_authentication;
	}

	/**
	 * 削除の操作用の nonce のアクション名
	 *
	 * @param int $user_id
	 *
	 * @return string
	 */
	private function get_nonce_action( int $user_id ): string {
		return self::DELETE_ACTION . '_' . $user_id;
	}

	/**
	 * manage_users_custom_column フィルター: 「2段階認証」列の内容（区分 / 設定状況。削除できるユーザーにはリンク）
	 *
	 * @param string $value
	 * @param string $column_name
	 * @param int    $user_id
	 *
	 * @return string
	 */
	public function render_column( $value, $column_name, $user_id ) {
		if ( self::COLUMN !== $column_name ) {
			return $value;
		}

		$user_id = (int) $user_id;
		$user    = get_userdata( $user_id );
		if ( ! ( $user instanceof WP_User ) ) {
			return $value;
		}

		$mode       = $this->two_factor_authentication->get_user_role_mode( $user );
		$registered = $this->two_factor_authentication->is_2fa_registered( $user_id, true );
		$html       = esc_html( self::MODE_LABELS[ $mode ] . ' / ' . ( $registered ? '設定済' : '未設定' ) );

		if ( $this->two_factor_authentication->can_delete_registration( $user ) ) {
			$this->has_delete_link = true;

			$html .= sprintf(
				'<br /><a href="#" class="cloudsecurewp-2fa-delete-link" style="display: inline-block; margin-top: 4px;" data-user-id="%1$s" data-login="%2$s" data-mode="%3$s" data-note="%4$s" data-nonce="%5$s">登録情報をリセット</a>',
				esc_attr( (string) $user_id ),
				esc_attr( $user->user_login ),
				esc_attr( self::MODE_LABELS[ $mode ] ),
				esc_attr( self::MODE_NOTES[ $mode ] ),
				esc_attr( wp_create_nonce( $this->get_nonce_action( $user_id ) ) )
			);
		}

		return $html;
	}

	/**
	 * admin_post_{action} アクション: 登録情報の削除
	 *
	 * @return never
	 */
	public function handle_delete(): void {
		$user_id = isset( $_POST['user_id'] ) && is_string( $_POST['user_id'] ) ? absint( $_POST['user_id'] ) : 0;

		$nonce   = isset( $_POST['_wpnonce'] ) && is_string( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '';

		$target = $user_id > 0 ? get_userdata( $user_id ) : false;
		$back   = remove_query_arg( array( self::RESULT_QUERY, self::ERROR_QUERY ), wp_get_referer() ? wp_get_referer() : admin_url( 'users.php' ) );
		$error  = add_query_arg( self::ERROR_QUERY, '1', $back );

		// nonce の誤り・期限切れも、ほかの失敗と同じく一覧へ戻してエラーを表示する（削除はしない）
		if ( false === wp_verify_nonce( $nonce, $this->get_nonce_action( $user_id ) ) ) {
			wp_safe_redirect( $error );
			exit;
		}

		// 画面の表示条件と同じ判定を、保存の処理でも行う
		if ( ! ( $target instanceof WP_User ) || ! $this->two_factor_authentication->can_delete_registration( $target ) ) {
			wp_safe_redirect( $error );
			exit;
		}

		$this->two_factor_authentication->delete_2fa_registration( $user_id );

		// 削除できていない場合（データベースのエラーなど）
		if ( $this->two_factor_authentication->is_2fa_registered( $user_id ) ) {
			wp_safe_redirect( $error );
			exit;
		}

		wp_safe_redirect( add_query_arg( self::RESULT_QUERY, (string) $user_id, $back ) );
		exit;
	}

	/**
	 * admin_notices アクション: 削除の結果（ユーザー一覧の画面だけ）
	 *
	 * @return void
	 */
	public function admin_notices(): void {
		global $pagenow;
		if ( 'users.php' !== $pagenow ) {
			return;
		}

		if ( isset( $_GET[ self::ERROR_QUERY ] ) ) {
			echo '<div class="notice notice-error"><p>' . esc_html( self::MESSAGE_FAILED ) . '</p></div>';
			return;
		}

		$user_id = isset( $_GET[ self::RESULT_QUERY ] ) && is_string( $_GET[ self::RESULT_QUERY ] ) ? absint( $_GET[ self::RESULT_QUERY ] ) : 0;
		$user    = $user_id > 0 ? get_userdata( $user_id ) : false;
		// 表示だけの値なので、実際に未設定になっているユーザーのときだけ出す
		if ( $user instanceof WP_User && ! $this->two_factor_authentication->is_2fa_registered( $user_id ) ) {
			echo '<div class="notice notice-success"><p>' . sprintf( esc_html( self::MESSAGE_DELETED ), '<strong>' . esc_html( $user->user_login ) . '</strong>' ) . '</p></div>';
		}
	}

	/**
	 * removable_query_args フィルター: 結果の表示用のクエリを、表示後に URL から取り除く
	 *
	 * @param array $args
	 *
	 * @return array
	 */
	public function removable_query_args( $args ) {
		if ( is_array( $args ) ) {
			$args[] = self::RESULT_QUERY;
			$args[] = self::ERROR_QUERY;
		}

		return $args;
	}

	/**
	 * admin_footer-users.php アクション: 削除の確認のモーダル
	 *
	 * @return void
	 */
	public function print_modal(): void {
		if ( ! $this->has_delete_link ) {
			return;
		}
		?>
		<div id="cloudsecurewp-2fa-delete-modal" class="cloudsecurewp-2fa-delete-modal" style="display: none;" role="dialog" aria-modal="true" aria-labelledby="cloudsecurewp-2fa-delete-title">
			<form class="cloudsecurewp-2fa-delete-box" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="<?php echo esc_attr( self::DELETE_ACTION ); ?>" />
				<input type="hidden" name="user_id" value="" />
				<input type="hidden" name="_wpnonce" value="" />
				<input type="hidden" name="_wp_http_referer" value="<?php echo esc_attr( remove_query_arg( array( self::RESULT_QUERY, self::ERROR_QUERY ), wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ) ) ); ?>" />
				<h2 id="cloudsecurewp-2fa-delete-title">2段階認証の登録情報をリセットしますか？</h2>
				<p class="cloudsecurewp-2fa-delete-target">
					対象ユーザー：<span class="cloudsecurewp-2fa-delete-login"></span><br />
					区分：<span class="cloudsecurewp-2fa-delete-mode"></span>
				</p>
				<p>
					認証方法とリカバリーコードをリセットします。<br />
					この操作は取り消せません。<br />
					<span class="cloudsecurewp-2fa-delete-note"></span>
				</p>
				<div class="cloudsecurewp-2fa-delete-buttons">
					<button type="button" class="cloudsecurewp-2fa-delete-cancel">キャンセル</button>
					<button type="submit" class="cloudsecurewp-2fa-delete-submit">リセットする</button>
				</div>
			</form>
		</div>
		<script>
		( function() {
			var modal = document.getElementById( 'cloudsecurewp-2fa-delete-modal' );
			if ( ! modal ) {
				return;
			}
			var form = modal.querySelector( 'form' );
			var sent = false;

			// ボタンの連打による2回目の送信を止める
			form.addEventListener( 'submit', function( event ) {
				if ( sent ) {
					event.preventDefault();
					return;
				}
				sent = true;
			} );
			window.addEventListener( 'pageshow', function() {
				sent = false;
			} );

			var set  = function( selector, text ) {
				modal.querySelector( selector ).textContent = text || '';
			};
			var close = function() {
				modal.style.display = 'none';
			};

			document.addEventListener( 'click', function( event ) {
				var link = event.target;
				if ( ! link || ! link.classList || ! link.classList.contains( 'cloudsecurewp-2fa-delete-link' ) ) {
					return;
				}
				event.preventDefault();
				form.elements.user_id.value  = link.getAttribute( 'data-user-id' );
				form.elements._wpnonce.value = link.getAttribute( 'data-nonce' );
				set( '.cloudsecurewp-2fa-delete-login', link.getAttribute( 'data-login' ) );
				set( '.cloudsecurewp-2fa-delete-mode', link.getAttribute( 'data-mode' ) );
				set( '.cloudsecurewp-2fa-delete-note', link.getAttribute( 'data-note' ) );
				modal.style.display = 'flex';
				modal.querySelector( '.cloudsecurewp-2fa-delete-cancel' ).focus();
			} );

			modal.querySelector( '.cloudsecurewp-2fa-delete-cancel' ).addEventListener( 'click', close );
			modal.addEventListener( 'click', function( event ) {
				if ( event.target === modal ) {
					close();
				}
			} );
			document.addEventListener( 'keydown', function( event ) {
				if ( 'Escape' === event.key && 'none' !== modal.style.display ) {
					close();
				}
			} );
		} )();
		</script>
		<?php
	}
}
