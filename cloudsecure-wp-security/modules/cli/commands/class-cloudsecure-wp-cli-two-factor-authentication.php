<?php
/**
 * CloudSecure WP Security CLI Two Factor Authentication Command
 *
 * @package CloudSecure_WP_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! class_exists( 'WP_CLI' ) ) {
	return;
}

// ベースクラスを読み込み
require_once dirname( __DIR__ ) . '/class-cloudsecure-wp-cli-base.php';

/**
 * CloudSecure WP Security Two Factor Authentication Command
 * 2段階認証機能専用のコマンドクラス
 */
class CloudSecureWP_CLI_Two_Factor_Authentication extends CloudSecureWP_CLI_Base {

	/**
	 * 機能名
	 */
	private const FEATURE_NAME = 'two-factor-authentication';

	/**
	 * @var object 2段階認証機能のインスタンス
	 */
	private $feature_instance;

	public function __construct() {
		parent::__construct();
		$this->feature_instance = $this->get_feature_instance( self::FEATURE_NAME );

		if ( ! $this->feature_instance ) {
			WP_CLI::error( '2段階認証機能のインスタンスを取得できませんでした。' );
		}
	}

	/**
	 * ユーザーごとの2段階認証の状態を取得
	 *
	 * ## DESCRIPTION
	 * 全ユーザーの区分（必須・任意・無効）、設定状況、認証方法を取得します。
	 * WordPress 標準のユーザー一覧の「2段階認証」列と同じ判定です。
	 * ユーザーの名前やメールアドレスは、wp user list と user_id（ID）で結び付けて取得してください。
	 * 2段階認証機能が無効のときは実行できません。
	 *
	 * ## EXAMPLES
	 * wp cldsec-wp-security two-factor-authentication list-users
	 *
	 * @subcommand list-users
	 */
	public function list_users( $args = array(), $assoc_args = array() ) {
		try {
			// 機能が無効の間は、一覧を出さない（管理画面と同じ）
			if ( ! method_exists( $this->feature_instance, 'is_enabled' ) || ! $this->feature_instance->is_enabled() ) {
				$this->output_error_response( array( 'message' => '2段階認証機能が無効のため、ユーザーごとの状態を取得できません。' ) );
				return;
			}

			foreach ( array( 'get_user_role_mode', 'is_2fa_registered', 'get_2fa_auth_info' ) as $method_name ) {
				if ( ! method_exists( $this->feature_instance, $method_name ) ) {
					$this->output_error_response( array( 'message' => 'ユーザーごとの状態を取得する処理が見つかりません。' ) );
					return;
				}
			}

			$users = array();
			foreach ( get_users( array( 'orderby' => 'ID' ) ) as $user ) {
				$user_id    = (int) $user->ID;
				$registered = $this->feature_instance->is_2fa_registered( $user_id, true );
				$method     = '';

				if ( $registered ) {
					$auth_info = $this->feature_instance->get_2fa_auth_info( $user_id );
					$is_email  = isset( $auth_info['method'] ) && CloudSecureWP_Two_Factor_Authentication::USER_AUTH_METHOD_EMAIL === (int) $auth_info['method'];
					$method    = $is_email ? 'email' : 'app';
				}

				$users[] = array(
					'user_id'    => $user_id,
					'user_login' => $user->user_login,
					'mode'       => $this->feature_instance->get_user_role_mode( $user ),
					'registered' => $registered,
					'method'     => $method,
				);
			}

			$this->output_success_response(
				array(
					'result' => 'success',
					'data'   => array(
						'users' => $users,
					),
				)
			);

		} catch ( Exception $e ) {
			$this->output_error_response(
				array(
					'message' => 'コマンド実行中にエラーが発生しました: ' . $e->getMessage(),
				)
			);
		}
	}

	/**
	 * ユーザーの2段階認証の登録情報を削除
	 *
	 * ## DESCRIPTION
	 * 指定したユーザーの認証方法とリカバリーコードを削除します。
	 * 管理者のユーザーも対象にできます。ログイン状態は破棄しません。
	 * 2段階認証機能が無効のときは実行できません。
	 *
	 * ## OPTIONS
	 *
	 * <user_id>
	 * : ユーザーID
	 *
	 * ## EXAMPLES
	 * wp cldsec-wp-security two-factor-authentication delete-registration 12
	 *
	 * @subcommand delete-registration
	 */
	public function delete_registration( $args = array(), $assoc_args = array() ) {
		try {
			// 機能が無効の間は、登録情報を削除しない（管理画面と同じ）
			if ( ! method_exists( $this->feature_instance, 'is_enabled' ) || ! $this->feature_instance->is_enabled() ) {
				$this->output_error_response( array( 'message' => '2段階認証機能が無効のため、登録情報を削除できません。' ) );
				return;
			}

			$value = isset( $args[0] ) && is_scalar( $args[0] ) ? trim( (string) $args[0] ) : '';
			// ユーザー名やメールアドレスは受け付けない（数字だけのユーザー名とユーザーIDを取り違えないため）
			if ( 1 !== preg_match( '/\A[1-9][0-9]*\z/', $value ) ) {
				$this->output_error_response( array( 'message' => 'ユーザーIDを指定してください。' ) );
				return;
			}

			$user = get_user_by( 'id', (int) $value );
			if ( ! ( $user instanceof WP_User ) ) {
				$this->output_error_response( array( 'message' => "ユーザーID '{$value}' のユーザーが見つかりません。" ) );
				return;
			}

			if ( ! method_exists( $this->feature_instance, 'delete_2fa_registration' ) || ! method_exists( $this->feature_instance, 'is_2fa_registered' ) ) {
				$this->output_error_response( array( 'message' => '2段階認証の登録情報を削除する処理が見つかりません。' ) );
				return;
			}

			// 設定済みの判定は list-users と同じにする
			$user_id = (int) $user->ID;
			if ( ! $this->feature_instance->is_2fa_registered( $user_id, true ) ) {
				$this->output_error_response( array( 'message' => "ユーザー '{$user->user_login}' は2段階認証を設定していません。" ) );
				return;
			}

			// 削除できなかった場合は成功として扱わない
			if ( ! $this->feature_instance->delete_2fa_registration( $user_id ) || $this->feature_instance->is_2fa_registered( $user_id ) ) {
				$this->output_error_response( array( 'message' => "ユーザー '{$user->user_login}' の2段階認証の登録情報をリセットできませんでした。" ) );
				return;
			}

			$this->output_success_response(
				array(
					'result' => 'success',
					'data'   => array(
						'message'    => "{$user->user_login} の2段階認証の登録情報をリセットしました。",
						'user_id'    => $user_id,
						'user_login' => $user->user_login,
					),
				)
			);

		} catch ( Exception $e ) {
			$this->output_error_response(
				array(
					'message' => 'コマンド実行中にエラーが発生しました: ' . $e->getMessage(),
				)
			);
		}
	}
}
