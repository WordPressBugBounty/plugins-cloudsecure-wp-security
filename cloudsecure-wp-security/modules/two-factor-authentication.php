<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CloudSecureWP_Two_Factor_Authentication extends CloudSecureWP_Common {
	private const KEY_FEATURE              = 'two_factor_authentication';
	private const KEY_XMLRPC_LOGIN         = 'two_factor_authentication_xmlrpc_login';
	private const KEY_SKIP_IPS             = 'two_factor_authentication_skip_ips';
	private const OPTION_PREFIX            = 'cloudsecurewp_2fa_data_';
	private const SESSION_EXPIRY           = 300;
	private const PENDING_COOKIE           = 'cloudsecurewp_2fa_pending';
	private const CLEANUP_TIMEOUT          = 60;
	private const CLEANUP_BATCH_SIZE       = 1000;
	private const LOGIN_TABLE_NAME         = 'cloudsecurewp_2fa_login';
	private const AUTH_TABLE_NAME          = 'cloudsecurewp_2fa_auth';
	private const OPTION_ROLES             = 'cloudsecurewp_two_factor_authentication_roles';
	private const OPTION_REQUIRED_ROLES    = 'cloudsecurewp_two_factor_authentication_required_roles';
	private const ADMIN_ROLE               = 'administrator';
	public const ROLE_MODE_REQUIRED        = 'required';
	public const ROLE_MODE_OPTIONAL        = 'optional';
	public const ROLE_MODE_DISABLED        = 'disabled';
	public const ROLE_MODES                = array( self::ROLE_MODE_REQUIRED, self::ROLE_MODE_OPTIONAL, self::ROLE_MODE_DISABLED );
	private const LATE_LIMIT_TIME_LIST     = array(
		3  => 60,  // 3回で1分間
		6  => 300, // 6回で5分間
		9  => 600, // 9回で10分間
		12 => 900, // 12回で15分間
	);
	private const LATE_LIMIT_TIME_MAX      = 1200; // 最大20分間
	private const REPLAY_LOCK_TIMEOUT      = 2;
	private const SETUP_SECRET_PREFIX      = 'cloudsecurewp_2fa_setup_secret_';
	private const SETUP_SECRET_TIMEOUT     = 180;
	public const USER_AUTH_METHOD_NONE     = 0;
	public const USER_AUTH_METHOD_APP      = 1;
	public const USER_AUTH_METHOD_EMAIL    = 2;
	public const USER_AUTH_METHOD_RECOVERY = 3;
	public const AUTH_APP_INTERVAL         = 30;
	public const AUTH_EMAIL_INTERVAL       = 60;
	public const TWO_FACTOR_EMAIL_SEND     = 'wp_cloudsecurewp_two_factor_authentication_email_send';
	public const EMAIL_SEND_LIMIT_TIME     = 30;
	public const TWO_FACTOR_LAST_SUCCESS   = 'wp_cloudsecurewp_two_factor_authentication_last_success';
	public const MESSAGE_CODE_RESENT       = '認証コードを再送信しました。';
	public const MESSAGE_CODE_LIMITED      = '認証コードの再送信は%d秒に1回までです。しばらく時間をおいてから再度お試しください。';
	public const MESSAGE_CODE_EMPTY        = '認証コードが入力されていません。';
	public const MESSAGE_CODE_INVALID      = '認証コードが間違っているか、有効期限が切れています。';
	// 設定画面の AJAX が失敗の応答（data.code）で返す値
	public const AJAX_CODE_OUT_OF_SCOPE    = 'out_of_scope'; // 設定・変更しようとしたが、区分が「無効」になっていた
	public const AJAX_CODE_IN_SCOPE        = 'in_scope';     // リセットしようとしたが、区分が「必須」「任意」になっていた
	public const AJAX_CODE_FAILED          = 'failed';
	public const MODE_LABELS               = array(
		self::ROLE_MODE_REQUIRED => '必須',
		self::ROLE_MODE_OPTIONAL => '任意',
		self::ROLE_MODE_DISABLED => '無効',
	);
	// 本人によるリセットの完了を、移動先の画面で1回だけ知らせるための一時データ
	private const RESET_NOTICE_PREFIX      = 'cloudsecurewp_2fa_registration_notice_';
	private const RESET_NOTICE_TIMEOUT     = 60;
	private const MESSAGE_RESET_SUCCESS    = '2段階認証の登録情報をリセットしました。';

	private $config;

	/**
	 * @var CloudSecureWP_Disable_Login
	 */
	private $disable_login;

	/**
	 * @var CloudSecureWP_Login_Log
	 */
	private $login_log;

	/**
	 * @var CloudSecureWP_Disable_XMLRPC
	 */
	private $disable_xmlrpc;

	/**
	 * 1段階目で WordPress が作成したセッショントークンを収集する配列
	 *
	 * @var array
	 */
	private $password_auth_tokens = array();

	/**
	 * 2FA完了処理中フラグ（wp_login の再帰防止）
	 *
	 * @var bool
	 */
	private $completing_2fa_login = false;

	/**
	 * ログイン画面の中で設定させる処理
	 *
	 * @var CloudSecureWP_Two_Factor_Authentication_Login_Setup|null
	 */
	private $login_setup = null;

	/**
	 * ユーザー一覧の列と、管理者による登録情報の削除の処理
	 *
	 * @var CloudSecureWP_Two_Factor_Authentication_User_List|null
	 */
	private $user_list = null;

	/**
	 * 設定用リンクの期限切れの案内を、ログイン画面に出すかどうか
	 *
	 * @var bool
	 */
	private $setup_expired_shown = false;

	/**
	 * このリクエストで wp_signon() が開始されたことを示すフラグ
	 * リクエスト終了まで解除しない（解除すると、認証処理を入れ子で呼ぶプラグインがある場合に認証Cookieの抑止が外れるため）
	 *
	 * @var bool
	 */
	private $in_signon = false;

	function __construct( array $info, CloudSecureWP_Config $config, CloudSecureWP_Disable_Login $disable_login, CloudSecureWP_Login_Log $login_log, CloudSecureWP_Disable_XMLRPC $disable_xmlrpc ) {
		parent::__construct( $info );
		$this->config         = $config;
		$this->disable_login  = $disable_login;
		$this->login_log      = $login_log;
		$this->disable_xmlrpc = $disable_xmlrpc;
	}

	/**
	 * 機能毎のKEY取得
	 *
	 * @return string
	 */
	public function get_feature_key(): string {
		return self::KEY_FEATURE;
	}

	/**
	 *  有効無効判定
	 *
	 * @return bool
	 */
	public function is_enabled(): bool {
		return $this->config->get( $this->get_feature_key() ) === 't';
	}

	/**
	 * 初期設定値取得
	 *
	 * @return array
	 */
	public function get_default(): array {
		return array(
			self::KEY_FEATURE      => 'f',
			self::KEY_XMLRPC_LOGIN => '1',
			self::KEY_SKIP_IPS     => array(),
		);
	}

	/**
	 * 設定値key取得
	 */
	public function get_keys(): array {
		return array( self::KEY_FEATURE, self::KEY_XMLRPC_LOGIN, self::KEY_SKIP_IPS );
	}

	/**
	 * 設定値取得
	 */
	public function get_settings(): array {
		$settings = array();
		$keys     = $this->get_keys();

		foreach ( $keys as $key ) {
			$settings[ $key ] = $this->config->get( $key );
		}

		// 1.4.20 より前から使っているサイトにはキーが無いため、配列にそろえる
		$settings[ self::KEY_SKIP_IPS ] = $this->get_skip_ips();

		return $settings;
	}

	/**
	 * 設定値保存
	 *
	 * @param array $settings
	 *
	 * @return void
	 */
	public function save_settings( array $settings ): void {
		$keys = $this->get_keys();

		foreach ( $keys as $key ) {
			$this->config->set( $key, $settings[ $key ] ?? '' );
		}
		$this->config->save();
	}

	/**
	 * 有効化
	 *
	 * @return void
	 */
	public function activate(): void {
		$settings = $this->get_default();
		$this->save_settings( $settings );
		$this->initialize_roles_option();
		$this->create_auth_table();
		$this->create_login_table();
	}

	/**
	 * 無効化
	 *
	 * @return void
	 */
	public function deactivate(): void {
		$settings                      = $this->get_settings();
		$settings[ self::KEY_FEATURE ] = 'f';
		$this->save_settings( $settings );
	}

	/**
	 * 管理画面上での有効無効判定
	 * 2段階認証の管理画面で「変更を保存」ボタンを押下時、
	 * is_enabled()のみを使うとデバイス登録のメニューが正しく表示されない。
	 *
	 * @return bool
	 */
	public function is_enabled_on_screen(): bool {
		if ( isset( $_POST['two_factor_authentication'] ) && ! empty( $_POST['two_factor_authentication'] ) ) {
			return $this->check_environment() && sanitize_text_field( $_POST['two_factor_authentication'] ) === 't';
		}

		return $this->is_enabled();
	}

	/**
	 * 全権限グループ（ロールスラッグ）を取得
	 *
	 * @return array
	 */
	public function get_all_roles(): array {
		if ( ! function_exists( 'wp_roles' ) ) {
			return array();
		}

		$wp_roles = wp_roles();
		if ( ! $wp_roles || ! isset( $wp_roles->roles ) || ! is_array( $wp_roles->roles ) ) {
			return array();
		}

		// 数値のみのスラッグは int キーになるため文字列に正規化
		return array_map( 'strval', array_keys( $wp_roles->roles ) );
	}

	/**
	 * 2段階認証が有効な権限グループを取得（未保存・配列以外の場合は全権限グループ）
	 *
	 * @return array
	 */
	public function get_enabled_roles(): array {
		$roles = get_option( self::OPTION_ROLES, null );

		if ( ! is_array( $roles ) ) {
			return $this->get_all_roles();
		}

		// 保存値は文字列に正規化（スカラー以外は無視）
		return array_values( array_map( 'strval', array_filter( $roles, 'is_scalar' ) ) );
	}

	/**
	 * 権限グループのオプションが未保存の場合に全権限グループを保存（保存済みなら変更しない）
	 *
	 * @return void
	 */
	public function initialize_roles_option(): void {
		$roles = get_option( self::OPTION_ROLES, null );

		if ( is_array( $roles ) ) {
			return;
		}

		$all_roles = $this->get_all_roles();
		if ( empty( $all_roles ) ) {
			return;
		}

		update_option( self::OPTION_ROLES, $all_roles );
	}

	/**
	 * 有効な権限グループに含まれるかどうか
	 *
	 * @param $role
	 *
	 * @return bool
	 */
	private function is_role_enabled( $role ): bool {
		if ( ! is_scalar( $role ) ) {
			return false;
		}

		return in_array( (string) $role, $this->get_enabled_roles(), true );
	}

	/**
	 * ユーザーが保有する権限グループのいずれかが2FAの有効な権限グループに含まれるかどうか
	 *
	 * @param WP_User|mixed $user WP_User 以外、または roles が配列でない場合は false
	 *
	 * @return bool
	 */
	private function is_user_role_enabled( $user ): bool {
		if ( ! is_object( $user ) || ! isset( $user->roles ) || ! is_array( $user->roles ) ) {
			return false;
		}

		foreach ( $user->roles as $role ) {
			if ( $this->is_role_enabled( $role ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * IPアドレスをバイナリ表現に変換（IPv4射影IPv6アドレスはIPv4として扱う）
	 *
	 * @param string $ip
	 *
	 * @return string|null 4バイト（IPv4）または16バイト（IPv6）。不正な値は null
	 */
	private function ip_to_binary( string $ip ) {
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return null;
		}

		$binary = inet_pton( $ip );
		if ( false === $binary ) {
			return null;
		}

		if ( 16 === strlen( $binary ) && 0 === strpos( $binary, "\0\0\0\0\0\0\0\0\0\0\xff\xff" ) ) {
			$binary = substr( $binary, 12 );
		}

		return $binary;
	}

	/**
	 * 2段階認証を省略するIPアドレスの1件分を解析（単一のIPアドレス、または「アドレス/プレフィックス長」）
	 * プレフィックス長 0（すべてのIPアドレス）は受け付けない
	 *
	 * @param mixed $entry
	 *
	 * @return array|null binary: バイナリ表現, prefix: プレフィックス長（ビット）。不正な値は null
	 */
	private function parse_skip_ip( $entry ) {
		if ( ! is_string( $entry ) || 1 !== preg_match( '|\A([0-9a-fA-F:.]+)(?:/([0-9]{1,3}))?\z|', $entry, $matches ) ) {
			return null;
		}

		$binary = $this->ip_to_binary( $matches[1] );
		if ( null === $binary ) {
			return null;
		}

		$max_prefix = strlen( $binary ) * 8;
		$prefix     = isset( $matches[2] ) ? (int) $matches[2] : $max_prefix;
		if ( $prefix < 1 || $max_prefix < $prefix ) {
			return null;
		}

		return array(
			'binary' => $binary,
			'prefix' => $prefix,
		);
	}

	/**
	 * 2段階認証を省略するIPアドレスとして有効な値かどうか
	 *
	 * @param mixed $entry
	 *
	 * @return bool
	 */
	public function is_valid_skip_ip( $entry ): bool {
		return null !== $this->parse_skip_ip( $entry );
	}

	/**
	 * 2段階認証を省略するIPアドレスの入力（改行区切り）を配列に変換（空行と重複は取り除く）
	 *
	 * @param string $text
	 *
	 * @return array
	 */
	public function skip_ips_text2array( string $text ): array {
		$entries = array();

		foreach ( preg_split( '/\R/', $text ) as $line ) {
			$line = trim( $line );
			if ( '' !== $line && ! in_array( $line, $entries, true ) ) {
				$entries[] = $line;
			}
		}

		return $entries;
	}

	/**
	 * 2段階認証を省略するIPアドレスを取得
	 *
	 * @return array
	 */
	public function get_skip_ips(): array {
		$saved = $this->config->get( self::KEY_SKIP_IPS );

		return is_array( $saved ) ? array_values( array_filter( $saved, 'is_string' ) ) : array();
	}

	/**
	 * 接続元が、2段階認証を省略するIPアドレスかどうか
	 * 接続元を特定できない場合と、保存値が不正な場合は省略しない
	 *
	 * @return bool
	 */
	public function is_skip_ip(): bool {
		$skip_ips = $this->get_skip_ips();
		if ( empty( $skip_ips ) ) {
			return false;
		}

		$client = $this->ip_to_binary( $this->get_client_ip() );
		if ( null === $client ) {
			return false;
		}

		foreach ( $skip_ips as $entry ) {
			$range = $this->parse_skip_ip( $entry );
			if ( null === $range || strlen( $range['binary'] ) !== strlen( $client ) ) {
				continue;
			}

			$bytes = intdiv( $range['prefix'], 8 );
			$bits  = $range['prefix'] % 8;
			if ( substr( $client, 0, $bytes ) !== substr( $range['binary'], 0, $bytes ) ) {
				continue;
			}
			if ( 0 === $bits ) {
				return true;
			}

			$mask = 0xff << ( 8 - $bits ) & 0xff;
			if ( ( ord( $client[ $bytes ] ) & $mask ) === ( ord( $range['binary'][ $bytes ] ) & $mask ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * 「必須」の権限グループと、必須にした日時を取得（有効な権限グループに含まれるものだけ）
	 *
	 * @return array 権限グループ => 必須にした日時（UNIX時刻）
	 */
	public function get_required_roles(): array {
		$saved = get_option( self::OPTION_REQUIRED_ROLES, array() );
		if ( ! is_array( $saved ) ) {
			return array();
		}

		$enabled_roles  = $this->get_enabled_roles();
		$required_roles = array();

		foreach ( $saved as $role => $required_at ) {
			$role = (string) $role;
			if ( ! in_array( $role, $enabled_roles, true ) || ! is_numeric( $required_at ) || (int) $required_at <= 0 ) {
				continue;
			}
			$required_roles[ $role ] = (int) $required_at;
		}

		return $required_roles;
	}

	/**
	 * 全権限グループの種別（必須・任意・無効）を取得
	 *
	 * @return array 権限グループ => 種別
	 */
	public function get_role_modes(): array {
		$enabled_roles  = $this->get_enabled_roles();
		$required_roles = $this->get_required_roles();
		$modes          = array();

		foreach ( $this->get_all_roles() as $role ) {
			if ( isset( $required_roles[ $role ] ) ) {
				$modes[ $role ] = self::ROLE_MODE_REQUIRED;
			} elseif ( in_array( $role, $enabled_roles, true ) ) {
				$modes[ $role ] = self::ROLE_MODE_OPTIONAL;
			} else {
				$modes[ $role ] = self::ROLE_MODE_DISABLED;
			}
		}

		return $modes;
	}

	/**
	 * 権限グループの種別を保存（指定のない権限グループは無効）
	 * 必須のままの権限グループは必須にした日時を引き継ぎ、新たに必須にした権限グループは現在時刻を記録する
	 *
	 * @param array $modes 権限グループ => 種別
	 *
	 * @return void
	 */
	public function save_role_modes( array $modes ): void {
		$current_required = $this->get_required_roles();
		$enabled_roles    = array();
		$required_roles   = array();
		$now              = time();

		foreach ( $this->get_all_roles() as $role ) {
			$mode = $modes[ $role ] ?? self::ROLE_MODE_DISABLED;

			if ( self::ROLE_MODE_REQUIRED === $mode ) {
				$enabled_roles[]         = $role;
				$required_roles[ $role ] = $current_required[ $role ] ?? $now;
			} elseif ( self::ROLE_MODE_OPTIONAL === $mode ) {
				$enabled_roles[] = $role;
			}
		}

		update_option( self::OPTION_ROLES, $enabled_roles );
		update_option( self::OPTION_REQUIRED_ROLES, $required_roles );
	}

	/**
	 * 「必須」の権限グループを指定して保存（指定した権限グループは有効にもなる。外れた権限グループは任意に戻る）
	 *
	 * @param array $roles
	 *
	 * @return void
	 */
	public function update_required_roles( array $roles ): void {
		$roles = array_map( 'strval', array_filter( $roles, 'is_scalar' ) );
		$modes = $this->get_role_modes();

		foreach ( $modes as $role => $mode ) {
			if ( in_array( (string) $role, $roles, true ) ) {
				$modes[ $role ] = self::ROLE_MODE_REQUIRED;
			} elseif ( self::ROLE_MODE_REQUIRED === $mode ) {
				$modes[ $role ] = self::ROLE_MODE_OPTIONAL;
			}
		}

		$this->save_role_modes( $modes );
	}

	/**
	 * 有効な権限グループから外れた権限グループを「必須」の保存値から取り除く
	 *
	 * @return void
	 */
	public function prune_required_roles(): void {
		if ( false === get_option( self::OPTION_REQUIRED_ROLES, false ) ) {
			return;
		}

		update_option( self::OPTION_REQUIRED_ROLES, $this->get_required_roles() );
	}

	/**
	 * 2段階認証を設定済みかどうか
	 *
	 * @param int  $user_id
	 * @param bool $repair データ移行漏れの補修を行うか
	 *
	 * @return bool
	 */
	public function is_2fa_registered( int $user_id, bool $repair = false ): bool {
		$auth_info = $this->get_2fa_auth_info( $user_id );
		// 補修はテーブルの確認を伴うので、旧形式の秘密鍵が残っているユーザーにだけ行う（一覧で全員に行うと重いため）
		if ( $repair && 0 === count( $auth_info ) && $this->has_legacy_secret( $user_id ) ) {
			$auth_info = $this->repair_migration_gaps( $user_id );
		}

		return count( $auth_info ) > 0 && ! empty( $auth_info['secret'] );
	}

	/**
	 * データ移行前の形式（user_meta）の秘密鍵が残っているかどうか
	 *
	 * @param int $user_id
	 *
	 * @return bool
	 */
	private function has_legacy_secret( int $user_id ): bool {
		global $wpdb;

		return '' !== (string) get_user_meta( $user_id, $wpdb->get_blog_prefix() . 'cloudsecurewp_two_factor_authentication_secret', true );
	}

	/**
	 * deleted_user アクション: 削除されたユーザーの、ログイン画面の中の設定の一時データを削除
	 *
	 * @param int $user_id
	 *
	 * @return void
	 */
	public function delete_login_setup_request( $user_id ): void {
		$this->get_login_setup()->delete_request( (int) $user_id );
	}

	/**
	 * profile_update アクション: パスワードかメールアドレスが変更されたユーザーの、ログイン画面の中の設定の一時データを削除
	 * 変更した値を元に戻しても、送信済みのリンクと通行証が再び使えるようにはしない（WordPress のパスワード再設定のリンクと同じ扱い）
	 *
	 * @param int           $user_id
	 * @param WP_User|mixed $old_user_data 変更前のユーザー情報（引数1つで呼ばれた場合は何もしない）
	 *
	 * @return void
	 */
	public function delete_login_setup_request_on_account_change( $user_id, $old_user_data = null ): void {
		$user = get_userdata( (int) $user_id );
		if ( ! ( $user instanceof WP_User ) || ! is_object( $old_user_data ) || ! isset( $old_user_data->user_email, $old_user_data->user_pass ) ) {
			return;
		}

		// WordPress のバージョンによっては、変更前のメールアドレスにスラッシュが付いた状態で渡される
		if ( $user->user_email !== wp_unslash( $old_user_data->user_email ) || $user->user_pass !== $old_user_data->user_pass ) {
			$this->get_login_setup()->delete_request( (int) $user_id );
		}
	}

	/**
	 * 2段階認証の設定を求める対象かどうか（「必須」の権限グループを持ち、未設定のユーザー）
	 * 設定の強制に関わる処理は、すべてこの判定を使う
	 *
	 * @param WP_User|mixed $user
	 * @param bool          $repair データ移行漏れの補修を行うか（ログイン時のみ true）
	 *
	 * @return bool
	 */
	public function is_setup_required( $user, bool $repair = false ): bool {
		if ( ! $this->is_enabled() || ! ( $user instanceof WP_User ) || ! $user->exists() ) {
			return false;
		}

		if ( self::ROLE_MODE_REQUIRED !== $this->get_user_role_mode( $user ) ) {
			return false;
		}

		return ! $this->is_2fa_registered( (int) $user->ID, $repair );
	}

	/**
	 * このログインで、2段階認証の設定を求めるかどうか
	 * 必須で未設定のユーザーでも、省略するIPアドレスからのログインには求めない（認証コードの要求と同じ扱い）。
	 * メールのリンクや通行証の確認には使わない（ログインした場所と、リンクを開く場所が違ってもよいため）
	 *
	 * @param WP_User|mixed $user
	 * @param bool          $repair データ移行漏れの補修を行うか
	 *
	 * @return bool
	 */
	public function is_setup_enforced( $user, bool $repair = false ): bool {
		return ! $this->is_skip_ip() && $this->is_setup_required( $user, $repair );
	}

	/**
	 * ログイン画面の中で設定させる処理を取得
	 *
	 * @return CloudSecureWP_Two_Factor_Authentication_Login_Setup
	 */
	public function get_login_setup(): CloudSecureWP_Two_Factor_Authentication_Login_Setup {
		if ( null === $this->login_setup ) {
			require_once __DIR__ . '/two-factor-authentication-login-setup.php';
			$this->login_setup = new CloudSecureWP_Two_Factor_Authentication_Login_Setup( $this );
		}

		return $this->login_setup;
	}

	/**
	 * login_form_cloudsecurewp_2fa_setup アクション：
	 * 本人確認の再送信・メールのリンク・ログイン画面の中の設定画面の入口
	 *
	 * @return void
	 */
	public function handle_login_setup(): void {
		$this->get_login_setup()->handle_request();
	}

	/**
	 * login_message フィルター：
	 * ログイン画面以外からログインした、必須で未設定のユーザーへの案内
	 *
	 * @param string $message
	 *
	 * @return string
	 */
	public function filter_login_setup_message( $message ) {
		return $this->get_login_setup()->filter_login_message( $message );
	}

	/**
	 * メールを次に送信できるようになるまでの秒数（すぐ送信できる場合は 0）
	 *
	 * @param int $user_id
	 *
	 * @return int
	 */
	public function get_email_resend_wait( int $user_id ): int {
		return max( 0, $this->get_email_able_send_time( $user_id ) - time() );
	}

	/**
	 * メールを送信した時刻を記録（次に送信できる時刻を更新）
	 *
	 * @param int $user_id
	 *
	 * @return void
	 */
	public function touch_email_send_time( int $user_id ): void {
		$this->update_email_able_send_time( $user_id );
	}

	/**
	 * 2段階認証のメッセージを出力
	 *
	 * @param string $message メッセージ
	 *
	 * @return void
	 */
	private function login_message( string $message ) {
		if ( empty( $message ) ) {
			return;
		}
		echo '<div class="notice notice-success">' . $this->wrap_login_notice( esc_html( apply_filters( 'login_messages', $message ) ) ) . "</div>\n";
	}

	/**
	 * ログイン画面の帯の中身を、WordPress 標準の帯と同じ高さになる形にする
	 *
	 * @param string $html エスケープ済みの文言
	 *
	 * @return string
	 */
	public function wrap_login_notice( string $html ): string {
		// WordPress 6.4 以降の標準の帯は、内側の p の余白で高さを作っている
		if ( $this->is_login_notice_div() ) {
			return '<p>' . $html . '</p>';
		}
		return $html;
	}

	/**
	 * ログイン画面のフォームで、ボタンの連打による2回目の送信を止めるスクリプトを出力
	 * ボタンを無効にすると、押したボタンの値が送信されなくなるため、送信そのものを止める
	 *
	 * @return void
	 */
	public function print_submit_guard_script(): void {
		?>
		<script>
		( function() {
			var sent  = false;
			var forms = document.querySelectorAll( '#login form' );
			for ( var i = 0; i < forms.length; i++ ) {
				if ( 'post' !== forms[ i ].method ) {
					continue;
				}
				forms[ i ].addEventListener( 'submit', function( event ) {
					if ( sent ) {
						event.preventDefault();
						return;
					}
					sent = true;
				} );
			}
			// 「戻る」で画面が復元されたときは、再び送信できるようにする
			window.addEventListener( 'pageshow', function() {
				sent = false;
			} );
		} )();
		</script>
		<?php
	}

	/**
	 * ログイン画面の標準の帯が div.notice（WordPress 6.4 以降）かどうか
	 *
	 * @return bool
	 */
	public function is_login_notice_div(): bool {
		return version_compare( get_bloginfo( 'version' ), '6.4', '>=' );
	}

	/**
	 * 2段階認証のエラーを出力
	 *
	 * @param string $error エラーメッセージ
	 *
	 * @return void
	 */
	private function login_error( string $error ) {
		if ( empty( $error ) ) {
			return;
		}
		echo '<div id="login_error" class="notice notice-error">' . $this->wrap_login_notice( esc_html( apply_filters( 'login_errors', $error ) ) ) . "</div>\n";
	}

	/**
	 * 画面表示用のメールアドレスを生成
	 *
	 * @param int $user_id ユーザーID
	 *
	 * @return string
	 */
	public function mask_email( int $user_id ): string {
		$email = get_userdata( $user_id )->user_email;

		list( $user, $full_domain ) = explode( '@', $email );

		$last_dot_pos = strrpos( $full_domain, '.' );
		$domain_name  = substr( $full_domain, 0, $last_dot_pos );
		$tld          = substr( $full_domain, $last_dot_pos );

		[ $masked_user, $masked_domain ] = array_map(
			function( $str ) {
				$showVisible = ( mb_strlen( $str ) > 2 ) ? 2 : 1;
				return mb_substr( $str, 0, $showVisible ) . '*****';
			},
			[ $user, $domain_name ]
		);

		$masked_address = $masked_user . '@' . $masked_domain . $tld;

		return $masked_address;
	}

	/**
	 * 2段階認証のログインフォームを出力
	 *
	 * @param string $login_token
	 * @param int    $auth_method
	 * @param bool   $has_recovery
	 * @param string $email_address
	 * @param int         $remaining_seconds
	 * @param string|null $redirect_to 認証後の移動先（null はリクエストの値を使う）
	 *
	 * @return void
	 */
	private function login_form( string $login_token, int $auth_method, bool $has_recovery, string $email_address, int $remaining_seconds, ?string $redirect_to = null ) {
		if ( null === $redirect_to ) {
			$redirect_to = $this->get_requested_redirect_to( $_REQUEST );
		}
		?>
		<form name="loginform" id="loginform"
				action="<?php echo esc_url( site_url( 'wp-login.php?action=cloudsecurewp_validate_2fa', 'login_post' ) ); ?>" method="post">
				<?php wp_nonce_field( $this->get_feature_key() . '_csrf_' . $login_token ); ?>
			<div class="two-fa-form">
				<input type="hidden" name="login_token" value="<?php echo esc_attr( $login_token ); ?>">
				<input type="hidden" name="redirect_to"
						value="<?php echo esc_attr( wp_validate_redirect( $redirect_to, admin_url() ) ); ?>"/>
				<input type="hidden" name="testcookie" value="1"/>
				<?php if ( $auth_method === self::USER_AUTH_METHOD_RECOVERY ) : ?>
					<!-- リカバリーコード入力フォーム -->
					<input type="hidden" name="recovery_code" value="1">
					<div class="text-area">
						<p>バックアップとして保存したリカバリーコードを入力してください。</p>
					</div>
					<div class="input-area">
						<p>
							<label for="authenticator_code">リカバリーコード</label>
							<input type="text" name="authenticator_code" id="authenticator_code" class="input two-fa-input"
									value="" size="20" autocomplete="off"/>
						</p>
					</div>
					<script type="text/javascript">document.getElementById("authenticator_code").focus();</script>
				<?php else : ?>
					<!-- 通常の認証コード入力フォーム -->
					<div class="two-fa-text-area">
						<?php if ( $auth_method === self::USER_AUTH_METHOD_EMAIL ) : ?>
							<p><strong><?php echo esc_html( $email_address ); ?></strong>に送信された認証コードを入力してください。</p>
							<p>※メールが届かない場合、コードを再送信してください。</p>
						<?php else : ?>
							<p>デバイスのGoogle Authenticator に表示されている認証コードを入力してください。</p>
						<?php endif; ?>
					</div>
					<div class="two-fa-input-area">
						<p>
							<label for="authenticator_code">認証コード（6桁）</label>
							<input type="text" name="authenticator_code" id="authenticator_code" class="input two-fa-input"
									value="" size="20" autocomplete="one-time-code"/>
						</p>
					</div>
					<script type="text/javascript">document.getElementById("authenticator_code").focus();</script>					
				<?php endif; ?>
				<div>
					<div class="two-fa-btn-area">
							<button type="submit" name="wp-submit" id="wp-submit" class="button button-primary two-fa-btn" style="order: 2;">
								<?php esc_attr_e( 'Log In' ); ?>
							</button>
						<?php if ( $auth_method === self::USER_AUTH_METHOD_EMAIL ) : ?>
							<button type="submit" name="resend_2fa_email" value="1" id="resend_2fa_email_btn" class="button two-fa-btn" data-cooldown="30" data-remaining_seconds="<?php echo esc_attr( $remaining_seconds ); ?>" style="order: 1;">
								再送信
							</button>
						<?php endif; ?>
					</div>
					<?php if ( $auth_method === self::USER_AUTH_METHOD_EMAIL ) : ?>
						<div id="resend_cooldown_message" class="two-fa-cooldown-message" style="display: none;"></div>
					<?php endif; ?>
				</div>
				<div class="two-fa-link-area">
					<?php if ( $auth_method === self::USER_AUTH_METHOD_RECOVERY ) : ?>
						<!-- 通常の認証コード入力に戻るボタン -->
						<button type="submit" name="back_to_auth_code" value="1" class="two-fa-link">
							← 認証コード入力に戻る
						</button>
					<?php elseif ( $has_recovery ) : ?>
						<!-- リカバリーコード入力へのボタン -->
						<div class="separator">
							または
						</div>
						<button type="submit" name="use_recovery_code" value="1" class="two-fa-link">
							リカバリーコードを使用する
						</button>
					<?php endif; ?>
				</div>
			</div>
		</form>
		<style>
			.two-fa-form {
				display: flex;
				flex-direction: column;
				gap: 24px;
			}
			.two-fa-text-area {
				display: flex;
				flex-direction: column;
				gap: 3px;
			}
			.two-fa-input {
				margin: 0 !important;
			}
			.two-fa-btn-area {
				display: flex;
				gap: 16px;
				justify-content: center;
				align-items: center;
			}
			.two-fa-btn {
				padding: 0 !important;
				margin: 0 !important;
				width: 50%;
				height: 36px;
			}
			.two-fa-link-area {
				display: flex;
				flex-direction: column;
				gap: 16px;
				text-align: center;
			}
			.two-fa-link {
				padding: 0;
				border: none;
				background: none;
				color: #2271b1;
				text-decoration: underline;
				cursor: pointer;
			}
			.separator {
				display: flex;
				align-items: center;
				color: #646970;
				font-size: 14px;
			}
			.separator::before,
			.separator::after {
				content: "";
				flex: 1;
				height: 1px;
				background: #B2B2B2;
			}
			.separator::before {
				margin-right: 8px;
			}

			.separator::after {
				margin-left: 8px;
			}
			.two-fa-cooldown-message {
				font-size: 12px;
				text-align: left;
				color: #646970;
			}
		</style>
		<script type="text/javascript">
			(function() {
				let emailAbleSendTime = null;

				const resendBtn       = document.getElementById('resend_2fa_email_btn');
				const cooldownMessage = document.getElementById('resend_cooldown_message');
				if (!resendBtn || !cooldownMessage) return;

				// サーバーから受け取った残り秒数を使って送信可能時刻を計算
				const remainingSeconds = parseInt(resendBtn.getAttribute('data-remaining_seconds') || '0', 10);
				emailAbleSendTime = Date.now() + (remainingSeconds * 1000);

				function updateTimerDisplay() {
					// 現在時刻と送信可能時刻を比較して残り秒数を計算
					const now = Date.now();
					const remainingTime = Math.ceil((emailAbleSendTime - now) / 1000);

					if (remainingTime > 0) {
						resendBtn.disabled = true;
						cooldownMessage.style.display = 'block';
						cooldownMessage.textContent = remainingTime + '秒後 再送信できます';
						setTimeout(updateTimerDisplay, 1000);
					} else {
						resendBtn.disabled = false;
						cooldownMessage.style.display = 'none';
					}
				}

				// 表示時にタイマーを開始
				<?php if ( $auth_method === self::USER_AUTH_METHOD_EMAIL ) : ?>
					updateTimerDisplay();
				<?php endif; ?>
			})();
		</script>
		<?php
		$this->print_submit_guard_script();
	}

	/**
	 * デバイス登録がまだのユーザーは、デバイス登録画面にリダイレクト
	 *
	 * @param $user_login
	 * @param $user
	 *
	 * @return void
	 * @noinspection PhpUnusedParameterInspection
	 */
	public function redirect_if_not_two_factor_authentication_registered( $user_login, $user ) {
		$auth_info = $this->get_2fa_auth_info( $user->ID );
		$secret    = ( count( $auth_info ) > 0 && isset( $auth_info['secret'] ) ) ? true : false;

		if ( $this->is_enabled() && $this->is_user_role_enabled( $user ) && ! $this->is_skip_ip() && ! $secret && $_SERVER['REQUEST_URI'] !== '/wp-admin/admin.php?page=cloudsecurewp_two_factor_authentication_registration' ) {
			wp_redirect( admin_url( 'admin.php?page=cloudsecurewp_two_factor_authentication_registration' ) );
			exit;
		}
	}

	/**
	 * WordPress標準機能のユーザー一覧に表示するcolumnを追加
	 */
	public function add_2factor_state_2user_list( $columns ) {
		$new_columns = [];

		foreach ( $columns as $key => $value ) {
			$new_columns[ $key ] = $value;

			if ( $key === 'role' ) {
				$new_columns['is_2factor'] = '2段階認証';
			}
		}

		return $new_columns;
	}

	/**
	 * WordPress標準機能のユーザー一覧に表示する2段階認証の区分・設定状態（削除できるユーザーには削除のリンク）
	 */
	public function show_2factor_state_2user_list( $value, $column_name, $user_id ) {
		return $this->get_user_list()->render_column( $value, $column_name, $user_id );
	}

	/**
	 * ユーザー一覧の列と、管理者による登録情報の削除の処理を取得
	 *
	 * @return CloudSecureWP_Two_Factor_Authentication_User_List
	 */
	public function get_user_list(): CloudSecureWP_Two_Factor_Authentication_User_List {
		if ( null === $this->user_list ) {
			require_once __DIR__ . '/two-factor-authentication-user-list.php';
			$this->user_list = new CloudSecureWP_Two_Factor_Authentication_User_List( $this );
		}

		return $this->user_list;
	}

	/**
	 * 操作しているユーザーが、対象のユーザーの2段階認証の登録情報を削除できるかどうか
	 * （画面の表示条件と保存の処理で同じ判定を使う）
	 * 操作できるのは管理者だけ。対象は、設定済みのユーザー全員（ほかの管理者と自分自身を含む）
	 *
	 * @param WP_User|mixed $target
	 *
	 * @return bool
	 */
	public function can_delete_registration( $target ): bool {
		if ( ! $this->is_enabled() || ! current_user_can( self::ADMIN_ROLE ) || ! ( $target instanceof WP_User ) || ! $target->exists() ) {
			return false;
		}

		return $this->is_2fa_registered( (int) $target->ID );
	}

	/**
	 * 2段階認証の登録情報（認証方法・リカバリーコード）と、関連する一時データを削除
	 * ログイン状態は破棄しない
	 *
	 * @param int $user_id
	 *
	 * @return bool 登録情報の行の削除に失敗した場合は false
	 */
	public function delete_2fa_registration( int $user_id ): bool {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$deleted = $wpdb->delete( $wpdb->prefix . self::AUTH_TABLE_NAME, array( 'user_id' => $user_id ), array( '%d' ) );

		// データ移行前の形式の秘密鍵が残っていると、次の補修で登録情報が作り直されるため、あわせて削除する
		delete_user_meta( $user_id, $wpdb->get_blog_prefix() . 'cloudsecurewp_two_factor_authentication_secret' );
		delete_user_meta( $user_id, self::TWO_FACTOR_EMAIL_SEND );
		delete_user_meta( $user_id, self::TWO_FACTOR_LAST_SUCCESS );
		delete_transient( self::SETUP_SECRET_PREFIX . $user_id );
		$this->get_login_setup()->delete_request( $user_id );

		return false !== $deleted;
	}

	/**
	 * 「2段階認証の設定」画面で、認証方法の設定・変更とリカバリーコードの生成ができるユーザーかどうか
	 * （区分が「必須」「任意」のユーザー。ログイン時に2段階認証の対象とする判定と同じ権限グループの判定を使う）
	 *
	 * @param WP_User|mixed $user
	 *
	 * @return bool
	 */
	public function can_setup_registration( $user ): bool {
		if ( ! ( $user instanceof WP_User ) || ! $user->exists() ) {
			return false;
		}

		return $this->is_user_role_enabled( $user );
	}

	/**
	 * 「2段階認証の設定」画面で、自分の登録情報をリセットできるユーザーかどうか（区分が「無効」で、設定済みのユーザー）
	 *
	 * @param WP_User|mixed $user
	 *
	 * @return bool
	 */
	public function can_reset_own_registration( $user ): bool {
		if ( ! ( $user instanceof WP_User ) || ! $user->exists() || $this->is_user_role_enabled( $user ) ) {
			return false;
		}

		return $this->is_2fa_registered( (int) $user->ID, true );
	}

	/**
	 * 「2段階認証の設定」のメニューと画面を表示するユーザーかどうか
	 *
	 * @param WP_User|mixed $user
	 *
	 * @return bool
	 */
	public function can_view_registration( $user ): bool {
		return $this->can_setup_registration( $user ) || $this->can_reset_own_registration( $user );
	}

	/**
	 * 管理画面上での「2段階認証の設定」のメニューの表示判定
	 * 2段階認証の管理画面で「変更を保存」ボタンを押下時は、保存がメニューの組み立てより後になるため、
	 * can_view_registration() のみを使うと保存前の区分でメニューが表示される。
	 *
	 * @param WP_User|mixed $user
	 *
	 * @return bool
	 */
	public function can_view_registration_on_screen( $user ): bool {
		$modes = $this->get_posted_role_modes();
		if ( null === $modes || ! ( $user instanceof WP_User ) || ! $user->exists() ) {
			return $this->can_view_registration( $user );
		}

		$required_roles = array();
		$enabled_roles  = array();
		foreach ( $modes as $role => $mode ) {
			if ( self::ROLE_MODE_REQUIRED === $mode ) {
				$required_roles[ (string) $role ] = true;
			}
			if ( self::ROLE_MODE_DISABLED !== $mode ) {
				$enabled_roles[] = (string) $role;
			}
		}

		if ( self::ROLE_MODE_DISABLED !== $this->get_roles_mode( is_array( $user->roles ) ? $user->roles : array(), $required_roles, $enabled_roles ) ) {
			return true;
		}

		return $this->is_2fa_registered( (int) $user->ID, true );
	}

	/**
	 * 2段階認証の管理画面から送信され、このあと保存される権限グループの種別（保存されない送信、または送信が無い場合は null）
	 *
	 * @return array|null 権限グループ => 種別
	 */
	private function get_posted_role_modes(): ?array {
		if ( 'cloudsecurewp_two_factor_authentication' !== ( $_GET['page'] ?? '' ) || ! isset( $_POST['role_modes'] ) || ! is_array( $_POST['role_modes'] ) ) {
			return null;
		}

		// 入力に不正があると保存されないため、管理画面の保存時と同じ検証（除外IPアドレスと種別は同じメソッド）を通るものだけを対象にする
		$feature = isset( $_POST[ self::KEY_FEATURE ] ) && is_string( $_POST[ self::KEY_FEATURE ] ) ? sanitize_text_field( $_POST[ self::KEY_FEATURE ] ) : '';
		if ( ! in_array( $feature, array( 't', 'f' ), true ) ) {
			return null;
		}

		if ( ! $this->are_valid_skip_ips( $this->get_posted_skip_ips() ) ) {
			return null;
		}

		return $this->parse_posted_role_modes( wp_unslash( $_POST['role_modes'] ) );
	}

	/**
	 * 管理画面から送信された除外IPアドレスを配列で取得（形式の検証は行わない）
	 *
	 * @return array
	 */
	public function get_posted_skip_ips(): array {
		$key  = 'two_factor_authentication_skip_ips';
		$text = isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ? sanitize_textarea_field( wp_unslash( $_POST[ $key ] ) ) : '';

		return $this->skip_ips_text2array( $text );
	}

	/**
	 * 除外IPアドレスの形式がすべて正しいかどうか
	 *
	 * @param array $skip_ips
	 *
	 * @return bool
	 */
	public function are_valid_skip_ips( array $skip_ips ): bool {
		foreach ( $skip_ips as $skip_ip ) {
			if ( ! $this->is_valid_skip_ip( $skip_ip ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * 管理画面から送信された権限グループの種別を取得（種別の値が不正な権限グループがある場合は null）
	 *
	 * @param array $posted_modes 送信された値（権限グループ => 種別）
	 *
	 * @return array|null 権限グループ => 種別
	 */
	public function parse_posted_role_modes( array $posted_modes ): ?array {
		$modes = array();

		foreach ( $this->get_all_roles() as $role ) {
			$mode = isset( $posted_modes[ $role ] ) && is_string( $posted_modes[ $role ] ) ? sanitize_text_field( $posted_modes[ $role ] ) : '';
			if ( ! in_array( $mode, self::ROLE_MODES, true ) ) {
				return null;
			}
			$modes[ $role ] = $mode;
		}

		return $modes;
	}

	/**
	 * 設定画面の設定・変更の AJAX を実行できないユーザーへ返す応答（実行できる場合は null）
	 *
	 * @param WP_User|mixed $user
	 *
	 * @return array|null
	 */
	public function get_setup_denied_response( $user ): ?array {
		if ( $this->can_setup_registration( $user ) ) {
			return null;
		}

		return array(
			'code'       => self::AJAX_CODE_OUT_OF_SCOPE,
			'registered' => ( $user instanceof WP_User ) && $user->exists() && $this->is_2fa_registered( (int) $user->ID ),
		);
	}

	/**
	 * 本人の登録情報をリセット（区分が「無効」のユーザーだけ。判定は実行のたびに保存済みの設定で行う）
	 *
	 * @param WP_User|mixed $user
	 *
	 * @return array{success: bool, data: array}
	 */
	public function reset_own_registration( $user ): array {
		$failed = array(
			'success' => false,
			'data'    => array( 'code' => self::AJAX_CODE_FAILED ),
		);

		if ( ! ( $user instanceof WP_User ) || ! $user->exists() ) {
			return $failed;
		}

		// 画面を開いたあとに区分が「必須」「任意」へ変わっていた場合はリセットしない
		if ( $this->can_setup_registration( $user ) ) {
			return array(
				'success' => false,
				'data'    => array(
					'code' => self::AJAX_CODE_IN_SCOPE,
					'mode' => self::MODE_LABELS[ $this->get_user_role_mode( $user ) ],
				),
			);
		}

		$user_id = (int) $user->ID;
		if ( ! $this->delete_2fa_registration( $user_id ) || $this->is_2fa_registered( $user_id ) ) {
			return $failed;
		}

		set_transient( self::RESET_NOTICE_PREFIX . $user_id, self::MESSAGE_RESET_SUCCESS, self::RESET_NOTICE_TIMEOUT );

		return array(
			'success' => true,
			'data'    => array( 'redirect' => admin_url() ),
		);
	}

	/**
	 * admin_notices アクション: 本人によるリセットの完了を1回だけ表示
	 * 表示するかどうかはサーバー側の一時データだけで決める（URL の値では表示しない）
	 *
	 * @return void
	 */
	public function admin_notice_registration_reset(): void {
		global $pagenow;

		// リセット後の移動先（ダッシュボード）でだけ確認する
		$user_id = get_current_user_id();
		if ( 'index.php' !== $pagenow || $user_id <= 0 ) {
			return;
		}

		$key    = self::RESET_NOTICE_PREFIX . $user_id;
		$notice = get_transient( $key );
		if ( false === $notice ) {
			return;
		}
		delete_transient( $key );

		if ( ! is_string( $notice ) || '' === $notice ) {
			return;
		}
		// プラグインの CSS はプラグインの画面の要素にだけ適用されるため、設定画面の完了表示と同じ見た目を style で指定する
		?>
		<div class="notice notice-success" id="cloudsecurewp-notice-2fa-registration" style="background-color: #fff; border: 1px solid #f0f0f1; border-left: 4px solid #00a32a; padding: 12px 12px 12px 17px;">
			<p style="margin: 0; padding: 0; font-size: 14px; line-height: 1.5;"><?php echo esc_html( $notice ); ?></p>
		</div>
		<?php
	}

	/**
	 * 権限グループの表示名を取得
	 *
	 * @param string $role
	 *
	 * @return string
	 */
	public function get_role_label( string $role ): string {
		$role_names = function_exists( 'wp_roles' ) ? wp_roles()->role_names : array();

		return isset( $role_names[ $role ] ) ? translate_user_role( $role_names[ $role ] ) : $role;
	}

	/**
	 * 保有する権限グループに適用される種別（最も厳しいもの: 必須 > 任意 > 無効）
	 *
	 * @param array $roles          ユーザーが持つ権限グループ
	 * @param array $required_roles get_required_roles() の戻り値
	 * @param array $enabled_roles  get_enabled_roles() の戻り値
	 *
	 * @return string
	 */
	private function get_roles_mode( array $roles, array $required_roles, array $enabled_roles ): string {
		$mode = self::ROLE_MODE_DISABLED;

		foreach ( $roles as $role ) {
			if ( ! is_scalar( $role ) ) {
				continue;
			}
			if ( isset( $required_roles[ (string) $role ] ) ) {
				return self::ROLE_MODE_REQUIRED;
			}
			if ( in_array( (string) $role, $enabled_roles, true ) ) {
				$mode = self::ROLE_MODE_OPTIONAL;
			}
		}

		return $mode;
	}

	/**
	 * ユーザーに適用される種別（保有する権限グループのうち最も厳しいもの: 必須 > 任意 > 無効）
	 *
	 * @param WP_User $user
	 *
	 * @return string
	 */
	public function get_user_role_mode( WP_User $user ): string {
		return $this->get_roles_mode( is_array( $user->roles ) ? $user->roles : array(), $this->get_required_roles(), $this->get_enabled_roles() );
	}

	/**
	 * option keyを作成
	 *
	 * @param string $token
	 *
	 * @return string
	 */
	private function create_option_key( string $token ): string {
		return self::OPTION_PREFIX . $token;
	}

	/**
	 * option dataを登録
	 *
	 * @param string $key
	 * @param mixed  $data
	 *
	 * @return void
	 */
	private function set_option_data( string $key, $data ): void {
		update_option( $key, $data, false );
	}

	/**
	 * option dataを取得
	 *
	 * @param string $key
	 *
	 * @return array|false データが存在しないまたは、有効期限切れの場合FALSEを返却
	 */
	private function get_option_data( string $key ) {

		$data = get_option( $key );

		// データが存在しない
		if ( ! $data || ! is_array( $data ) ) {
			return false;
		}

		// 有効期限切れ
		if ( ! isset( $data['expires'] ) || $data['expires'] <= time() ) {
			return false;
		}

		// 有効なデータを返却
		return $data;
	}

	/**
	 * option dataを削除
	 *
	 * @param string $key
	 *
	 * @return void
	 */
	private function delete_option_data( string $key ): void {
		delete_option( $key );
	}

	/**
	 * 2段階認証が必要かどうか判定処理
	 *
	 * @param mixed $user
	 *
	 * @return bool
	 */
	private function is_2fa_required( $user ): bool {

		// 2段階認証が無効な場合
		if ( ! $this->is_enabled() ) {
			return false;
		}

		// 保有する権限グループのいずれも有効な権限グループに含まれない場合
		if ( ! $this->is_user_role_enabled( $user ) ) {
			return false;
		}

		// 2段階認証を省略するIPアドレスからのログインの場合
		if ( $this->is_skip_ip() ) {
			return false;
		}

		return true;
	}

	/**
	 * 2段階認証画面を表示
	 *
	 * @param string $login_token
	 * @param int    $user_id
	 * @param int    $auth_method
	 * @param bool   $has_recovery
	 * @param string $email_address
	 * @param bool        $is_send_email
	 * @param string|null $redirect_to 認証後の移動先（null はリクエストの値を使う）
	 *
	 * @return void
	 */
	private function show_two_factor_form( string $login_token, int $user_id, int $auth_method, bool $has_recovery, string $email_address, bool $is_send_email, ?string $redirect_to = null ): void {
		$message           = '';
		$error             = '';
		$remaining_seconds = 0;

		// 再送信メッセージ
		if ( array_key_exists( 'resend_2fa_email', $_REQUEST ) ) {
			if ( $is_send_email ) {
				$message = self::MESSAGE_CODE_RESENT;
			} else {
				$error = sprintf( self::MESSAGE_CODE_LIMITED, self::EMAIL_SEND_LIMIT_TIME );
			}
		}

		// エラーメッセージ
		if ( array_key_exists( 'wp-submit', $_REQUEST ) && array_key_exists( 'authenticator_code', $_REQUEST ) ) {
			if ( sanitize_text_field( $_REQUEST['authenticator_code'] ) ) {
				$error = self::MESSAGE_CODE_INVALID;
			} else {
				$error = self::MESSAGE_CODE_EMPTY;
			}
		}

		if ( $auth_method === self::USER_AUTH_METHOD_EMAIL ) {
			// メール認証の場合、送信可能になるまでの残り秒数を計算
			$able_send_time    = $this->get_email_able_send_time( $user_id );
			$remaining_seconds = max( 0, $able_send_time - time() );
		}

		// 2FA画面を表示
		login_header( '2段階認証画面' );
		$this->login_message( $message );
		$this->login_error( $error );
		$this->login_form( $login_token, $auth_method, $has_recovery, $email_address, $remaining_seconds, $redirect_to );
		login_footer();
		exit;
	}

	/**
	 * メール認証コードの再送信処理
	 *
	 * @param int    $user_id
	 * @param string $secret
	 *
	 * @return bool true: 送信成功、false: 送信失敗
	 */
	private function send_2fa_email( int $user_id, string $secret = '' ): bool {
		// 送信制限チェック（30秒間）
		$current_time   = time();
		$able_sent_time = $this->get_email_able_send_time( $user_id );

		if ( $current_time < $able_sent_time ) {
			// 30秒以内の再送信は処理しない（エラーは表示しない）
			return false;
		}

		// シークレットキーを取得
		if ( $secret === '' ) {
			$auth_info = $this->get_2fa_auth_info( $user_id );
			if ( empty( $auth_info['secret'] ) || ! is_string( $auth_info['secret'] ) ) {
				// 登録情報が無い場合は送信しない
				return false;
			}
			$secret = $auth_info['secret'];
		}
		// 新しいコードを生成して送信
		$code   = CloudSecureWP_Time_Based_One_Time_Password::create_code_for_email( $secret, self::AUTH_EMAIL_INTERVAL );
		$result = $this->send_code( $user_id, $code, self::AUTH_EMAIL_INTERVAL, 'login' );
		if ( ! $result ) {
			return false;
		}

		// 最終送信時刻を更新
		$this->update_email_able_send_time( $user_id );

		return true;
	}

	/**
	 * 最後に認証成功した time_slice を取得
	 * 未設定（初回ログイン）の場合は false を返す
	 *
	 * @param int $user_id
	 *
	 * @return int|false
	 */
	private function get_last_success_slice( int $user_id ) {
		$value = get_user_meta( $user_id, self::TWO_FACTOR_LAST_SUCCESS, true );
		if ( $value === '' || $value === false || $value === null ) {
			return false;
		}
		$int_value = absint( $value );

		if ( $int_value === 0 ) {
			return false;
		}
		return $int_value;
	}

	/**
	 * 最後に認証成功した time_slice を保存
	 *
	 * @param int $user_id
	 * @param int $time_slice
	 *
	 * @return bool 保存成功時 true、DB書き込み失敗時 false
	 */
	private function update_last_success_slice( int $user_id, int $time_slice ): bool {
		$result = update_user_meta( $user_id, self::TWO_FACTOR_LAST_SUCCESS, $time_slice );
		return $result !== false;
	}

	/**
	 * TOTP/メール OTP のリプレイ防止付き検証
	 *
	 * @param int    $user_id
	 * @param string $code
	 * @param int    $auth_method
	 *
	 * @return bool true: 検証成功、false: 検証失敗
	 */
	private function verify_totp_with_replay_protection( int $user_id, string $code, int $auth_method ): bool {
		global $wpdb;

		// シークレットキーを取得
		$auth_info = $this->get_2fa_auth_info( $user_id );
		if ( ! $auth_info || ! isset( $auth_info['secret'] ) ) {
			return false;
		}
		$secret_key = $auth_info['secret'];

		$time_step = ( $auth_method === self::USER_AUTH_METHOD_EMAIL ) ? self::AUTH_EMAIL_INTERVAL : self::AUTH_APP_INTERVAL;

		// コード認証
		$matched_slice = CloudSecureWP_Time_Based_One_Time_Password::verify_code( $secret_key, $code, $time_step );

		if ( $matched_slice === false ) {
			// 認証失敗
			return false;
		}

		// 使用済みコードの確認
		$lock_name = 'cloudsecurewp_2fa_verify' . $user_id;

		// ロックを取得
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$acquired = $wpdb->get_var(
			$wpdb->prepare( 'SELECT GET_LOCK(%s, %d)', $lock_name, self::REPLAY_LOCK_TIMEOUT )
		);

		if ( $acquired !== '1' ) {
			// ロック取得失敗：認証を失敗とみなす（リプレイ攻撃の可能性）
			return false;
		}

		try {
			$last_slice = $this->get_last_success_slice( $user_id );

			if ( $last_slice !== false && $matched_slice <= $last_slice ) {
				// 使用済みコード：認証失敗
				return false;
			}

			// 最終成功スライスを更新（失敗時はリプレイ防止が機能しないため認証失敗とする）
			if ( ! $this->update_last_success_slice( $user_id, $matched_slice ) ) {
				return false;
			}
			return true;

		} finally {
			// ロック解放
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->query(
				$wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock_name )
			);
		}
	}

	/**
	 * 2段階認証コード検証処理
	 *
	 * @param int    $user_id
	 * @param string $code
	 * @param int    $auth_method
	 *
	 * @return bool
	 */
	private function verify_2fa_code( int $user_id, string $code, int $auth_method ): bool {
		// リカバリーコードでの認証の場合（time_slice 管理対象外）
		if ( $auth_method === self::USER_AUTH_METHOD_RECOVERY ) {
			return CloudSecureWP_Recovery_Codes::verify_code( $user_id, $code );
		}

		// メール認証・アプリ認証の場合
		return $this->verify_totp_with_replay_protection( $user_id, $code, $auth_method );
	}

	// =========================================================================
	// 新ログインフロー: id・passの認証 (authenticate チェーン → wp_login)
	// =========================================================================

	/**
	 * wp_authenticate アクション:
	 * wp_signon() によるログイン処理の開始を記録する
	 *
	 * @return void
	 */
	public function mark_signon_started(): void {
		$this->in_signon = true;
	}

	/**
	 * authenticate フィルター（優先度 PHP_INT_MAX）:
	 * 2FA対象ユーザーの認証Cookie送信をブロックする
	 *
	 * @param mixed  $user
	 * @param string $username
	 * @param string $password
	 *
	 * @return mixed
	 */
	public function block_auth_cookies_for_2fa_user( $user, $username, $password ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return $user;
		}

		$auth_info = $this->get_2fa_auth_info( $user->ID );
		if ( count( $auth_info ) === 0 ) {
			$auth_info = $this->repair_migration_gaps( $user->ID );
		}
		$has_2fa_secret = count( $auth_info ) > 0 && ! empty( $auth_info['secret'] );

		$needs_code  = $this->is_2fa_required( $user ) && $has_2fa_secret;
		$needs_setup = ! $has_2fa_secret && $this->is_setup_enforced( $user );

		if ( ( $needs_code || $needs_setup ) && ( did_action( 'login_init' ) || $this->in_signon ) ) {
			add_filter( 'send_auth_cookies', '__return_false', PHP_INT_MAX );
		}
		return $user;
	}

	/**
	 * set_auth_cookie / set_logged_in_cookie フック:
	 * WordPressコアがDBに作成したセッショントークンを収集する
	 *
	 * @param string $cookie クッキー文字列
	 *
	 * @return void
	 */
	public function collect_auth_cookie_tokens( $cookie ): void {
		$parsed = wp_parse_auth_cookie( $cookie );
		if ( ! empty( $parsed['token'] ) ) {
			$this->password_auth_tokens[] = $parsed['token'];
		}
	}

	/**
	 * wp_login アクション（優先度 0）:
	 * 2FA対象ユーザーの場合、セッションを作成して2FA画面を表示し exit する
	 * wp-login.php 以外からのログインは、Cookie を発行して2FA画面へ転送する（出力開始後はログインさせずに終了）
	 *
	 * @param string  $user_login
	 * @param WP_User $user
	 *
	 * @return void
	 */
	public function maybe_show_two_factor_login( $user_login, $user ): void {
		// 2段階認証が完了している場合
		if ( $this->completing_2fa_login ) {
			return;
		}

		// 必須の権限グループで未設定の場合は、ログインさせずに、メールでの本人確認と設定へ進める
		if ( $this->is_setup_enforced( $user, true ) ) {
			$this->destroy_collected_session_tokens( $user->ID );

			if ( ! function_exists( 'login_header' ) && headers_sent() ) {
				// 出力開始後は Cookie の削除も転送もできないため、ログインさせずに終了
				exit;
			}

			wp_clear_auth_cookie();

			// ログインは成立していないので、ログイン履歴には「失敗」として記録する
			$this->write_log( self::LOGIN_STATUS_FAILED, (string) $user_login );

			$this->get_login_setup()->start( $user );
		}

		// 2段階認証が不要な場合
		if ( ! $this->is_2fa_required( $user ) ) {
			return;
		}

		// 認証情報の取得
		$auth_info = $this->get_2fa_auth_info( $user->ID );
		if ( count( $auth_info ) === 0 || empty( $auth_info['secret'] ) ) {
			return;
		}

		// WordPressコアがDBに作成したセッショントークンを破棄
		$this->destroy_collected_session_tokens( $user->ID );

		// wp-login.php 以外からのログインは、2FA画面へ転送して表示する
		$needs_redirect = ! function_exists( 'login_header' );
		if ( $needs_redirect && headers_sent() ) {
			// 出力開始後は Cookie の発行も転送もできないため、ログインさせずに終了
			exit;
		}

		wp_clear_auth_cookie();

		// リカバリーコードの有無
		$has_recovery   = true;
		$recovery_codes = $auth_info['recovery'];
		if ( ! $recovery_codes || ! is_array( $recovery_codes ) || count( $recovery_codes ) === 0 ) {
			$has_recovery = false;
		}

		// option key生成
		$session_token = bin2hex( random_bytes( 16 ) );
		$option_key    = $this->create_option_key( $session_token );

		// 保存用ログインデータ作成
		$option_data = array(
			'user_id'       => $user->ID,
			'user_login'    => sanitize_text_field( $user->user_login ),
			'ip'            => $this->get_client_ip(),
			'auth_method'   => intval( $auth_info['method'] ),
			'expires'       => time() + self::SESSION_EXPIRY,
			'created'       => time(),
			'has_recovery'  => $has_recovery,
			'email_address' => $this->mask_email( $user->ID ),
			'rememberme'    => sanitize_text_field( $_POST['rememberme'] ?? '' ),
		);

		if ( $needs_redirect ) {
			// 転送先での1回だけの表示と、認証後の移動先の引き継ぎに使う
			$option_data['pending_display'] = true;
			$option_data['redirect_to']     = $this->get_requested_redirect_to( $_REQUEST );
		}

		// データを保存
		$this->set_option_data( $option_key, $option_data );

		// メール認証の場合、コードを生成して送信
		if ( intval( $auth_info['method'] ) === self::USER_AUTH_METHOD_EMAIL ) {
			$this->send_2fa_email( $user->ID, $auth_info['secret'] );
		}

		if ( $needs_redirect ) {
			$this->redirect_to_two_factor_form( $session_token );
		}

		// 2FA画面を表示して、処理終了
		$this->show_two_factor_form(
			$session_token,
			$user->ID,
			intval( $auth_info['method'] ),
			$has_recovery,
			$option_data['email_address'],
			false
		);
	}

	/**
	 * ログイントークンを Cookie で渡し、wp-login.php の2FA画面へ転送する
	 *
	 * @param string $session_token
	 *
	 * @return void
	 */
	private function redirect_to_two_factor_form( string $session_token ): void {
		if ( headers_sent() ) {
			// 事前の確認後に出力が始まった場合の保険（保存済みのデータは期限切れの掃除で消える）
			exit;
		}

		$url  = site_url( 'wp-login.php?action=cloudsecurewp_validate_2fa', 'login' );
		$path = wp_parse_url( $url, PHP_URL_PATH );
		if ( ! is_string( $path ) || '' === $path ) {
			$path = '/';
		}

		// コアのログイン Cookie と同じ決め方に合わせる
		$secure = is_ssl() && 'https' === wp_parse_url( $url, PHP_URL_SCHEME );

		setcookie( self::PENDING_COOKIE, $session_token, time() + self::SESSION_EXPIRY, $path, COOKIE_DOMAIN, $secure, true );
		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * 転送されてきたリクエストに、2FA画面を1回だけ表示する
	 *
	 * @return void
	 */
	private function show_pending_two_factor_form(): void {
		$login_token = '';
		if ( isset( $_COOKIE[ self::PENDING_COOKIE ] ) && is_string( $_COOKIE[ self::PENDING_COOKIE ] ) ) {
			$login_token = wp_unslash( $_COOKIE[ self::PENDING_COOKIE ] );
		}

		// Cookie が無い場合はエラー・ログなしでログインページへリダイレクト
		if ( '' === $login_token ) {
			wp_safe_redirect( wp_login_url() );
			exit;
		}

		if ( 1 !== preg_match( '/\A[0-9a-f]{32}\z/', $login_token ) ) {
			$this->redirect_to_login( 'session_expired' );
		}

		// 再表示は受け付けないが、入力中の本人がコードを送れるようデータは削除しない
		$option_key  = $this->create_option_key( $login_token );
		$option_data = $this->get_option_data( $option_key );
		if ( false === $option_data || empty( $option_data['pending_display'] ) ) {
			$this->redirect_to_login( 'session_expired' );
		}

		// 表示の前に使用済みにする
		$option_data['pending_display'] = false;
		$this->set_option_data( $option_key, $option_data );

		// 移動先は保存した値だけを使う（転送先の URL のクエリは使わない）
		$redirect_to = $option_data['redirect_to'] ?? '';

		$this->show_two_factor_form(
			$login_token,
			intval( $option_data['user_id'] ),
			intval( $option_data['auth_method'] ),
			! empty( $option_data['has_recovery'] ),
			(string) $option_data['email_address'],
			false,
			is_string( $redirect_to ) ? $redirect_to : ''
		);
	}

	/**
	 * 収集したセッショントークンをDBから破棄する
	 *
	 * @param int $user_id
	 *
	 * @return void
	 */
	private function destroy_collected_session_tokens( int $user_id ): void {
		if ( empty( $this->password_auth_tokens ) ) {
			return;
		}
		$manager = WP_Session_Tokens::get_instance( $user_id );
		foreach ( $this->password_auth_tokens as $token ) {
			$manager->destroy( $token );
		}
		$this->password_auth_tokens = array();
	}

	// =========================================================================
	// 新ログインフロー: 2FAコードの認証 (login_form_cloudsecurewp_validate_2fa)
	// =========================================================================

	/**
	 * login_form_cloudsecurewp_validate_2fa アクション：
	 * 2FAコードの検証を行う専用エントリポイント
	 *
	 * @return void
	 */
	public function validate_two_factor_login(): void {
		$request_method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( $_SERVER['REQUEST_METHOD'] ) : '';

		// GETリクエストは、wp-login.php 以外からのログインで転送されてきた場合だけ2FA画面を表示
		if ( 'GET' === $request_method ) {
			$this->show_pending_two_factor_form();
		}

		// POST以外はエラー・ログなしでログインページへリダイレクト
		if ( 'POST' !== $request_method ) {
			wp_safe_redirect( wp_login_url() );
			exit;
		}

		// ログイントークンを取得
		$login_token = sanitize_text_field( $_POST['login_token'] ?? '' );

		// CSRFトークンを検証
		if ( wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ?? '' ) ), $this->get_feature_key() . '_csrf_' . $login_token ) === false ) {
			$this->redirect_to_login( 'session_expired' );
		}

		// ログイン情報を取得
		$option_key  = $this->create_option_key( $login_token );
		$option_data = $this->get_option_data( $option_key );
		if ( $option_data === false ) {
			$this->redirect_to_login( 'session_expired' );
		}

		// ユーザー存在確認
		$user = get_user_by( 'id', $option_data['user_id'] );
		if ( ! $user ) {
			$this->delete_option_data( $option_key );
			$this->redirect_to_login( 'user_not_found' );
		}

		// 認証コードの入力中に登録情報が削除された場合（管理者によるリセットなど）は、ログインからやり直す
		if ( ! $this->is_2fa_registered( (int) $user->ID ) ) {
			$this->delete_option_data( $option_key );
			$this->redirect_to_login( 'session_expired' );
		}

		// レートリミットチェック
		$limit_time = $this->two_factor_rate_limit();
		if ( $limit_time > 0 ) {
			$this->write_log( self::LOGIN_STATUS_DISABLED, $user->user_login );
			$this->delete_option_data( $option_key );
			$this->redirect_to_login( 'rate_limited' );
		}

		// 認証方法の設定
		$auth_method = intval( $option_data['auth_method'] );

		// 認証コード再送信
		if ( isset( $_POST['resend_2fa_email'] ) ) {
			// メール再送信
			$result = $this->send_2fa_email( $option_data['user_id'] );

			$this->show_two_factor_form(
				$login_token,
				$option_data['user_id'],
				$auth_method,
				$option_data['has_recovery'],
				$option_data['email_address'],
				$result
			);
		}

		// リカバリーコード入力画面への切り替え
		if ( isset( $_POST['use_recovery_code'] ) ) {
			$this->show_two_factor_form(
				$login_token,
				$option_data['user_id'],
				self::USER_AUTH_METHOD_RECOVERY,
				$option_data['has_recovery'],
				$option_data['email_address'],
				false
			);
		}

		// 認証コード入力画面への切り替え
		if ( isset( $_POST['back_to_auth_code'] ) ) {
			$this->show_two_factor_form(
				$login_token,
				$option_data['user_id'],
				$auth_method,
				$option_data['has_recovery'],
				$option_data['email_address'],
				false
			);
		}

		// リカバリーコードでの認証の場合
		$verify_method = $auth_method;
		if ( isset( $_POST['recovery_code'] ) ) {
			$verify_method = self::USER_AUTH_METHOD_RECOVERY;
		}

		// 認証コード取得
		$auth_code = sanitize_text_field( $_POST['authenticator_code'] ?? '' );

		// 2FAコード検証
		if ( $this->verify_2fa_code( $user->ID, $auth_code, $verify_method ) ) {
			// 認証成功の場合
			$this->complete_two_factor_login( $user, $option_data, $option_key );
		}

		// 認証失敗の場合
		// 失敗回数をインクリメント
		$this->increment_fail_count();

		$this->write_log( self::LOGIN_STATUS_FAILED, $option_data['user_login'] );

		// レートリミットの確認
		$limit_time = $this->two_factor_rate_limit();
		if ( $limit_time > 0 ) {
			// レートリミットが発動した場合、ログイン画面にリダイレクト
			$this->delete_option_data( $option_key );
			$this->redirect_to_login( 'rate_limited' );
		}

		// 2FA画面を再表示して、処理終了
		$this->show_two_factor_form(
			$login_token,
			$option_data['user_id'],
			$verify_method,
			$option_data['has_recovery'],
			$option_data['email_address'],
			false
		);
	}

	/**
	 * 2FA認証成功後のログイン完了処理
	 *
	 * @param WP_User $user
	 * @param array   $option_data
	 * @param string  $option_key
	 *
	 * @return void
	 */
	private function complete_two_factor_login( WP_User $user, array $option_data, string $option_key ): void {
		// 失敗回数をリセット
		$this->reset_fail_count();
		// セッションデータを削除
		$this->delete_option_data( $option_key );
		// メール認証の送信可能時刻をリセット
		$this->delete_email_able_send_time( $user->ID );

		// ログインCookieを発行
		$remember = ( isset( $option_data['rememberme'] ) && 'forever' === $option_data['rememberme'] );
		wp_set_auth_cookie( $user->ID, $remember );

		// 再帰防止フラグ
		$this->completing_2fa_login = true;

		// wp_login を明示発火（ログイン履歴 / ログイン通知 / 管理画面制限更新が実行される）
		do_action( 'wp_login', $user->user_login, $user );

		// リダイレクトURLの検証とリダイレクト
		$requested_redirect_to = $this->get_requested_redirect_to( $_POST );
		$redirect_to           = '' === $requested_redirect_to ? admin_url() : wp_validate_redirect( $requested_redirect_to, admin_url() );
		$redirect_to           = apply_filters( 'login_redirect', $redirect_to, $requested_redirect_to, $user );
		if ( ! is_string( $redirect_to ) || '' === $redirect_to ) {
			// 遷移先が無いまま exit すると白画面になるため管理画面へ
			$redirect_to = admin_url();
		}
		wp_safe_redirect( $redirect_to );
		exit;
	}

	/**
	 * リクエストの redirect_to を文字列として取得する
	 *
	 * @param array $source $_REQUEST または $_POST
	 * @return string
	 */
	private function get_requested_redirect_to( array $source ): string {
		if ( ! isset( $source['redirect_to'] ) || ! is_string( $source['redirect_to'] ) ) {
			return '';
		}

		return wp_unslash( $source['redirect_to'] );
	}

	/**
	 * ログインページにリダイレクト（エラーメッセージ付き）
	 *
	 * @param string $error_code エラーコード
	 *
	 * @return never
	 */
	private function redirect_to_login( string $error_code ): void {
		$url = add_query_arg( 'cloudsecurewp_2fa_error', $error_code, wp_login_url() );
		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * wp_login_errors フィルター:
	 * リダイレクト時のクエリパラメータに応じてエラーメッセージを表示
	 *
	 * @param WP_Error $errors
	 *
	 * @return WP_Error
	 */
	public function filter_login_errors( WP_Error $errors ): WP_Error {
		if ( ! isset( $_GET['cloudsecurewp_2fa_error'] ) ) {
			return $errors;
		}

		$error_code = sanitize_text_field( $_GET['cloudsecurewp_2fa_error'] );
		switch ( $error_code ) {
			case 'session_expired':
				$errors->add( 'cloudsecurewp_2fa_session_expired', 'セッションの有効期限が切れました。再度ログインしてください。' );
				break;
			case 'user_not_found':
				$errors->add( 'cloudsecurewp_2fa_user_not_found', 'ユーザー情報が見つかりません。再度ログインしてください。' );
				break;
			case 'rate_limited':
				$limit_time = $this->two_factor_rate_limit();
				if ( $limit_time > 0 ) {
					$errors->add( 'cloudsecurewp_2fa_rate_limited', "失敗回数が上限に達したため、{$limit_time}分間ログインできません。しばらく待ってから再度お試しください。" );
				}
				break;
			case 'setup_expired':
				// 必須で未設定のユーザーの、設定用リンク・通行証の期限切れ
				$this->get_login_setup();
				$this->setup_expired_shown = true;
				$errors->add( 'cloudsecurewp_2fa_setup_expired', CloudSecureWP_Two_Factor_Authentication_Login_Setup::MESSAGE_EXPIRED );
				break;
			default:
				break;
		}

		// ページ表示後にURLからクエリパラメータを削除（リロード時に再表示されないようにする）
		add_action(
			'login_footer',
			function() {
				?>
				<script>
				if ( window.history && window.history.replaceState ) {
					var url = new URL( window.location.href );
					url.searchParams.delete( 'cloudsecurewp_2fa_error' );
					window.history.replaceState( {}, '', url.toString() );
				}
				</script>
				<?php
			}
		);

		return $errors;
	}

	/**
	 * login_errors フィルター（優先度11）:
	 * 設定用リンクの期限切れの案内は、ログインエラーメッセージ統一（優先度10）の対象外にして表示する
	 *
	 * @param string $error
	 *
	 * @return string
	 */
	public function restore_setup_expired_message( $error ) {
		if ( ! $this->setup_expired_shown ) {
			return $error;
		}

		return $this->wrap_login_notice( esc_html( CloudSecureWP_Two_Factor_Authentication_Login_Setup::MESSAGE_EXPIRED ) );
	}

	/**
	 * 認証フック: 2段階認証ログイン無効チェック
	 *
	 * @param mixed  $user
	 * @param string $username
	 * @param string $password
	 *
	 * @return mixed
	 */
	public function two_factor_disable_login_check( $user, $username, $password ) {
		// GETリクエストはレートリミットチェックを行わない
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== strtoupper( $_SERVER['REQUEST_METHOD'] ) ) {
			return $user;
		}

		// レートリミットの無効時間を取得
		$limit_time = $this->two_factor_rate_limit();
		if ( $limit_time > 0 ) {
			// ログインログに記録
			$this->write_log( self::LOGIN_STATUS_DISABLED, is_string( $username ) ? sanitize_text_field( $username ) : '' );

			return new WP_Error( 'empty_username', "失敗回数が上限に達したため、{$limit_time}分間ログインできません。しばらく待ってから再度お試しください。" );
		}
		return $user;
	}


	/**
	 * 2FAセッションデータを取得
	 *
	 * @param int $last_option_id
	 * @param int $limit
	 *
	 * @return array
	 */
	private function fetch_2fa_sessions( int $last_option_id, int $limit ): array {
		global $wpdb;

		// セッションキーの接頭辞でLIKE検索
		$like = $wpdb->esc_like( self::OPTION_PREFIX ) . '%';

		// SQL実行（LIKE検索を行うため、意図的に直接クエリを実行する）
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$options = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT
					option_id,
					option_name,
					option_value
				FROM
					{$wpdb->options} 
				WHERE TRUE
					AND option_name LIKE %s
					AND %d < option_id
				ORDER BY
					option_id ASC
				LIMIT
					%d",
				$like,
				$last_option_id,
				$limit
			)
		);

		return $options ?? array();
	}

	/**
	 * 期限切れセッションデータを収集
	 *
	 * @param array $options
	 *
	 * @return array ['log_data' => array, 'delete_option_names' => array]
	 */
	private function collect_expired_session_data( array $options ): array {
		// ログ登録用データリスト初期化
		$log_data = array();
		// 削除対象のoption_nameリスト
		$delete_option_names = array();

		foreach ( $options as $option ) {
			// シリアライズ形式でない場合はスキップ
			if ( ! is_serialized( $option->option_value ) ) {
				continue;
			}

			// option_valueを連想配列に変換
			$data = unserialize( $option->option_value, array( 'allowed_classes' => false ) );

			// 配列でない場合はスキップ
			if ( ! is_array( $data ) ) {
				continue;
			}

			// 有効期限が切れている場合
			if ( isset( $data['expires'] ) && $data['expires'] <= time() ) {

				// ログ登録用データを収集
				$log_data[] = array(
					'name'     => $data['user_login'] ?? '',
					'ip'       => $data['ip'] ?? $this->get_client_ip(),
					'status'   => self::LOGIN_STATUS_FAILED,
					'method'   => self::METHOD_PAGE,
					'login_at' => wp_date( 'Y-m-d H:i:s', $data['created'] ), // WPのタイムゾーンに変更して登録
				);

				// 削除対象のoption_nameを収集
				$delete_option_names[] = $option->option_name;
			}
		}

		return array(
			'log_data'            => $log_data,
			'delete_option_names' => $delete_option_names,
		);
	}

	/**
	 * ログイン失敗ログを一括登録
	 * (呼び出し元でトランザクションを管理すること)
	 *
	 * @param array $log_data
	 *
	 * @return void
	 * @throws Exception SQLエラー発生時.
	 */
	private function insert_login_failed_logs( array $log_data ): void {
		if ( empty( $log_data ) ) {
			return;
		}

		global $wpdb;

		// プレースホルダーと値の準備
		$values       = array();
		$placeholders = array();

		// 収集したログデータを一括登録用に変換
		foreach ( $log_data as $log ) {
			$values[]       = $log['name'];
			$values[]       = $log['ip'];
			$values[]       = $log['status'];
			$values[]       = $log['method'];
			$values[]       = $log['login_at'];
			$placeholders[] = '(%s, %s, %d, %d, %s)';
		}

		// SQL実行（一括登録を行うため、意図的に直接クエリを実行する）
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$result = $wpdb->query(
			$wpdb->prepare(
				"INSERT INTO `{$wpdb->prefix}cloudsecurewp_login_log` 
				(`name`, `ip`, `status`, `method`, `login_at`) 
				VALUES " . implode( ', ', $placeholders ),
				$values
			)
		);

		// SQLエラーチェック
		if ( $result === false || ! empty( $wpdb->last_error ) ) {
			throw new Exception( 'Failed to insert login logs.' );
		}
	}

	/**
	 * 指定されたオプションを一括削除
	 * (呼び出し元でトランザクションを管理すること)
	 *
	 * @param array $option_names
	 *
	 * @return void
	 * @throws Exception SQLエラー発生時.
	 */
	private function delete_options( array $option_names ): void {
		if ( empty( $option_names ) ) {
			return;
		}

		global $wpdb;

		// プレースホルダー作成
		$placeholders = implode( ', ', array_fill( 0, count( $option_names ), '%s' ) );

		// SQL実行（一括削除を行うため、意図的に直接クエリを実行する）
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$result = $wpdb->query(
			$wpdb->prepare(
				"DELETE FROM
					{$wpdb->options}
				WHERE
					option_name IN ($placeholders)",
				$option_names
			)
		);

		// SQLエラーチェック
		if ( $result === false || ! empty( $wpdb->last_error ) ) {
			throw new Exception( 'Failed to delete options.' );
		}
	}

	/**
	 * 期限切れログイン情報セッションのクリーンアップ処理本体
	 *
	 * @return void
	 */
	private function process_cleanup_expired_sessions(): void {
		global $wpdb;

		$last_option_id = 0;

		while ( true ) {
			try {
				// 2FAセッションデータを取得
				$options = $this->fetch_2fa_sessions( $last_option_id, self::CLEANUP_BATCH_SIZE );

				// 取得するレコードがなくなったら終了
				if ( empty( $options ) ) {
					break;
				}

				// 最後に取得したoption_idを更新
				$last_option_id = end( $options )->option_id;

				// 期限切れセッションデータを収集
				$result              = $this->collect_expired_session_data( $options );
				$log_data            = $result['log_data'];
				$delete_option_names = $result['delete_option_names'];

				if ( empty( $delete_option_names ) && empty( $log_data ) ) {
					continue;
				}

				// トランザクション開始
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$wpdb->query( 'START TRANSACTION' );

				// ログデータを一括登録
				$this->insert_login_failed_logs( $log_data );

				// オプションを一括削除
				$this->delete_options( $delete_option_names );

				// トランザクションコミット
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$wpdb->query( 'COMMIT' );

			} catch ( Exception $e ) {
				// エラー発生時はロールバック
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$wpdb->query( 'ROLLBACK' );
				break;
			}
		}
	}

	/**
	 * 期限切れの2FAセッションをクリーンアップ
	 *
	 * @return void
	 */
	public function cleanup_expired_sessions(): void {
		global $wpdb;

		// ロック名
		$lock_name = 'cloudsecurewp_2fa_cleanup_lock';
		// クリーンアップ処理の完了を待つ最大秒数
		$timeout = self::CLEANUP_TIMEOUT;

		// ロックを取得
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$get_lock = $wpdb->get_var(
			$wpdb->prepare( 'SELECT GET_LOCK(%s, 0)', $lock_name )
		);

		if ( $get_lock === '1' ) {
			// ロック取得成功（クリーンアップ実行者）

			try {
				// クリーンアップ処理実行
				$this->process_cleanup_expired_sessions();
				// ログイン画面の中の設定で、期限が切れた一時データも削除する
				$this->get_login_setup()->cleanup_expired_requests();
			} catch ( Exception $e ) {
				// クリーンアップ処理実行で失敗しても内部でロールバックするため、ここでは何もしない
			} finally {
				// ロック解放
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$wpdb->query(
					$wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock_name )
				);
			}
		} else {
			// ロック取得失敗（待機者）

			// リーダーのクリーンアップ完了を待機
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$acquired_signal = $wpdb->get_var(
				$wpdb->prepare( 'SELECT GET_LOCK(%s, %d)', $lock_name, $timeout )
			);

			if ( $acquired_signal === '1' ) {
				// ロック取得成功（クリーンアップ処理終了）
				// 即座にロック解放（待機完了の合図として使うだけ）
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$wpdb->query(
					$wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock_name )
				);
			}
		}
	}

	/**
	 * ユーザの2faログイン情報取得
	 *
	 * @param string $ip
	 *
	 * @return array $login_info
	 */
	private function get_2fa_login_info( string $ip ): array {
		global $wpdb;

		$table_name = $wpdb->prefix . self::LOGIN_TABLE_NAME;
		$sql        = "SELECT * FROM {$table_name} WHERE ip = %s";

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$row = $wpdb->get_row( $wpdb->prepare( $sql, $ip ), ARRAY_A );

		return $row ?? array();
	}

	/**
	 * ユーザの2fa認証情報取得
	 *
	 * @param int $user_id
	 *
	 * @return array $auth_info
	 */
	public function get_2fa_auth_info( int $user_id ): array {
		global $wpdb;

		$table_name = $wpdb->prefix . self::AUTH_TABLE_NAME;
		$sql        = "SELECT * FROM {$table_name} WHERE user_id = %d";

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$row = $wpdb->get_row( $wpdb->prepare( $sql, $user_id ), ARRAY_A );

		if ( ! empty( $row ) && isset( $row['recovery'] ) && is_string( $row['recovery'] ) ) {
			// JSON形式を優先でデコード（新形式）
			$decoded = json_decode( $row['recovery'], true );
			if ( is_array( $decoded ) ) {
				$row['recovery'] = $decoded;
			} elseif ( is_serialized( $row['recovery'] ) ) {
				// フォールバック：serialize形式をデコード（旧形式）
				$unserialized    = unserialize( $row['recovery'], array( 'allowed_classes' => false ) );
				$row['recovery'] = is_array( $unserialized ) ? $unserialized : null;
			} else {
				// JSON でも serialize でもない場合は null を設定
				$row['recovery'] = null;
			}
		}

		return $row ?? array();
	}

	/**
	 * リカバリーコードの登録状況取得
	 *
	 * @param int $user_id
	 *
	 * @return bool true:登録済み、false:未登録
	 */
	public function has_recovery_codes( int $user_id ): bool {
		$auth_info = $this->get_2fa_auth_info( $user_id );

		if ( empty( $auth_info ) || is_null( $auth_info['recovery'] ) ) {
			return false;
		}

		return true;
	}

	/**
	 * ユーザの2fa認証方法設定
	 *
	 * @param int    $user_id
	 * @param int    $method
	 * @param string $secret
	 *
	 * @return void
	 */
	public function setting_2fa_auth_info( int $user_id, int $method, string $secret ): void {
		global $wpdb;

		// 認証情報取得
		$auth_info = $this->get_2fa_auth_info( $user_id );

		// トランザクション開始
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->query( 'START TRANSACTION' );

		try {
			if ( ! empty( $auth_info ) ) {
				// 既に登録されている場合は更新
				$this->update_2fa_auth_method( $user_id, $method, $secret );
			} else {
				// 登録されていない場合は新規登録
				$this->insert_2fa_auth_method( $user_id, $method, $secret );
			}

			// リプレイ防止マーカーをリセット
			delete_user_meta( $user_id, self::TWO_FACTOR_LAST_SUCCESS );
			if ( ! empty( $wpdb->last_error ) ) {
				throw new Exception( 'Failed to reset last success slice.' );
			}

			// トランザクションコミット
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->query( 'COMMIT' );

		} catch ( Exception $e ) {
			// エラー発生時はロールバック
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->query( 'ROLLBACK' );
			throw $e;
		}
	}

	/**
	 * ユーザの2fa認証方法更新
	 *
	 * @param int    $user_id
	 * @param int    $method
	 * @param string $secret
	 *
	 * @return void
	 * @throws Exception SQLエラー発生時.
	 */
	private function update_2fa_auth_method( int $user_id, int $method, string $secret ): void {
		global $wpdb;

		// 認証情報を更新
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$result = $wpdb->update(
			$wpdb->prefix . 'cloudsecurewp_2fa_auth',
			array(
				'method' => $method,
				'secret' => $secret,
			),
			array( 'user_id' => $user_id )
		);

		// SQLエラーチェック
		if ( $result === false || ! empty( $wpdb->last_error ) ) {
			throw new Exception( 'Failed to update 2fa auth method.' );
		}
	}

	/**
	 * ユーザの2fa認証方法登録
	 *
	 * @param int    $user_id
	 * @param int    $method
	 * @param string $secret
	 *
	 * @return void
	 * @throws Exception SQLエラー発生時.
	 */
	private function insert_2fa_auth_method( int $user_id, int $method, string $secret ): void {
		global $wpdb;

		// 認証情報を新規登録
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$result = $wpdb->insert(
			$wpdb->prefix . 'cloudsecurewp_2fa_auth',
			array(
				'user_id'  => $user_id,
				'secret'   => $secret,
				'recovery' => null,
				'method'   => $method,
			)
		);

		if ( $result === false || ! empty( $wpdb->last_error ) ) {
			throw new Exception( 'Failed to insert 2fa auth method.' );
		}
	}

	/**
	 * ログイン失敗回数インクリメント処理
	 *
	 * @return void
	 * @throws Exception SQLエラー発生時.
	 */
	private function increment_fail_count(): void {
		global $wpdb;

		// テーブル名取得
		$table_name = $wpdb->prefix . self::LOGIN_TABLE_NAME;

		// 登録データ作成
		$ip           = $this->get_client_ip();
		$now_datetime = current_time( 'mysql' );
		$data         = array(
			'ip'           => $ip,
			'status'       => self::LOGIN_STATUS_FAILED,
			'failed_count' => 1,
			'login_at'     => $now_datetime,
		);

		$row = $this->get_2fa_login_info( $ip );

		if ( empty( $row ) ) {
			// レコードが存在していない場合は新規登録
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->insert( $table_name, $data );
		} else {
			// レコードが存在している場合はカウントアップ
			$data['failed_count'] = (int) $row['failed_count'] + 1;

			// 3回失敗ごとにステータスを無効化に更新
			if ( $data['failed_count'] % 3 === 0 ) {
				$data['status'] = self::LOGIN_STATUS_DISABLED;
			}

			// 失敗回数とステータスを更新
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->update( $table_name, $data, array( 'ip' => $ip ) );
		}
	}

	/**
	 * ログインログ記録処理（失敗時）
	 *
	 * @param int $status ログインステータス
	 *
	 * @return void
	 */
	private function write_log( int $status, string $name ): void {
		global $wpdb;

		// ログインログに記録
		$ip     = $this->get_client_ip();
		$method = $this->login_log->is_xmlrpc() ? self::METHOD_XMLRPC : self::METHOD_PAGE;
		$this->login_log->write_log( $name, $ip, $status, $method );
	}

	/**
	 * ログイン失敗回数リセット処理
	 *
	 * @return void
	 */
	private function reset_fail_count(): void {
		global $wpdb;

		// テーブル名取得
		$table_name = $wpdb->prefix . self::LOGIN_TABLE_NAME;

		// 登録データ作成
		$ip           = $this->get_client_ip();
		$now_datetime = current_time( 'mysql' );
		$data         = array(
			'ip'           => $ip,
			'status'       => self::LOGIN_STATUS_SUCCESS,
			'failed_count' => 0,
			'login_at'     => $now_datetime,
		);

		$row = $this->get_2fa_login_info( $ip );

		if ( empty( $row ) ) {
			// レコードが存在していない場合は新規登録
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->insert( $table_name, $data );
		} else {
			if ( $row['status'] === self::LOGIN_STATUS_SUCCESS ) {
				// 既に成功状態の場合は何もしない
				return;
			}
			// 失敗回数とステータスを更新
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->update( $table_name, $data, array( 'ip' => $ip ) );

		}
	}

	/**
	 * レートリミットの無効時間を取得
	 * 無効ではない場合は0を返す
	 *
	 * @return int レートリミットの残り時間（分）
	 */
	private function two_factor_rate_limit(): int {
		// 現在のクライアントIPアドレスでレコードを取得
		$ip  = $this->get_client_ip();
		$row = $this->get_2fa_login_info( $ip );

		if ( ! empty( $row ) && (int) $row['status'] === self::LOGIN_STATUS_DISABLED ) {
			// 無効時間チェック
			$limit_time = self::LATE_LIMIT_TIME_LIST[ (int) $row['failed_count'] ] ?? self::LATE_LIMIT_TIME_MAX;
			$now_time   = strtotime( current_time( 'mysql' ) );
			$block_time = strtotime( $row['login_at'] ) + $limit_time;

			if ( $now_time < $block_time ) {
				return (int) ceil( ( $block_time - $now_time ) / 60 );
			}
		}

		return 0;
	}

	/**
	 * メール最終送信時刻更新処理
	 *
	 * @param int $user_id
	 *
	 * @return void
	 */
	private function update_email_able_send_time( int $user_id ): void {
		// 送信可能時刻を更新
		$able_send_time = time() + self::EMAIL_SEND_LIMIT_TIME;
		update_user_meta( $user_id, self::TWO_FACTOR_EMAIL_SEND, $able_send_time );
	}

	/**
	 * メール最終送信時刻リセット処理
	 *
	 * @param int $user_id
	 *
	 * @return void
	 */
	private function delete_email_able_send_time( int $user_id ): void {
		// 送信可能時刻をリセット
		update_user_meta( $user_id, self::TWO_FACTOR_EMAIL_SEND, 0 );
	}

	/**
	 * メール最終送信時刻取得処理
	 *
	 * @param int $user_id
	 *
	 * @return int 最終送信時刻（unixタイムスタンプ）
	 */
	private function get_email_able_send_time( int $user_id ): int {
		// 最終送信時刻を取得
		$last_send = get_user_meta( $user_id, self::TWO_FACTOR_EMAIL_SEND, true );

		if ( ! $last_send ) {
			return 0;
		}

		return (int) $last_send;
	}

	/**
	 * wp_usermetaから2fa関連データを取得
	 *
	 * @param int $last_umeta_id
	 * @param int $batch_size
	 *
	 * @return array
	 */
	private function fetch_user_metas( int $last_umeta_id, int $batch_size ): array {
		global $wpdb;

		$secret_key = $wpdb->get_blog_prefix() . 'cloudsecurewp_two_factor_authentication_secret';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$user_metas = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT umeta_id, user_id, meta_value 
				FROM {$wpdb->usermeta} 
				WHERE meta_key = %s 
					AND umeta_id > %d
				ORDER BY umeta_id ASC 
				LIMIT %d",
				$secret_key,
				$last_umeta_id,
				$batch_size
			),
			ARRAY_A
		);

		return $user_metas ?? array();
	}

	/**
	 * authテーブルに既に存在するuser_idを事前確認し、usermetaを「既存」「新規」に分類して返す
	 *
	 * @param array $user_metas
	 *
	 * @return array ['existing_umeta_ids' => array, 'new_user_metas' => array]
	 */
	private function split_user_metas_by_auth_existence( array $user_metas ): array {
		global $wpdb;

		$all_user_ids     = array_column( $user_metas, 'user_id' );
		$placeholders_pre = implode( ', ', array_fill( 0, count( $all_user_ids ), '%d' ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$existing_user_ids = $wpdb->get_col(
			$wpdb->prepare(
				"SELECT user_id FROM {$wpdb->prefix}" . self::AUTH_TABLE_NAME . " WHERE user_id IN ($placeholders_pre)",
				$all_user_ids
			)
		);
		$existing_user_ids = array_map( 'intval', $existing_user_ids );

		$existing_umeta_ids = array();
		$new_user_metas     = array();

		foreach ( $user_metas as $user_meta ) {
			if ( in_array( (int) $user_meta['user_id'], $existing_user_ids, true ) ) {
				$existing_umeta_ids[] = (int) $user_meta['umeta_id'];
			} else {
				$new_user_metas[] = $user_meta;
			}
		}

		return array(
			'existing_umeta_ids' => $existing_umeta_ids,
			'new_user_metas'     => $new_user_metas,
		);
	}

	/**
	 * usermeta データをバルクインサート用データに変換
	 *
	 * @param array $user_metas
	 *
	 * @return array ['insert_data' => array, 'umeta_ids_map' => array]
	 */
	private function convert_user_metas_to_insert_data( array $user_metas ): array {
		$insert_data   = array();
		$umeta_ids_map = array();

		foreach ( $user_metas as $user_meta ) {
			$user_id    = (int) $user_meta['user_id'];
			$umeta_id   = (int) $user_meta['umeta_id'];
			$meta_value = $user_meta['meta_value'];

			// Base32デコードしてバイナリに変換
			$binary_secret = CloudSecureWP_Time_Based_One_Time_Password::base32_decode( $meta_value );

			// デコード失敗または空の場合はスキップ
			if ( ! $binary_secret ) {
				continue;
			}

			// バイナリデータを16進数に変換
			$hex_secret = bin2hex( $binary_secret );

			// データを蓄積
			$insert_data[] = array(
				'user_id'  => $user_id,
				'secret'   => $hex_secret,
				'recovery' => null,
				'method'   => self::USER_AUTH_METHOD_APP,
			);

			// umeta_idとuser_idのマッピングを保存
			$umeta_ids_map[ $user_id ] = $umeta_id;
		}

		return array(
			'insert_data'   => $insert_data,
			'umeta_ids_map' => $umeta_ids_map,
		);
	}

	/**
	 * 2fa認証データのバルクインサート
	 * (呼び出し元でトランザクションを管理すること)
	 *
	 * @param array $data_list
	 *
	 * @return array 失敗したuser_idのリスト
	 * @throws Exception SQLエラー発生時.
	 */
	private function bulk_insert_2fa_auth( array $data_list ): array {
		if ( empty( $data_list ) ) {
			return array();
		}

		global $wpdb;

		$table_name = $wpdb->prefix . self::AUTH_TABLE_NAME;

		// 挿入を試みるuser_idのリスト
		$target_user_ids = array_column( $data_list, 'user_id' );

		// プレースホルダーと値の準備
		$values       = array();
		$placeholders = array();

		foreach ( $data_list as $data ) {
			$values[]       = $data['user_id'];
			$values[]       = $data['secret'];
			$values[]       = $data['method'];
			$placeholders[] = '(%d, %s, null, %d)';
		}

		// SQL実行（INSERT IGNOREで重複などのエラーを無視）
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$result = $wpdb->query(
			$wpdb->prepare(
				"INSERT IGNORE INTO {$table_name} 
				(`user_id`, `secret`, `recovery`, `method`) 
				VALUES " . implode( ', ', $placeholders ),
				$values
			)
		);

		// SQLエラーチェック（INSERT IGNOREは重複エラーを返さないが、その他のエラーはチェック）
		if ( $result === false || ! empty( $wpdb->last_error ) ) {
			throw new Exception( 'Failed to bulk insert 2fa auth data.' );
		}

		// 失敗したuser_id（挿入されなかったID）を特定
		// INSERT IGNOREは重複時に0行を挿入するため、
		// 挿入されなかった数 = 試行数 - 実際に挿入された行数
		$failed_count = count( $target_user_ids ) - $result;

		// 失敗したIDを特定したい場合は、挿入後に存在確認が必要
		if ( $failed_count > 0 ) {
			// 挿入後に実際に存在するuser_idを確認
			$placeholders_check = implode( ', ', array_fill( 0, count( $target_user_ids ), '%d' ) );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$inserted_user_ids = $wpdb->get_col(
				$wpdb->prepare(
					"SELECT user_id FROM {$table_name} WHERE user_id IN ($placeholders_check)",
					$target_user_ids
				)
			);

			// 失敗したuser_idを特定
			$failed_user_ids = array_diff( $target_user_ids, $inserted_user_ids );
			return array_values( $failed_user_ids );
		}

		return array();
	}

	/**
	 * wp_usermetaから指定されたレコードを削除
	 * (呼び出し元でトランザクションを管理すること)
	 *
	 * @param array $umeta_ids
	 *
	 * @return void
	 * @throws Exception SQLエラー発生時.
	 */
	private function delete_user_metas( array $umeta_ids ): void {
		if ( empty( $umeta_ids ) ) {
			return;
		}

		global $wpdb;

		$delete_placeholders = implode( ', ', array_fill( 0, count( $umeta_ids ), '%d' ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$result = $wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->usermeta} WHERE umeta_id IN ($delete_placeholders)",
				$umeta_ids
			)
		);

		// 削除エラーチェック
		if ( $result === false || ! empty( $wpdb->last_error ) ) {
			throw new Exception( 'Failed to delete usermeta.' );
		}
	}

	/**
	 * 2fa既存ユーザーデータの移行処理
	 *
	 * @return void
	 */
	public function migrate_2fa_user_data(): void {
		global $wpdb;

		$batch_size    = self::CLEANUP_BATCH_SIZE;
		$last_umeta_id = 0;

		while ( true ) {
			try {
				// wp_usermetaからシークレットキーをバッチサイズごとに取得
				$user_metas = $this->fetch_user_metas( $last_umeta_id, $batch_size );

				// 取得するレコードがなくなったら終了
				if ( empty( $user_metas ) ) {
					break;
				}

				// 最後に取得したumeta_idを更新
				$last_umeta_id = end( $user_metas )['umeta_id'];

				// authテーブルに既存のuser_idを確認し、既存/新規に分類
				$split_result       = $this->split_user_metas_by_auth_existence( $user_metas );
				$existing_umeta_ids = $split_result['existing_umeta_ids'];
				$new_user_metas     = $split_result['new_user_metas'];

				// 新規ユーザーのみバルクインサート用データに変換
				$conversion_result = $this->convert_user_metas_to_insert_data( $new_user_metas );
				$insert_data       = $conversion_result['insert_data'];
				$umeta_ids_map     = $conversion_result['umeta_ids_map'];

				// トランザクション開始
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$wpdb->query( 'START TRANSACTION' );

				// 新規ユーザーのみINSERT
				$failed_user_ids = array();
				if ( ! empty( $insert_data ) ) {
					$failed_user_ids = $this->bulk_insert_2fa_auth( $insert_data );
				}

				// INSERT成功したuser_idのumeta_idを取得
				$target_user_ids      = array_column( $insert_data, 'user_id' );
				$successful_user_ids  = array_diff( $target_user_ids, $failed_user_ids );
				$successful_umeta_ids = array();
				foreach ( $successful_user_ids as $user_id ) {
					if ( isset( $umeta_ids_map[ $user_id ] ) ) {
						$successful_umeta_ids[] = $umeta_ids_map[ $user_id ];
					}
				}

				// 既存ユーザー + INSERT成功ユーザーのusermetaを削除
				$delete_umeta_ids = array_merge( $existing_umeta_ids, $successful_umeta_ids );
				$this->delete_user_metas( $delete_umeta_ids );

				// トランザクションコミット
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$wpdb->query( 'COMMIT' );

			} catch ( Exception $e ) {
				// エラー発生時はロールバック
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$wpdb->query( 'ROLLBACK' );
				break;
			}
		}
	}

	/**
	 * リカバリーコードをserialize形式からJSON形式に一括変換
	 *
	 * @return void
	 */
	public function migrate_recovery_codes_to_json(): void {
		global $wpdb;

		$last_user_id = 0;

		while ( true ) {
			try {
				// serialize形式のリカバリーコードをバッチ取得
				$rows = $this->fetch_serialized_recovery_codes( $last_user_id, self::CLEANUP_BATCH_SIZE );

				// 取得するレコードがなくなったら終了
				if ( empty( $rows ) ) {
					break;
				}

				// 最後に取得したuser_idを更新
				$last_user_id = end( $rows )->user_id;

				// トランザクション開始
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$wpdb->query( 'START TRANSACTION' );

				// バッチ単位で変換
				$this->convert_recovery_codes_batch( $rows );

				// トランザクションコミット
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$wpdb->query( 'COMMIT' );

			} catch ( Exception $e ) {
				// エラー発生時はロールバック
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$wpdb->query( 'ROLLBACK' );
				break;
			}
		}
	}

	/**
	 * serialize形式のリカバリーコードを持つレコードをバッチ取得
	 *
	 * @param int $last_user_id
	 * @param int $limit
	 *
	 * @return array
	 */
	private function fetch_serialized_recovery_codes( int $last_user_id, int $limit ): array {
		global $wpdb;

		$table_name = $wpdb->prefix . self::AUTH_TABLE_NAME;

		// JSON配列は '[' で始まるため、それ以外（serialize形式は 'a:' で始まる）を抽出
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT user_id, recovery FROM {$table_name} WHERE recovery IS NOT NULL AND recovery NOT LIKE %s AND user_id > %d ORDER BY user_id ASC LIMIT %d",
				$wpdb->esc_like( '[' ) . '%',
				$last_user_id,
				$limit
			)
		);

		return $rows ?? array();
	}

	/**
	 * リカバリーコードをserialize形式からJSON形式に変換して更新
	 *
	 * @param array $rows
	 *
	 * @return void
	 * @throws Exception 変換エラー発生時.
	 */
	private function convert_recovery_codes_batch( array $rows ): void {
		global $wpdb;

		$table_name = $wpdb->prefix . self::AUTH_TABLE_NAME;

		$case_parts = array();
		$values     = array();
		$user_ids   = array();

		foreach ( $rows as $row ) {
			if ( ! is_serialized( $row->recovery ) ) {
				continue;
			}
			$codes = unserialize( $row->recovery, array( 'allowed_classes' => false ) );

			if ( ! is_array( $codes ) ) {
				continue;
			}

			$json_codes = wp_json_encode( array_values( $codes ) );
			if ( $json_codes === false ) {
				continue;
			}
			$case_parts[] = 'WHEN %d THEN %s';
			$values[]     = $row->user_id;
			$values[]     = $json_codes;
			$user_ids[]   = $row->user_id;
		}

		if ( empty( $user_ids ) ) {
			return;
		}

		$case_sql        = implode( ' ', $case_parts );
		$id_placeholders = implode( ', ', array_fill( 0, count( $user_ids ), '%d' ) );
		$values          = array_merge( $values, $user_ids );

		// SQL実行（バルクアップデートを行うため、意図的に直接クエリを実行する）
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$result = $wpdb->query(
			$wpdb->prepare(
				"UPDATE {$table_name} SET recovery = CASE user_id {$case_sql} END WHERE user_id IN ({$id_placeholders})",
				$values
			)
		);

		if ( $result === false || ! empty( $wpdb->last_error ) ) {
			throw new Exception( 'Failed to bulk update recovery codes: ' . $wpdb->last_error );
		}
	}

	/**
	 * 2faログインテーブル作成
	 *
	 * @return void
	 */
	private function create_login_table(): void {
		global $wpdb;
		$table_name = $wpdb->prefix . self::LOGIN_TABLE_NAME;
		$table      = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table_name ) ) );

		if ( is_null( $table ) ) {
			$charset_collate = $wpdb->get_charset_collate();

			$sql = "CREATE TABLE {$table_name} ( 
				ip varchar( 39 ) NOT NULL DEFAULT '', 
				status int NOT NULL DEFAULT 0, 
				failed_count int NOT NULL DEFAULT 0, 
				login_at datetime NOT NULL, 
				PRIMARY KEY  (ip) 
				) {$charset_collate}";

			require_once ABSPATH . 'wp-admin/includes/upgrade.php';
			dbDelta( $sql );
		}
	}

	/**
	 * 2fa認証テーブル作成
	 *
	 * @return void
	 */
	private function create_auth_table(): void {
		global $wpdb;
		$table_name = $wpdb->prefix . self::AUTH_TABLE_NAME;
		$table      = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table_name ) ) );

		if ( is_null( $table ) ) {
			$charset_collate = $wpdb->get_charset_collate();

			$sql = "CREATE TABLE {$table_name} (
				user_id bigint(20) UNSIGNED NOT NULL,
				secret varchar(255) NOT NULL,
				recovery longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL,
				method int(11) UNSIGNED NOT NULL DEFAULT 1,
				PRIMARY KEY  (user_id)
				) {$charset_collate}";

			require_once ABSPATH . 'wp-admin/includes/upgrade.php';
			dbDelta( $sql );
		}
	}

	/**
	 * 2段階認証のテーブル作成とデータ移行を一括実行
	 *
	 * @return void
	 */
	public function setup_2fa_tables(): void {
		$this->create_login_table();
		$this->create_auth_table();
		$this->migrate_2fa_user_data();
	}

	/**
	 * データ移行漏れ修復処理
	 *
	 * @param int $user_id
	 *
	 * @return array
	 * @throws Exception SQLエラー発生時.
	 */
	public function repair_migration_gaps( int $user_id ): array {
		global $wpdb;

		// 2fa認証テーブルが存在しない場合は作成
		$this->create_auth_table();
		// 2faログインテーブルが存在しない場合は作成
		$this->create_login_table();

		// 2fa認証情報を取得
		$auth_info = $this->get_2fa_auth_info( $user_id );
		if ( count( $auth_info ) !== 0 ) {
			// 既に認証情報が存在する場合は何もしない
			return $auth_info;
		}

		// wp_usermetaからシークレットキーを取得
		$secret_key = $wpdb->get_blog_prefix() . 'cloudsecurewp_two_factor_authentication_secret';
		$secret     = get_user_meta( $user_id, $secret_key, true );
		if ( ! $secret ) {
			// シークレットキーが存在しない場合は何もしない
			return [];
		}

		// Base32デコードしてバイナリに変換（トランザクション前に検証）
		$binary_secret = CloudSecureWP_Time_Based_One_Time_Password::base32_decode( $secret );
		if ( ! $binary_secret ) {
			// デコード失敗の場合は処理しない
			return [];
		}

		// バイナリデータを16進数に変換
		$hex_secret = bin2hex( $binary_secret );

		try {
			// トランザクション開始
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->query( 'START TRANSACTION' );

			// 2fa認証情報を登録
			$this->insert_2fa_auth_method( $user_id, self::USER_AUTH_METHOD_APP, $hex_secret );

			// シークレットキーをwp_usermetaから削除
			$result = delete_user_meta( $user_id, $secret_key );
			if ( ! $result || ! empty( $wpdb->last_error ) ) {
				throw new Exception( 'Failed to delete secret key from user meta.' );
			}

			// トランザクションコミット
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->query( 'COMMIT' );

			$auth_info = $this->get_2fa_auth_info( $user_id );
			return $auth_info;
		} catch ( Exception $e ) {
			// エラー発生時はロールバック
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->query( 'ROLLBACK' );
			return [];
		}
	}

	/**
	 * AJAX: 秘密鍵を生成（アプリ認証時に使用）
	 *
	 * @return void
	 */
	public function ajax_generate_key(): void {
		// nonceチェック
		check_ajax_referer( $this->get_feature_key() . '_csrf', 'nonce', true );

		$this->guard_setup_ajax();

		try {
			// 秘密鍵を生成
			$secret_key_data = CloudSecureWP_Time_Based_One_Time_Password::generate_secret_key();

			wp_send_json_success( $secret_key_data );
			return;

		} catch ( Exception $e ) {
			$secret_key_data = [];
			wp_send_json_error( $secret_key_data );
			return;
		}
	}

	/**
	 * AJAX: 秘密鍵を生成してメール送信（メール認証時に使用）
	 *
	 * @return void
	 */
	public function ajax_generate_key_and_send_email(): void {
		// nonceチェック
		check_ajax_referer( $this->get_feature_key() . '_csrf', 'nonce', true );

		$this->guard_setup_ajax();

		// 返却JSONレスポンス初期化
		$json_response = [
			'is_send_email'     => false,
			'remaining_seconds' => 0,
		];

		$user_id = get_current_user_id();

		// 最終送信時刻から30秒以内ならそのまま返す
		$able_send_time    = $this->get_email_able_send_time( $user_id );
		$now_time          = time();
		$remaining_seconds = $able_send_time - $now_time;
		if ( $remaining_seconds > 0 ) {
			$json_response['remaining_seconds'] = $remaining_seconds;
			wp_send_json_success( $json_response );
			return;
		}

		try {
			// 秘密鍵を生成
			$secret_key_data = CloudSecureWP_Time_Based_One_Time_Password::generate_secret_key();
			// 認証コードを生成
			$code = CloudSecureWP_Time_Based_One_Time_Password::create_code_for_email( $secret_key_data['hex'], self::AUTH_EMAIL_INTERVAL );
			// メール送信
			$result = $this->send_code( $user_id, $code, self::AUTH_EMAIL_INTERVAL, 'setting' );
			if ( ! $result ) {
				wp_send_json_error( $json_response );
				return;
			}
			// 最終送信時刻を更新
			$this->update_email_able_send_time( $user_id );

			// 秘密鍵を保存
			$transient_key = self::SETUP_SECRET_PREFIX . $user_id;
			set_transient( $transient_key, $secret_key_data['hex'], self::SETUP_SECRET_TIMEOUT );

			$json_response['is_send_email']     = true;
			$json_response['remaining_seconds'] = self::EMAIL_SEND_LIMIT_TIME;
			wp_send_json_success( $json_response );
			return;

		} catch ( Exception $e ) {
			wp_send_json_error( $json_response );
			return;
		}
	}

	/**
	 * AJAX: 認証コードの検証と保存
	 *
	 * @return void
	 */
	public function ajax_verify_auth_code(): void {
		// nonceチェック
		check_ajax_referer( $this->get_feature_key() . '_csrf', 'nonce', true );

		$this->guard_setup_ajax();

		// 返却JSONレスポンス初期化
		$json_response = [
			'has_recovery' => false,
		];

		$user_id = get_current_user_id();

		$method = sanitize_text_field( $_POST['method'] );
		$code   = isset( $_POST['code'] ) ? sanitize_text_field( $_POST['code'] ) : '';

		if ( $method === 'app' ) {
			$secret_key = isset( $_POST['secret_key'] ) ? sanitize_text_field( $_POST['secret_key'] ) : '';
		} else {
			$transient_key = self::SETUP_SECRET_PREFIX . $user_id;
			$secret_key    = get_transient( $transient_key );
			if ( ! $secret_key ) {
				wp_send_json_error( $json_response );
				return;
			}
		}

		// 認証コードを確認し、合っていればデータベースに保存
		try {
			if ( ! $this->register_auth_method_by_code( $user_id, $method, (string) $secret_key, $code ) ) {
				wp_send_json_error( $json_response );
				return;
			}

			// メール認証の場合
			if ( $method === 'email' ) {
				// 一時保存していた秘密鍵を削除
				delete_transient( $transient_key );
			}

			// リカバリーコードの設定状況を取得
			$has_recovery                  = $this->has_recovery_codes( $user_id );
			$json_response['has_recovery'] = $has_recovery;
			wp_send_json_success( $json_response );
			return;
		} catch ( Exception $e ) {
			wp_send_json_error( $json_response );
			return;
		}
	}

	/**
	 * 秘密鍵が、サーバーが発行する形式かどうか（generate_secret_key() の hex: 20バイトを16進数にした小文字40文字）
	 *
	 * @param string $secret_key
	 *
	 * @return bool
	 */
	private function is_valid_secret_key( string $secret_key ): bool {
		return 1 === preg_match( '/\A[0-9a-f]{40}\z/', $secret_key );
	}

	/**
	 * 認証コードを確認し、合っていれば認証方法を登録する（管理画面とログイン画面の設定画面で共用）
	 *
	 * @param int    $user_id
	 * @param string $method     'app'（認証アプリ）。それ以外はメール認証として扱う
	 * @param string $secret_key 秘密鍵（16進数）
	 * @param string $code       入力された認証コード
	 *
	 * @return bool 秘密鍵の形式が不正な場合と、認証コードが合わない場合は false
	 */
	public function register_auth_method_by_code( int $user_id, string $method, string $secret_key, string $code ): bool {
		$interval    = ( 'app' === $method ) ? self::AUTH_APP_INTERVAL : self::AUTH_EMAIL_INTERVAL;
		$auth_method = ( 'app' === $method ) ? self::USER_AUTH_METHOD_APP : self::USER_AUTH_METHOD_EMAIL;

		// サーバーが発行する形式（20バイトを16進数にした40文字）の鍵だけを受け付ける
		// 空の鍵や16進数でない鍵は、誰でも計算できる認証コードになるため登録しない
		if ( ! $this->is_valid_secret_key( $secret_key ) ) {
			return false;
		}

		if ( CloudSecureWP_Time_Based_One_Time_Password::verify_code( $secret_key, $code, $interval ) === false ) {
			return false;
		}

		// 2fa認証情報を設定
		$this->setting_2fa_auth_info( $user_id, $auth_method, $secret_key );

		// メール認証の場合は、送信可能時間をリセット
		if ( 'email' === $method ) {
			$this->delete_email_able_send_time( $user_id );
		}

		return true;
	}

	/**
	 * 認証方法の設定用の認証コードを、メールで送信する（送信間隔の確認と記録は呼び出し側で行う）
	 *
	 * @param int    $user_id
	 * @param string $secret_key 秘密鍵（16進数）
	 *
	 * @return bool
	 */
	public function send_setup_code_mail( int $user_id, string $secret_key ): bool {
		$code = CloudSecureWP_Time_Based_One_Time_Password::create_code_for_email( $secret_key, self::AUTH_EMAIL_INTERVAL );

		return $this->send_code( $user_id, $code, self::AUTH_EMAIL_INTERVAL, 'setting' );
	}

	/**
	 * AJAX: リカバリーコード生成
	 *
	 * @return void
	 */
	public function ajax_generate_recovery_codes(): void {
		// nonceチェック
		check_ajax_referer( $this->get_feature_key() . '_csrf', 'nonce', true );

		$this->guard_setup_ajax();

		// 返却JSONレスポンス初期化
		$json_response = [
			'codes' => [],
		];

		// 2段階認証が設定されているかチェック
		try {
			$user_id   = get_current_user_id();
			$auth_info = $this->get_2fa_auth_info( $user_id );
			if ( count( $auth_info ) === 0 ) {
				wp_send_json_error( $json_response );
				return;
			}

			// リカバリーコードを生成
			$codes = CloudSecureWP_Recovery_Codes::initialize_codes( $user_id );
			if ( count( $codes ) === 0 ) {
				wp_send_json_error( $json_response );
				return;
			}

			// 平文コードを返却（これは1度だけ表示される）
			$json_response['codes'] = $codes;
			wp_send_json_success( $json_response );
			return;

		} catch ( Exception $e ) {
			wp_send_json_error( $json_response );
			return;
		}
	}

	/**
	 * 設定画面の設定・変更の AJAX に共通の確認（nonce の確認の後に呼ぶ）
	 * 区分が「無効」のユーザーは、設定済みでも設定・変更できない
	 *
	 * @return void
	 */
	private function guard_setup_ajax(): void {
		if ( ! current_user_can( 'read' ) ) {
			wp_send_json_error();
		}

		$denied = $this->get_setup_denied_response( wp_get_current_user() );
		if ( null !== $denied ) {
			wp_send_json_error( $denied );
		}
	}

	/**
	 * AJAX: 本人の登録情報をリセット
	 *
	 * @return void
	 */
	public function ajax_reset_registration(): void {
		check_ajax_referer( $this->get_feature_key() . '_reset_csrf', 'nonce', true );

		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== $_SERVER['REQUEST_METHOD'] || ! current_user_can( 'read' ) ) {
			wp_send_json_error();
		}

		$result = $this->reset_own_registration( wp_get_current_user() );
		if ( $result['success'] ) {
			wp_send_json_success( $result['data'] );
		}
		wp_send_json_error( $result['data'] );
	}

	/**
	 * ユーザーに認証コードをメール送信
	 *
	 * @param int    $user_id
	 * @param string $code
	 * @param int    $time_step 時間間隔（秒）
	 * @param string $status 'login' または 'setting'
	 *
	 * @return bool true: メール送信成功、false: メール送信失敗
	 */
	private function send_code( int $user_id, string $code, int $time_step, string $status ): bool {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return false;
		}
		$expire  = $time_step / 60;
		$to      = $user->user_email;
		$subject = '2段階認証コード';

		if ( $status === 'login' ) {
			$body  = "ユーザー {$user->user_login} が" . get_bloginfo( 'name' ) . " にログインしようとしています。\n";
			$body .= "ログインを完了するには、以下の2段階認証コードを入力してください。\n\n";
		} else {
			$body  = "ユーザー {$user->user_login} が" . get_bloginfo( 'name' ) . "で2段階認証を設定しています。\n";
			$body .= "セットアップを完了するには、以下の2段階認証コードを入力してください。\n\n";
		}

		$body .= "2段階認証コード: {$code}\n\n";
		$body .= "このコードは{$expire}分間有効です。\n";
		$body .= "もしこのメールに心当たりがない場合は、第三者があなたのパスワードを使用してログインを試みた可能性があります。\n";
		$body .= "速やかにパスワードを変更することをお勧めします。\n\n";
		$body .= "--\n";
		$body .= "CloudSecure WP Security\n";

		return $this->wp_send_mail( $to, esc_html( $subject ), esc_html( $body ) );
	}

	/**
	 * 1.4.8 アップデート時にXML-RPCログイン制御のデフォルト値を設定
	 * 既存環境で新キーが未設定の場合に拒否（1）を補完する
	 *
	 * @return void
	 */
	public function migrate_xmlrpc_login_default(): void {
		$current = $this->config->get( self::KEY_XMLRPC_LOGIN );
		if ( null === $current || '' === $current ) {
			$this->config->set( self::KEY_XMLRPC_LOGIN, '1' );
			$this->config->save();
		}
	}

	/**
	 * 1.4.8 アップデート時に対象ユーザーへの通知処理
	 * XML-RPCログイン制御による影響がある可能性のある環境の全管理者が対応
	 *
	 * @return void
	 */
	public function send_update_notice(): void {
		if ( $this->is_enabled() && ! ( $this->disable_xmlrpc->is_enabled() && $this->disable_xmlrpc->is_xmlrpc_disabled() ) ) {
			update_option( 'cloudsecurewp_notice_148_xmlrpc', '1' );
			add_action(
				'plugins_loaded',
				function() {
					$this->send_148_update_mail();
				},
				// WP Mail SMTP等が優先度10でメール処理を初期化した後に送信する。
				11
			);
		}
	}

	/**
	 * 1.4.8 アップデート通知メールを全管理者に送信
	 */
	private function send_148_update_mail(): void {
		$admins = get_users( array( 'role' => 'administrator' ) );

		$subject = '2段階認証のXML-RPCログイン制限に関するお知らせ';

		$settings_url = admin_url( 'admin.php?page=cloudsecurewp_two_factor_authentication' );

		$body  = "本プラグインのアップデートにより、2段階認証の設定に「XML-RPC経由のログインを遮断する」オプションが追加されました。\n";
		$body .= "\n";
		$body .= "このオプションはデフォルトで有効になっています。\n";
		$body .= "外部アプリやスマートフォンアプリ等からXML-RPCを使用してログインしている場合、\n";
		$body .= "2段階認証の対象権限グループに属するユーザーのログインが遮断されます。\n";
		$body .= "\n";
		$body .= "XML-RPC経由のログインを引き続き許可する場合は、下記の設定画面から変更してください。\n";
		$body .= $settings_url . "\n";
		$body .= "\n";
		$body .= "--\n";
		$body .= "CloudSecure WP Security\n";

		foreach ( $admins as $admin ) {
			$this->wp_send_mail( $admin->user_email, $subject, $body );
		}
	}

	/**
	 * 1.4.8 XML-RPCログイン制限追加の通知表示
	 */
	public function admin_notice_148_xmlrpc(): void {
		if ( ! current_user_can( 'administrator' ) ) {
			return;
		}

		if ( get_option( 'cloudsecurewp_notice_148_xmlrpc' ) !== '1' ) {
			return;
		}

		$settings_url = admin_url( 'admin.php?page=cloudsecurewp_two_factor_authentication' );
		$nonce        = wp_create_nonce( 'cloudsecurewp_dismiss_notice_148' );
		?>
		<div class="notice notice-warning" id="cloudsecurewp-notice-148">
			<p><strong>【CloudSecure WP Security】</strong></p>
			<p>アップデートにより、2段階認証機能の設定に「XML-RPC経由のログインを遮断する」オプションが追加されました。<br/>
			このオプションは初期状態で有効になっており、2段階認証の対象権限グループに属するユーザーのXML-RPC経由のログインが遮断されます。<br/>
			XML-RPCを利用してスマホアプリ等の外部ツールにログインしている方は、<a href="<?php echo esc_url( $settings_url ); ?>">設定画面</a>からご確認ください。</p>
			<p><button type="button" class="button" id="cloudsecurewp-notice-148-btn">確認しました</button></p>
		</div>
		<script>
		document.getElementById('cloudsecurewp-notice-148-btn').addEventListener('click', function() {
			var xhr = new XMLHttpRequest();
			xhr.open('POST', '<?php echo esc_url( admin_url( 'admin-ajax.php' ) ); ?>');
			xhr.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded');
			xhr.onload = function() {
				if (xhr.status === 200) {
					var el = document.getElementById('cloudsecurewp-notice-148');
					if (el) el.remove();
				}
			};
			xhr.send('action=cloudsecurewp_dismiss_notice_148&_wpnonce=<?php echo esc_js( $nonce ); ?>');
		});
		</script>
		<?php
	}

	/**
	 * 1.4.8 通知の確認ボタン押下時のAJAXハンドラー
	 */
	public function ajax_dismiss_notice_148(): void {
		check_ajax_referer( 'cloudsecurewp_dismiss_notice_148' );

		if ( ! current_user_can( 'administrator' ) ) {
			wp_send_json_error();
		}

		delete_option( 'cloudsecurewp_notice_148_xmlrpc' );
		wp_send_json_success();
	}

	/**
	 * XML-RPC経由のログインが拒否設定かどうか
	 *
	 * @return bool
	 */
	public function is_xmlrpc_login_denied(): bool {
		return $this->config->get( self::KEY_XMLRPC_LOGIN ) === '1';
	}

	/**
	 * XML-RPC経由のログインを拒否すべきかどうかを判定
	 * 2FA有効 かつ XML-RPCログイン拒否設定 かつ ユーザーが2FA対象ロールを1つでも保有する場合にtrueを返す
	 *
	 * @param WP_User $user
	 *
	 * @return bool
	 */
	public function should_deny_xmlrpc_login( $user ): bool {
		if ( ! $this->is_enabled() ) {
			return false;
		}

		if ( ! $this->is_xmlrpc_login_denied() ) {
			return false;
		}

		if ( ! ( $user instanceof WP_User ) ) {
			return false;
		}

		// 省略するIPアドレスからのログインには、2段階認証に関する制限を適用しない
		if ( $this->is_skip_ip() ) {
			return false;
		}

		return $this->is_user_role_enabled( $user );
	}

	/**
	 * XML-RPC認証時にログインを拒否するフィルタコールバック
	 * authenticateフィルタから呼ばれ、対象ユーザーの場合WP_Errorを返す
	 *
	 * @param WP_User|WP_Error|null $user
	 * @param string                $username
	 * @param string                $password
	 *
	 * @return WP_User|WP_Error|null
	 */
	public function deny_xmlrpc_authentication( $user, $username, $password ) {
		if ( $user instanceof WP_User ) {
			$user_obj = $user;
		} else {
			$user_obj = get_user_by( 'login', $username );
			if ( ! $user_obj ) {
				$user_obj = get_user_by( 'email', $username );
			}
		}

		if ( $user_obj && $this->should_deny_xmlrpc_login( $user_obj ) ) {
			$this->disable_login->mark_uncounted_denial( $username );
			return new WP_Error( 'xmlrpc_login_denied', 'XML-RPC経由のログインは許可されていません。' );
		}
		return $user;
	}

	/**
	 * 旧トランジェントキー（2fa_setup_secret_）を新キー（cloudsecurewp_2fa_setup_secret_）に移行
	 *
	 * @return void
	 */
	public function migrate_2fa_setup_secret_transient_keys(): void {
		global $wpdb;

		// 期限切れの旧トランジェント（値＋タイムアウト）を一括削除
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				"DELETE a, b FROM {$wpdb->options} a, {$wpdb->options} b
				WHERE a.option_name LIKE %s
				AND b.option_name = CONCAT( '_transient_timeout_', SUBSTRING( a.option_name, 12 ) )
				AND b.option_value < %d",
				$wpdb->esc_like( '_transient_2fa_setup_secret_' ) . '%',
				time()
			)
		);

		// 残った有効期限内レコードをタイムアウトレコード起点で取得
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$active_records = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT option_name, option_value AS timeout_value
				FROM {$wpdb->options}
				WHERE option_name LIKE %s
				AND option_value <= %d",
				$wpdb->esc_like( '_transient_timeout_2fa_setup_secret_' ) . '%',
				time() + self::SETUP_SECRET_TIMEOUT
			)
		);

		if ( empty( $active_records ) ) {
			return;
		}

		// 有効期限内のレコードのキーを移行
		foreach ( $active_records as $record ) {
			$old_key = substr( $record->option_name, strlen( '_transient_timeout_' ) );

			$data = get_transient( $old_key );
			if ( false === $data ) {
				continue;
			}

			// 残り有効期限（秒）を（最低1秒を保証して無期限トランジェントの作成を防ぐ）
			$expiration = max( 1, (int) $record->timeout_value - time() );

			$user_id = substr( $old_key, strlen( '2fa_setup_secret_' ) );

			// 新キーで保存し旧キーを削除（WP関数が値・タイムアウトのペアを保証）
			set_transient( self::SETUP_SECRET_PREFIX . $user_id, $data, $expiration );

			delete_transient( $old_key );
		}
	}
}
