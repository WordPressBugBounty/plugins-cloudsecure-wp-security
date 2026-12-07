<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * 2段階認証が必須で未設定のユーザーに、ログイン画面の中で設定させる処理
 * メールのリンクで本人確認を行い、通過したブラウザだけが設定画面を使える
 */
class CloudSecureWP_Two_Factor_Authentication_Login_Setup {
	public const ACTION             = 'cloudsecurewp_2fa_setup';
	public const ERROR_EXPIRED      = 'setup_expired';
	public const MESSAGE_EXPIRED    = '2段階認証の設定用リンクの期限が切れています。もう一度ログインすると、新しいメールが送信されます。';
	private const OPTION_PREFIX     = 'cloudsecurewp_2fa_setup_request_';
	private const COOKIE_PREFIX     = 'cloudsecurewp_2fa_setup_';
	// メールのリンクの有効期限（秒）
	private const LINK_EXPIRY       = 600;
	// 通行証（リンクを開いた後、設定を終えるまで）の有効期限（秒）
	private const PASS_EXPIRY       = 1800;
	private const TOKEN_BYTES       = 32;
	// 同時に有効な通行証の数（メールソフトなどがリンクを開いても、本人の通行証が無効にならないようにする）
	private const PASS_LIMIT        = 5;
	// 1回のクリーンアップで確認する一時データの数
	private const CLEANUP_LIMIT     = 50;
	private const LOGIN_ERROR_QUERY = 'cloudsecurewp_2fa_error';
	private const NOTICE_QUERY      = 'cloudsecurewp_2fa_notice';
	private const NOTICE_SENT       = 'setup_sent';
	// wp-login.php は GET の key があるとパスワード再設定として扱うため、別の名前にする
	private const QUERY_KEY         = 'setup_key';
	private const QUERY_USER        = 'setup_uid';
	private const METHOD_APP        = 'app';
	private const METHOD_EMAIL      = 'email';
	// 認証方法を登録した後の段階（リカバリーコードの生成前 / 生成後）
	private const STAGE_REGISTERED  = 'registered';
	private const STAGE_GENERATED   = 'generated';
	private const APP_STORE_URL     = 'https://play.google.com/store/apps/details?id=com.google.android.apps.authenticator2';
	private const RECOVERY_FILE     = 'recovery-codes.txt';

	private const TITLE                = '認証方法の設定';
	private const TITLE_RECOVERY       = 'リカバリーコード';
	private const MAIL_SUBJECT         = '2段階認証の設定';
	private const MESSAGE_RESENT       = '設定用のメールを再送信しました';
	private const MESSAGE_SEND_LIMITED = 'メールの再送信は%d秒に1回までです。しばらく時間をおいてから再度お試しください。';
	private const MESSAGE_NOTICE_SENT  = '2段階認証の設定が必要です。登録メールアドレスにメールを送信しました。メール内のリンクから%d分以内に設定してください。';
	private const MESSAGE_ERROR        = 'エラーが発生しました。しばらく待ってから再度お試しください。';
	private const MESSAGE_COMPLETE     = '2段階認証の設定が完了しました。';
	private const MESSAGE_COPIED       = 'クリップボードにコピーしました。';
	private const MESSAGE_COPY_FAILED  = 'コピーに失敗しました。手動でコードをコピーしてください。';

	/**
	 * @var CloudSecureWP_Two_Factor_Authentication
	 */
	private $two_factor_authentication;

	function __construct( CloudSecureWP_Two_Factor_Authentication $two_factor_authentication ) {
		$this->two_factor_authentication = $two_factor_authentication;
	}

	// =========================================================================
	// 一時データ・鍵・通行証
	// =========================================================================

	/**
	 * 一時データの option 名
	 *
	 * @param int $user_id
	 *
	 * @return string
	 */
	private function get_option_name( int $user_id ): string {
		return self::OPTION_PREFIX . $user_id;
	}

	/**
	 * 通行証を入れる Cookie の名前
	 *
	 * @return string
	 */
	private function get_cookie_name(): string {
		return self::COOKIE_PREFIX . COOKIEHASH;
	}

	/**
	 * 推測できない値を生成
	 *
	 * @return string
	 */
	private function generate_token(): string {
		return bin2hex( random_bytes( self::TOKEN_BYTES ) );
	}

	/**
	 * 保存・照合用のハッシュ（元の値は保存しない）
	 *
	 * @param string $token
	 *
	 * @return string
	 */
	private function hash_token( string $token ): string {
		return hash( 'sha256', $token );
	}

	/**
	 * 値が、保存したハッシュの元の値と一致するかどうか
	 *
	 * @param mixed $saved_hash
	 * @param mixed $token
	 *
	 * @return bool
	 */
	private function is_token_match( $saved_hash, $token ): bool {
		if ( ! is_string( $saved_hash ) || '' === $saved_hash || ! is_string( $token ) || '' === $token ) {
			return false;
		}

		return hash_equals( $saved_hash, $this->hash_token( $token ) );
	}

	/**
	 * パスワードとメールアドレスの目印（変更されると値が変わる。元の値は保存しない）
	 * ログイン時にパスワードのハッシュが作り直されることがあるため、渡された値ではなく、保存されている最新の値から作る
	 *
	 * @param int $user_id
	 *
	 * @return string ユーザーを取得できない場合は空文字
	 */
	private function get_account_hash( int $user_id ): string {
		$user = $user_id > 0 ? get_userdata( $user_id ) : false;
		if ( ! ( $user instanceof WP_User ) ) {
			return '';
		}

		return $this->hash_token( $user->user_pass . '|' . $user->user_email );
	}

	/**
	 * メールを送ってから、パスワードとメールアドレスが変更されていないかどうか
	 * 変更された場合は、WordPress のパスワード再設定のリンクと同じく、リンク・通行証・再送信を無効にする
	 *
	 * @param array $request
	 * @param int   $user_id
	 *
	 * @return bool
	 */
	private function is_account_unchanged( array $request, int $user_id ): bool {
		$current = $this->get_account_hash( $user_id );

		return '' !== $current && isset( $request['account_hash'] ) && is_string( $request['account_hash'] ) && hash_equals( $request['account_hash'], $current );
	}

	/**
	 * 一時データを取得（形式が正しくないものは無いものとして扱う）
	 *
	 * @param int  $user_id
	 * @param bool $fresh   このリクエストで読み書きした値を使わず、保存されている最新の値を読み直すか
	 *
	 * @return array|null
	 */
	private function get_request( int $user_id, bool $fresh = false ) {
		if ( $user_id <= 0 ) {
			return null;
		}

		if ( $fresh ) {
			wp_cache_delete( $this->get_option_name( $user_id ), 'options' );
		}

		$data = get_option( $this->get_option_name( $user_id ) );
		if ( ! is_array( $data ) ) {
			return null;
		}

		foreach ( array( 'key_hash', 'resend_hash' ) as $name ) {
			if ( ! isset( $data[ $name ] ) || ! is_string( $data[ $name ] ) ) {
				return null;
			}
		}
		if ( ! isset( $data['key_issued'] ) || ! is_int( $data['key_issued'] ) || ! isset( $data['passes'] ) || ! is_array( $data['passes'] ) ) {
			return null;
		}

		return $data;
	}

	/**
	 * 一時データを保存
	 *
	 * @param int   $user_id
	 * @param array $data
	 *
	 * @return void
	 */
	private function save_request( int $user_id, array $data ): void {
		update_option( $this->get_option_name( $user_id ), $data, false );
	}

	/**
	 * 一時データを削除
	 *
	 * @param int $user_id
	 *
	 * @return void
	 */
	public function delete_request( int $user_id ): void {
		delete_option( $this->get_option_name( $user_id ) );
	}

	/**
	 * 期限が切れた一時データを削除（メールのリンクも通行証も使えなくなったもの）
	 * 設定を完了しなかった場合に残るため、ログイン時のクリーンアップで呼ぶ
	 *
	 * @return void
	 */
	public function cleanup_expired_requests(): void {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$option_names = $wpdb->get_col(
			$wpdb->prepare(
				"SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s ORDER BY option_id ASC LIMIT %d",
				$wpdb->esc_like( self::OPTION_PREFIX ) . '%',
				self::CLEANUP_LIMIT
			)
		);

		foreach ( (array) $option_names as $option_name ) {
			$suffix = substr( (string) $option_name, strlen( self::OPTION_PREFIX ) );
			if ( 1 !== preg_match( '/\A[1-9][0-9]*\z/', $suffix ) ) {
				continue;
			}

			$user_id = (int) $suffix;
			$request = $this->get_request( $user_id );
			if ( null === $request || ( ! $this->is_link_alive( $request ) && 0 === count( $this->get_alive_passes( $request ) ) ) ) {
				$this->delete_request( $user_id );
			}
		}
	}

	/**
	 * メールのリンクが有効期限内かどうか
	 *
	 * @param array $request
	 *
	 * @return bool
	 */
	private function is_link_alive( array $request ): bool {
		return '' !== $request['key_hash'] && time() < $request['key_issued'] + self::LINK_EXPIRY;
	}

	/**
	 * 本人確認のメールを次に送信できるようになるまでの秒数（すぐ送信できる場合は 0）
	 * 設定用の認証コードのメールとは別に数える
	 *
	 * @param array|null $request
	 *
	 * @return int
	 */
	private function get_link_wait( $request ): int {
		if ( ! is_array( $request ) || ! isset( $request['sent_at'] ) || ! is_int( $request['sent_at'] ) ) {
			return 0;
		}

		return max( 0, $request['sent_at'] + CloudSecureWP_Two_Factor_Authentication::EMAIL_SEND_LIMIT_TIME - time() );
	}

	/**
	 * 有効期限内の通行証だけを取り出す（各要素: hash, issued）
	 *
	 * @param array $request
	 *
	 * @return array
	 */
	private function get_alive_passes( array $request ): array {
		$passes = array();

		foreach ( $request['passes'] as $pass ) {
			if ( is_array( $pass ) && isset( $pass['hash'], $pass['issued'] ) && is_string( $pass['hash'] ) && is_int( $pass['issued'] ) && time() < $pass['issued'] + self::PASS_EXPIRY ) {
				$passes[] = $pass;
			}
		}

		return $passes;
	}

	/**
	 * 値と一致する、有効期限内の通行証を取得（無ければ null）
	 *
	 * @param array $request
	 * @param mixed $token
	 *
	 * @return array|null hash, issued
	 */
	private function find_pass( array $request, $token ) {
		foreach ( $this->get_alive_passes( $request ) as $pass ) {
			if ( $this->is_token_match( $pass['hash'], $token ) ) {
				return $pass;
			}
		}

		return null;
	}

	/**
	 * 認証方法を登録した後の段階（登録前は空文字）
	 *
	 * @param array|null $request
	 *
	 * @return string
	 */
	private function get_stage( $request ): string {
		$stage = is_array( $request ) && isset( $request['stage'] ) ? $request['stage'] : '';

		return in_array( $stage, array( self::STAGE_REGISTERED, self::STAGE_GENERATED ), true ) ? $stage : '';
	}

	/**
	 * この処理の URL
	 *
	 * @param array $args 追加するクエリ
	 *
	 * @return string
	 */
	private function get_action_url( array $args = array() ): string {
		$url = site_url( 'wp-login.php?action=' . self::ACTION, 'login' );

		return empty( $args ) ? $url : add_query_arg( array_map( 'rawurlencode', $args ), $url );
	}

	/**
	 * 通行証の Cookie を設定（空文字を渡すと削除）
	 *
	 * @param string $value
	 *
	 * @return void
	 */
	private function set_pass_cookie( string $value ): void {
		// ログイン画面の URL だけに送る（WordPress 本体のパスワード再設定と同じ決め方）
		$request_uri  = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
		list( $path ) = explode( '?', $request_uri );
		if ( '' === $path ) {
			$path = '/';
		}

		if ( '' === $value ) {
			setcookie( $this->get_cookie_name(), ' ', time() - YEAR_IN_SECONDS, $path, COOKIE_DOMAIN, is_ssl(), true );
			unset( $_COOKIE[ $this->get_cookie_name() ] );
			return;
		}

		setcookie( $this->get_cookie_name(), $value, 0, $path, COOKIE_DOMAIN, is_ssl(), true );
	}

	/**
	 * 通行証を持つブラウザのユーザーを取得（通行証が無い・期限切れ・値が合わない場合は user が null）
	 * 対象は、必須で未設定のユーザーと、この流れで認証方法を登録した直後（リカバリーコードの生成まで）のユーザー
	 *
	 * @return array user: WP_User|null, token: 通行証
	 */
	private function get_pass_state(): array {
		$state = array(
			'user'  => null,
			'token' => '',
		);

		$name = $this->get_cookie_name();
		if ( ! isset( $_COOKIE[ $name ] ) || ! is_string( $_COOKIE[ $name ] ) ) {
			return $state;
		}

		$parts = explode( ':', wp_unslash( $_COOKIE[ $name ] ), 2 );
		if ( 2 !== count( $parts ) || 1 !== preg_match( '/\A[1-9][0-9]*\z/', $parts[0] ) ) {
			return $state;
		}

		$user_id = (int) $parts[0];
		$request = $this->get_request( $user_id );
		if ( null === $request || null === $this->find_pass( $request, $parts[1] ) || ! $this->is_account_unchanged( $request, $user_id ) ) {
			return $state;
		}

		$user = get_userdata( $user_id );
		if ( ! ( $user instanceof WP_User ) ) {
			return $state;
		}
		if ( '' === $this->get_stage( $request ) && ! $this->two_factor_authentication->is_setup_required( $user ) ) {
			return $state;
		}

		$state['user']  = $user;
		$state['token'] = $parts[1];

		return $state;
	}

	/**
	 * 通行証と一時データを破棄
	 *
	 * @param int $user_id
	 *
	 * @return void
	 */
	public function destroy_pass( int $user_id ): void {
		$this->delete_request( $user_id );
		$this->set_pass_cookie( '' );
	}

	/**
	 * 通行証に結び付けた、操作の確認用の値
	 *
	 * @param string $pass
	 *
	 * @return string
	 */
	private function get_csrf_token( string $pass ): string {
		return hash_hmac( 'sha256', self::ACTION, $pass );
	}

	/**
	 * リンク・通行証が無効または期限切れのとき: ログイン画面へ移動して案内を出す
	 *
	 * @return never
	 */
	private function redirect_expired(): void {
		wp_safe_redirect( add_query_arg( self::LOGIN_ERROR_QUERY, self::ERROR_EXPIRED, wp_login_url() ) );
		exit;
	}

	// =========================================================================
	// 本人確認（メールのリンク）
	// =========================================================================

	/**
	 * ID とパスワードの確認が済んだ、必須で未設定のユーザーへ、本人確認のメールを送って案内を表示する
	 * 呼び出し側で、発行済みのログイン状態を破棄しておくこと
	 *
	 * @param WP_User $user
	 *
	 * @return never
	 */
	public function start( WP_User $user ): void {
		$user_id = (int) $user->ID;
		$request = $this->get_request( $user_id );

		// このブラウザだけが再送信できるようにする
		$resend_token = $this->generate_token();

		// 直前に送ったメールのリンクが有効で、まだ再送信できない間は、鍵を作り直さない
		if ( null !== $request && $this->is_link_alive( $request ) && 0 < $this->get_link_wait( $request ) && $this->is_account_unchanged( $request, $user_id ) ) {
			$request['resend_hash'] = $this->hash_token( $resend_token );
			$this->save_request( $user_id, $request );
			$this->show_sent_screen( $user, $resend_token, '', '' );
		}

		// 送信に失敗しても、そのことは表示しない（既存の認証コードのメールと同じ扱い）。再送信はすぐにできる
		$this->issue_link( $user, $this->hash_token( $resend_token ) );
		$this->show_sent_screen( $user, $resend_token, '', '' );
	}

	/**
	 * 鍵を発行して一時データに保存し、メールを送る（それまでのリンクと通行証は無効になる）
	 *
	 * @param WP_User $user
	 * @param string  $resend_hash
	 *
	 * @return bool true: 送信した / false: 送信できなかった
	 */
	private function issue_link( WP_User $user, string $resend_hash ): bool {
		$user_id = (int) $user->ID;
		$key     = $this->generate_token();

		$request = array(
			'key_hash'     => $this->hash_token( $key ),
			'key_issued'   => time(),
			'resend_hash'  => $resend_hash,
			'passes'       => array(),
			'account_hash' => $this->get_account_hash( $user_id ),
		);
		$this->save_request( $user_id, $request );

		$url = $this->get_action_url(
			array(
				self::QUERY_KEY   => $key,
				self::QUERY_USER  => (string) $user->ID,
			)
		);

		if ( ! $this->send_mail( $user, $url ) ) {
			return false;
		}

		// 送信している間にメールのリンクが開かれると、通行証が保存されている。それを消さないよう、最新の一時データに送信時刻だけを加える
		$latest = $this->get_request( $user_id, true );
		if ( null !== $latest && hash_equals( $request['key_hash'], $latest['key_hash'] ) ) {
			$latest['sent_at'] = time();
			$this->save_request( $user_id, $latest );
		}

		return true;
	}

	/**
	 * 本人確認のメールを送信
	 *
	 * @param WP_User $user
	 * @param string  $url
	 *
	 * @return bool
	 */
	private function send_mail( WP_User $user, string $url ): bool {
		$site_name = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		$minutes   = (int) ( self::LINK_EXPIRY / 60 );

		$body  = "ユーザー {$user->user_login} が{$site_name} にログインしようとしています。\n";
		$body .= "このアカウントでログインするには、2段階認証の設定が必須です。\n";
		$body .= "以下のリンクを開き、2段階認証を設定してください。\n\n";
		$body .= "{$url}\n\n";
		$body .= "このリンクは{$minutes}分間有効です。\n";
		$body .= "もしこのメールに心当たりがない場合は、第三者があなたのパスワードを使用してログインを試みた可能性があります。\n";
		$body .= "速やかにパスワードを変更することをお勧めします。\n\n";
		$body .= "--\n";
		$body .= "CloudSecure WP Security\n";

		// テキストメールなので本文はエスケープしない（URL の & が壊れる）
		return $this->two_factor_authentication->wp_send_mail( $user->user_email, self::MAIL_SUBJECT, $body );
	}

	/**
	 * login_message フィルター: ログイン画面以外からログインしたユーザーへ、ログイン画面で案内を表示する
	 *
	 * @param string $message
	 *
	 * @return string
	 */
	public function filter_login_message( $message ) {
		$notice = isset( $_GET[ self::NOTICE_QUERY ] ) && is_string( $_GET[ self::NOTICE_QUERY ] ) ? sanitize_key( wp_unslash( $_GET[ self::NOTICE_QUERY ] ) ) : '';

		if ( self::NOTICE_SENT === $notice ) {
			$text = sprintf( self::MESSAGE_NOTICE_SENT, (int) ( self::LINK_EXPIRY / 60 ) );
		} else {
			return $message;
		}

		return (string) $message . $this->get_message_html( $text );
	}

	/**
	 * login_form_{action} フック: 再送信、メールのリンク、設定画面の入口
	 *
	 * @return never
	 */
	public function handle_request(): void {
		if ( ! $this->two_factor_authentication->is_enabled() ) {
			$this->redirect_expired();
		}

		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( (string) $_SERVER['REQUEST_METHOD'] ) : 'GET';

		if ( 'POST' === $method && isset( $_POST['cloudsecurewp_2fa_setup_resend'] ) ) {
			$this->handle_resend();
		}

		if ( 'GET' === $method && isset( $_GET[ self::QUERY_KEY ] ) ) {
			$this->handle_link();
		}

		$pass = $this->get_pass_state();
		if ( null === $pass['user'] ) {
			$this->redirect_expired();
		}

		$this->handle_setup( $pass['user'], $pass['token'], 'POST' === $method );
	}

	/**
	 * 再送信（ID とパスワードを入力したブラウザだけが使える）
	 *
	 * @return never
	 */
	private function handle_resend(): void {
		$user_id      = isset( $_POST['uid'] ) && is_string( $_POST['uid'] ) ? absint( $_POST['uid'] ) : 0;
		$resend_token = isset( $_POST['resend_token'] ) && is_string( $_POST['resend_token'] ) ? sanitize_text_field( wp_unslash( $_POST['resend_token'] ) ) : '';
		$request      = $this->get_request( $user_id );
		$user         = $user_id > 0 ? get_userdata( $user_id ) : false;

		if ( null === $request
			|| ! ( $user instanceof WP_User )
			|| ! $this->is_token_match( $request['resend_hash'], $resend_token )
			|| ! $this->is_link_alive( $request )
			|| ! $this->is_account_unchanged( $request, $user_id )
			|| ! $this->two_factor_authentication->is_setup_required( $user ) ) {
			$this->redirect_expired();
		}

		if ( 0 < $this->get_link_wait( $request ) ) {
			$this->show_sent_screen( $user, $resend_token, '', sprintf( self::MESSAGE_SEND_LIMITED, CloudSecureWP_Two_Factor_Authentication::EMAIL_SEND_LIMIT_TIME ) );
		}

		// 送信できなかった場合は、ほかの処理と共通のエラーを表示する（送信の失敗であることは伝えない）
		$sent = $this->issue_link( $user, $request['resend_hash'] );
		$this->show_sent_screen( $user, $resend_token, $sent ? self::MESSAGE_RESENT : '', $sent ? '' : self::MESSAGE_ERROR );
	}

	/**
	 * メールのリンクを開いたとき: 鍵を確認し、通行証を Cookie に入れて、鍵を除いた URL へ移動する
	 *
	 * @return never
	 */
	private function handle_link(): void {
		$key   = is_string( $_GET[ self::QUERY_KEY ] ) ? sanitize_text_field( wp_unslash( $_GET[ self::QUERY_KEY ] ) ) : '';
		$uid   = isset( $_GET[ self::QUERY_USER ] ) && is_string( $_GET[ self::QUERY_USER ] ) ? absint( $_GET[ self::QUERY_USER ] ) : 0;
		$user  = $uid > 0 ? get_userdata( $uid ) : false;

		if ( ! ( $user instanceof WP_User ) ) {
			$this->redirect_expired();
		}

		$user_id = (int) $user->ID;
		$request = $this->get_request( $user_id );

		if ( null === $request
			|| ! $this->is_token_match( $request['key_hash'], $key )
			|| ! $this->is_link_alive( $request )
			|| ! $this->is_account_unchanged( $request, $user_id )
			|| ! $this->two_factor_authentication->is_setup_required( $user, true ) ) {
			$this->redirect_expired();
		}

		// リンクを開くたびに通行証を発行する。先に発行した通行証も、期限内は有効のままにする
		$pass     = $this->generate_token();
		$passes   = $this->get_alive_passes( $request );
		$passes[] = array(
			'hash'   => $this->hash_token( $pass ),
			'issued' => time(),
		);
		$request['passes'] = array_slice( $passes, -self::PASS_LIMIT );
		$this->save_request( $user_id, $request );

		$this->set_pass_cookie( $user_id . ':' . $pass );

		wp_safe_redirect( $this->get_action_url() );
		exit;
	}

	// =========================================================================
	// ログイン画面の中の設定画面
	// =========================================================================

	/**
	 * 設定画面の操作（方式の選択・認証コードの確認・リカバリーコードの生成・完了）
	 *
	 * @param WP_User $user
	 * @param string  $pass    通行証
	 * @param bool    $is_post
	 *
	 * @return never
	 */
	private function handle_setup( WP_User $user, string $pass, bool $is_post ): void {
		$user_id = (int) $user->ID;
		$request = $this->get_request( $user_id );
		$stage   = $this->get_stage( $request );
		$pending = $this->get_pending( $request );
		$csrf    = $this->get_csrf_token( $pass );
		$step    = '';

		if ( $is_post ) {
			// 通行証を持つブラウザから送られた操作だけを受け付ける
			$posted_csrf = isset( $_POST['setup_csrf'] ) && is_string( $_POST['setup_csrf'] ) ? sanitize_text_field( wp_unslash( $_POST['setup_csrf'] ) ) : '';
			if ( '' === $posted_csrf || ! hash_equals( $csrf, $posted_csrf ) ) {
				$this->redirect_expired();
			}

			$step = isset( $_POST['setup_step'] ) && is_string( $_POST['setup_step'] ) ? sanitize_key( wp_unslash( $_POST['setup_step'] ) ) : '';
		}

		// 認証方法の登録が済んだ後（リカバリーコードの生成と完了）
		if ( '' !== $stage ) {
			// 生成の送信が重なっても、最後に表示したコードが有効になるよう、生成済みでも作り直す
			if ( 'recovery_generate' === $step ) {
				$this->generate_recovery_codes( $user_id, $request, $csrf );
			}
			// 表示のとき、または「設定を完了」の送信が重なったときは、リカバリーコードの生成を促す画面を出し直す
			if ( self::STAGE_REGISTERED === $stage && 'recovery_skip' !== $step ) {
				$this->show_registered_screen( $csrf, '' );
			}
			$this->complete( $user_id );
		}

		if ( ! $is_post ) {
			$this->show_method_screen( $user, $csrf, $pending, '', '' );
		}

		switch ( $step ) {
			case 'select':
				$method = isset( $_POST['setup_method'] ) && is_string( $_POST['setup_method'] ) ? sanitize_key( wp_unslash( $_POST['setup_method'] ) ) : '';
				if ( self::METHOD_EMAIL === $method ) {
					// まだ再送信できない間に選び直した場合は、送信済みのメールの認証コードが使えるよう、同じ秘密鍵を使う（新しいメールは送らない）
					$mailed_secret = $this->get_mailed_secret( $user_id, $request );
					if ( '' !== $mailed_secret ) {
						$pending = $this->save_pending( $user_id, $request, self::METHOD_EMAIL, $mailed_secret );
						$this->show_method_screen( $user, $csrf, $pending, '', '' );
					}

					$pending = $this->save_pending( $user_id, $request, self::METHOD_EMAIL );
					$this->show_method_screen( $user, $csrf, $pending, '', $this->send_code( $user_id, $pending['secret'] ) );
				}
				if ( self::METHOD_APP === $method ) {
					$pending = $this->save_pending( $user_id, $request, self::METHOD_APP );
				}
				$this->show_method_screen( $user, $csrf, $pending, '', '' );
				break;

			case 'regenerate':
				// 認証アプリのセットアップキーを作り直す
				if ( null !== $pending && self::METHOD_APP === $pending['method'] ) {
					$pending = $this->save_pending( $user_id, $request, self::METHOD_APP );
				}
				$this->show_method_screen( $user, $csrf, $pending, '', '' );
				break;

			case 'resend_code':
				if ( null === $pending || self::METHOD_EMAIL !== $pending['method'] ) {
					$this->show_method_screen( $user, $csrf, $pending, '', '' );
				}
				$error = $this->send_code( $user_id, $pending['secret'] );
				$this->show_method_screen( $user, $csrf, $pending, '' === $error ? CloudSecureWP_Two_Factor_Authentication::MESSAGE_CODE_RESENT : '', $error );
				break;

			case 'verify':
				if ( null === $pending ) {
					$this->show_method_screen( $user, $csrf, null, '', '' );
				}
				$code = isset( $_POST['authenticator_code'] ) && is_string( $_POST['authenticator_code'] ) ? sanitize_text_field( wp_unslash( $_POST['authenticator_code'] ) ) : '';
				if ( '' === $code ) {
					$this->show_method_screen( $user, $csrf, $pending, '', CloudSecureWP_Two_Factor_Authentication::MESSAGE_CODE_EMPTY );
				}
				if ( ! $this->two_factor_authentication->register_auth_method_by_code( $user_id, $pending['method'], $pending['secret'], $code ) ) {
					$this->show_method_screen( $user, $csrf, $pending, '', CloudSecureWP_Two_Factor_Authentication::MESSAGE_CODE_INVALID );
				}
				$this->mark_registered( $user_id, $request, $pass );
				$this->show_registered_screen( $csrf, '' );
				break;

			default:
				// 方式の選択へ戻る
				$this->clear_pending( $user_id, $request );
				$this->show_method_screen( $user, $csrf, null, '', '' );
		}
	}

	/**
	 * 設定用の認証コードをメールで送信
	 *
	 * @param int    $user_id
	 * @param string $secret
	 *
	 * @return string 空文字: 送信した / エラーの文言
	 */
	private function send_code( int $user_id, string $secret ): string {
		if ( 0 < $this->two_factor_authentication->get_email_resend_wait( $user_id ) ) {
			return sprintf( CloudSecureWP_Two_Factor_Authentication::MESSAGE_CODE_LIMITED, CloudSecureWP_Two_Factor_Authentication::EMAIL_SEND_LIMIT_TIME );
		}

		if ( ! $this->two_factor_authentication->send_setup_code_mail( $user_id, $secret ) ) {
			return self::MESSAGE_ERROR;
		}

		$this->two_factor_authentication->touch_email_send_time( $user_id );
		$this->save_mailed_secret( $user_id, $secret );

		return '';
	}

	/**
	 * 認証コードのメールを送った秘密鍵を、一時データに記録する
	 *
	 * @param int    $user_id
	 * @param string $secret
	 *
	 * @return void
	 */
	private function save_mailed_secret( int $user_id, string $secret ): void {
		$request = $this->get_request( $user_id );
		if ( null === $request ) {
			return;
		}

		$request['mailed_secret'] = $secret;
		$this->save_request( $user_id, $request );
	}

	/**
	 * 認証コードのメールを送った秘密鍵を取得（まだ再送信できない間だけ。それ以外は空文字）
	 *
	 * @param int        $user_id
	 * @param array|null $request
	 *
	 * @return string
	 */
	private function get_mailed_secret( int $user_id, $request ): string {
		if ( ! is_array( $request ) || ! isset( $request['mailed_secret'] ) || ! $this->is_secret( $request['mailed_secret'] ) ) {
			return '';
		}

		if ( 0 >= $this->two_factor_authentication->get_email_resend_wait( $user_id ) ) {
			return '';
		}

		return $request['mailed_secret'];
	}

	/**
	 * 一時データに保存する秘密鍵の形式かどうか
	 *
	 * @param mixed $secret
	 *
	 * @return bool
	 */
	private function is_secret( $secret ): bool {
		return is_string( $secret ) && 1 === preg_match( '/\A[0-9a-f]{40}\z/', $secret );
	}

	/**
	 * 認証方法を登録した直後の状態にする
	 * 以後に使えるのは、登録の操作をした通行証だけ。メールのリンクと、ほかの通行証は無効にする
	 *
	 * @param int        $user_id
	 * @param array|null $request
	 * @param string     $pass
	 *
	 * @return void
	 */
	private function mark_registered( int $user_id, $request, string $pass ): void {
		$current = is_array( $request ) ? $this->find_pass( $request, $pass ) : null;

		$this->save_request(
			$user_id,
			array(
				'key_hash'     => '',
				'key_issued'   => 0,
				'resend_hash'  => '',
				'passes'       => null === $current ? array() : array( $current ),
				// 通行証を確認したときの目印をそのまま引き継ぐ（ここで作り直すと、その間の変更を見逃す）
				'account_hash' => is_array( $request ) && isset( $request['account_hash'] ) && is_string( $request['account_hash'] ) ? $request['account_hash'] : '',
				'stage'        => self::STAGE_REGISTERED,
			)
		);
	}

	/**
	 * リカバリーコードを生成して表示する（表示できるのは、このときだけ）
	 *
	 * @param int        $user_id
	 * @param array|null $request
	 * @param string     $csrf
	 *
	 * @return never
	 */
	private function generate_recovery_codes( int $user_id, $request, string $csrf ): void {
		$codes = CloudSecureWP_Recovery_Codes::initialize_codes( $user_id );
		if ( ! is_array( $codes ) || empty( $codes ) ) {
			$this->show_registered_screen( $csrf, self::MESSAGE_ERROR );
		}

		if ( is_array( $request ) ) {
			$request['stage'] = self::STAGE_GENERATED;
			$this->save_request( $user_id, $request );
		}

		$this->show_recovery_screen( $csrf, $codes );
	}

	/**
	 * 設定の完了: 通行証と一時データを破棄して、完了の画面を表示する（ログイン状態にはしない）
	 *
	 * @param int $user_id
	 *
	 * @return never
	 */
	private function complete( int $user_id ): void {
		$auth_info    = $this->two_factor_authentication->get_2fa_auth_info( $user_id );
		$is_email     = isset( $auth_info['method'] ) && CloudSecureWP_Two_Factor_Authentication::USER_AUTH_METHOD_EMAIL === (int) $auth_info['method'];
		$has_recovery = $this->two_factor_authentication->has_recovery_codes( $user_id );

		$this->destroy_pass( $user_id );
		$this->show_complete_screen( $is_email, $has_recovery );
	}

	/**
	 * 設定の途中の方式と秘密鍵を取得（無ければ null）
	 *
	 * @param array|null $request
	 *
	 * @return array|null method, secret
	 */
	private function get_pending( $request ) {
		if ( ! is_array( $request ) || ! isset( $request['pending'] ) || ! is_array( $request['pending'] ) ) {
			return null;
		}

		$pending = $request['pending'];
		if ( ! isset( $pending['method'], $pending['secret'] )
			|| ! in_array( $pending['method'], array( self::METHOD_APP, self::METHOD_EMAIL ), true )
			|| ! $this->is_secret( $pending['secret'] ) ) {
			return null;
		}

		return $pending;
	}

	/**
	 * 方式を選んだときに、秘密鍵を作って一時データに保存する（登録はまだしない）
	 *
	 * @param int        $user_id
	 * @param array|null $request
	 * @param string     $method
	 * @param string     $secret  使う秘密鍵（空文字なら新しく作る）
	 *
	 * @return array method, secret
	 */
	private function save_pending( int $user_id, $request, string $method, string $secret = '' ): array {
		if ( '' === $secret ) {
			$generated = CloudSecureWP_Time_Based_One_Time_Password::generate_secret_key();
			$secret    = $generated['hex'];
		}

		$pending = array(
			'method' => $method,
			'secret' => $secret,
		);

		if ( is_array( $request ) ) {
			$request['pending'] = $pending;
			$this->save_request( $user_id, $request );
		}

		return $pending;
	}

	/**
	 * 設定の途中の方式と秘密鍵を破棄
	 *
	 * @param int        $user_id
	 * @param array|null $request
	 *
	 * @return void
	 */
	private function clear_pending( int $user_id, $request ): void {
		if ( is_array( $request ) && isset( $request['pending'] ) ) {
			unset( $request['pending'] );
			$this->save_request( $user_id, $request );
		}
	}

	// =========================================================================
	// 画面
	// =========================================================================

	/**
	 * 案内を出力
	 *
	 * @param string $message
	 * @param bool   $success 完了の案内（緑）かどうか
	 *
	 * @return void
	 */
	private function print_message( string $message, bool $success = false ): void {
		if ( '' !== $message ) {
			echo $this->get_message_html( $message, $success ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		}
	}

	/**
	 * 案内の帯の HTML を取得
	 *
	 * @param string $message
	 * @param bool   $success 完了の案内（緑）かどうか
	 *
	 * @return string
	 */
	private function get_message_html( string $message, bool $success = false ): string {
		$class = 'message' . ( $success ? ' cloudsecurewp-2fa-success' : '' );
		$inner = $this->two_factor_authentication->wrap_login_notice( esc_html( $message ) );

		// WordPress 6.4 以降の標準の案内は div.notice、それより前は p.message
		if ( $this->two_factor_authentication->is_login_notice_div() ) {
			return '<div class="notice notice-info ' . $class . '">' . $inner . "</div>\n";
		}
		return '<p class="' . $class . '">' . $inner . "</p>\n";
	}

	/**
	 * エラーを出力（ログインエラーメッセージ統一の対象にしない）
	 *
	 * @param string $error
	 *
	 * @return void
	 */
	private function print_error( string $error ): void {
		if ( '' !== $error ) {
			// WordPress 6.4 以降は class で、それより前は id で帯のスタイルが当たる
			echo '<div id="login_error" class="notice notice-error">' . $this->two_factor_authentication->wrap_login_notice( esc_html( $error ) ) . "</div>\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		}
	}

	/**
	 * 設定画面のフォームの開始タグと、共通の項目を出力
	 *
	 * @param string $csrf
	 * @param string $title 枠の見出し
	 *
	 * @return void
	 */
	private function print_form_open( string $csrf, string $title ): void {
		?>
		<form id="loginform" class="cloudsecurewp-2fa-form" action="<?php echo esc_url( $this->get_action_url() ); ?>" method="post" autocomplete="off">
			<input type="hidden" name="setup_csrf" value="<?php echo esc_attr( $csrf ); ?>" />
			<h2 class="cloudsecurewp-2fa-title"><?php echo esc_html( $title ); ?></h2>
			<div class="cloudsecurewp-2fa-body">
		<?php
	}

	/**
	 * 設定画面のフォームの終了タグと、補助の操作（キャンセル・再送信など）用のフォームを出力
	 * 補助の操作のボタンは form 属性でこのフォームに結び付ける（Enter キーで主のボタンが送信されるようにするため）
	 *
	 * @param string $csrf
	 *
	 * @return void
	 */
	private function print_form_close( string $csrf ): void {
		?>
			</div>
		</form>
		<form id="cloudsecurewp-2fa-sub" class="cloudsecurewp-2fa-sub" action="<?php echo esc_url( $this->get_action_url() ); ?>" method="post">
			<input type="hidden" name="setup_csrf" value="<?php echo esc_attr( $csrf ); ?>" />
		</form>
		<?php
	}

	/**
	 * メール送信後の画面
	 *
	 * @param WP_User $user
	 * @param string  $resend_token
	 * @param string  $message
	 * @param string  $error
	 *
	 * @return never
	 */
	private function show_sent_screen( WP_User $user, string $resend_token, string $message, string $error ): void {
		// ログイン画面以外（ほかのプラグインのログインフォームなど）から来た場合は、ログイン画面へ移動して案内を表示する
		if ( ! function_exists( 'login_header' ) ) {
			wp_safe_redirect( add_query_arg( self::NOTICE_QUERY, self::NOTICE_SENT, wp_login_url() ) );
			exit;
		}

		$user_id = (int) $user->ID;
		$wait    = $this->get_link_wait( $this->get_request( $user_id ) );

		login_header( self::MAIL_SUBJECT );
		$this->print_message( $message );
		$this->print_error( $error );
		?>
		<form id="loginform" class="cloudsecurewp-2fa-form" action="<?php echo esc_url( $this->get_action_url() ); ?>" method="post">
			<div class="cloudsecurewp-2fa-body">
				<p>サイトの管理者の設定により、このアカウントでは<strong>2段階認証の設定が必須</strong>です。</p>
				<p>設定用のメールを<strong><?php echo esc_html( $this->two_factor_authentication->mask_email( $user_id ) ); ?></strong>に送信しました。メール内のリンクから<?php echo esc_html( (string) (int) ( self::LINK_EXPIRY / 60 ) ); ?>分以内に設定してください。</p>
				<div class="cloudsecurewp-2fa-info">
					メールが届かない場合は、迷惑メールフォルダを確認し、数分待っても届かないときは再送信してください。<br />
					再送信しても届かない場合や、メールアドレスが現在使えない場合は、サイトの管理者に連絡してください。
				</div>
				<input type="hidden" name="uid" value="<?php echo esc_attr( (string) $user_id ); ?>" />
				<input type="hidden" name="resend_token" value="<?php echo esc_attr( $resend_token ); ?>" />
				<div class="cloudsecurewp-2fa-center">
					<input type="submit" name="cloudsecurewp_2fa_setup_resend" id="cloudsecurewp-2fa-setup-resend" class="button button-large"
							value="再送信" data-wait="<?php echo esc_attr( (string) $wait ); ?>" />
					<p id="cloudsecurewp-2fa-setup-wait" class="cloudsecurewp-2fa-wait" style="display: none;"><span></span>秒後 再送信できます</p>
				</div>
			</div>
		</form>
		<p id="nav">
			<?php
			if ( get_option( 'users_can_register' ) ) {
				// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- コアのログイン画面と同じ出力（フィルター後の HTML）
				echo apply_filters( 'register', sprintf( '<a href="%s">%s</a>', esc_url( wp_registration_url() ), esc_html__( 'Register' ) ) );
				echo ' | ';
			}
			?>
			<a href="<?php echo esc_url( wp_lostpassword_url() ); ?>"><?php esc_html_e( 'Lost your password?' ); ?></a>
		</p>
		<?php
		$this->print_wait_script( 'cloudsecurewp-2fa-setup-resend', 'cloudsecurewp-2fa-setup-wait' );
		$this->two_factor_authentication->print_submit_guard_script();
		$this->print_style();
		login_footer();
		exit;
	}

	/**
	 * 認証方法の設定画面（方式の選択、または選んだ方式の認証コードの入力）
	 *
	 * @param WP_User    $user
	 * @param string     $csrf
	 * @param array|null $pending 設定の途中の方式と秘密鍵
	 * @param string     $message
	 * @param string     $error
	 *
	 * @return never
	 */
	private function show_method_screen( WP_User $user, string $csrf, $pending, string $message, string $error ): void {
		$images = plugin_dir_url( __DIR__ ) . 'assets/images/';

		login_header( self::TITLE );
		$this->print_message( $message );
		$this->print_error( $error );
		$this->print_form_open( $csrf, self::TITLE );

		if ( null === $pending ) {
			?>
			<p>このアカウントでは、<strong>2段階認証の設定が必須</strong>です。設定が完了すると、ログインできるようになります。</p>
			<p>認証方法を選択してください。</p>
			<div class="cloudsecurewp-2fa-methods">
				<label class="cloudsecurewp-2fa-method">
					<input type="radio" name="setup_method" value="<?php echo esc_attr( self::METHOD_APP ); ?>" checked="checked" />
					<img src="<?php echo esc_url( $images . 'icon_mobile.svg?v=1' ); ?>" alt="" />
					<span>Google Authenticatorで認証する</span>
				</label>
				<label class="cloudsecurewp-2fa-method">
					<input type="radio" name="setup_method" value="<?php echo esc_attr( self::METHOD_EMAIL ); ?>" />
					<img src="<?php echo esc_url( $images . 'icon_mail.svg?v=1' ); ?>" alt="" />
					<span>メールアドレスで認証する</span>
				</label>
			</div>
			<div class="cloudsecurewp-2fa-actions">
				<button type="submit" name="setup_step" value="select" class="button button-primary button-large">次へ</button>
			</div>
			<?php
		} elseif ( self::METHOD_APP === $pending['method'] ) {
			$setup_key = CloudSecureWP_Time_Based_One_Time_Password::base32_encode( (string) hex2bin( $pending['secret'] ) );
			?>
			<p>
				<a href="<?php echo esc_url( self::APP_STORE_URL ); ?>" target="_blank" rel="noopener noreferrer" class="cloudsecurewp-2fa-external">Google Authenticator</a> で以下のQRコードを読み込み、表示された認証コードを入力してください。<br />
				QRコードを読み込めない場合は、セットアップキーを手動で入力してください。
			</p>
			<div id="cloudsecurewp-2fa-setup-qrcode" data-key="<?php echo esc_attr( $setup_key ); ?>" data-name="<?php echo esc_attr( $user->user_login ); ?>"></div>
			<p class="cloudsecurewp-2fa-key">
				セットアップキー<br />
				<span><?php echo esc_html( $setup_key ); ?></span><br />
				<button type="submit" form="cloudsecurewp-2fa-sub" name="setup_step" value="regenerate" class="button-link"><span class="dashicons dashicons-update" aria-hidden="true"></span>新しいキーを生成</button>
			</p>
			<?php
			$this->print_code_input();
			$this->print_setup_actions();
		} else {
			?>
			<p>
				ログイン時に登録されているメールアドレスに認証コードを送信しました。<br />
				受信した認証コードを入力してください。
			</p>
			<p>メールアドレス: <strong><?php echo esc_html( $this->two_factor_authentication->mask_email( (int) $user->ID ) ); ?></strong></p>
			<?php $this->print_code_input(); ?>
			<p class="cloudsecurewp-2fa-note">
				<span>※</span>
				<span>メールが届かない場合は、迷惑メールフォルダをご確認ください。メールが見つからない場合は、<button type="submit" form="cloudsecurewp-2fa-sub" name="setup_step" value="resend_code" class="button-link" id="cloudsecurewp-2fa-code-resend" data-wait="<?php echo esc_attr( (string) $this->two_factor_authentication->get_email_resend_wait( (int) $user->ID ) ); ?>">認証コードを再送信</button> できます。<span id="cloudsecurewp-2fa-code-wait" style="display: none;"> (<span></span>秒後)</span></span>
			</p>
			<?php $this->print_wait_script( 'cloudsecurewp-2fa-code-resend', 'cloudsecurewp-2fa-code-wait' ); ?>
			<?php
			$this->print_setup_actions();
		}

		$this->print_form_close( $csrf );
		if ( null !== $pending && self::METHOD_APP === $pending['method'] ) {
			$this->print_qrcode_script();
		}
		$this->two_factor_authentication->print_submit_guard_script();
		$this->print_style();
		login_footer();
		exit;
	}

	/**
	 * 認証コードの入力欄を出力
	 *
	 * @return void
	 */
	private function print_code_input(): void {
		?>
		<div class="cloudsecurewp-2fa-code">
			<label for="authenticator_code">認証コード（6桁）</label>
			<input type="text" name="authenticator_code" id="authenticator_code" class="input" value="" size="20" inputmode="numeric" autocomplete="one-time-code" placeholder="例）123456" />
		</div>
		<script>document.getElementById( 'authenticator_code' ).focus();</script>
		<?php
	}

	/**
	 * 「キャンセル」と「設定を完了」のボタンを出力
	 *
	 * @return void
	 */
	private function print_setup_actions(): void {
		?>
		<div class="cloudsecurewp-2fa-actions">
			<button type="submit" form="cloudsecurewp-2fa-sub" name="setup_step" value="back" class="button button-large">キャンセル</button>
			<button type="submit" name="setup_step" value="verify" class="button button-primary button-large">設定を完了</button>
		</div>
		<?php
	}

	/**
	 * 認証方法を登録した直後の画面（リカバリーコードの生成を促す）
	 *
	 * @param string $csrf
	 * @param string $error
	 *
	 * @return never
	 */
	private function show_registered_screen( string $csrf, string $error ): void {
		login_header( self::TITLE );
		$this->print_error( $error );
		$this->print_form_open( $csrf, self::TITLE );
		?>
		<p class="cloudsecurewp-2fa-enabled"><span class="dashicons dashicons-yes-alt" aria-hidden="true"></span> 認証方法の設定が完了しました。</p>
		<p>
			続けて、<strong>リカバリーコードを生成し、安全な場所に保管してください</strong>。<br />
			未生成の場合、デバイス紛失時などにログインできなくなる恐れがあります。
		</p>
		<div class="cloudsecurewp-2fa-actions">
			<button type="submit" form="cloudsecurewp-2fa-sub" name="setup_step" value="recovery_skip" class="button button-large">あとで生成</button>
			<button type="submit" name="setup_step" value="recovery_generate" class="button button-primary button-large">リカバリーコードを生成</button>
		</div>
		<?php
		$this->print_form_close( $csrf );
		$this->two_factor_authentication->print_submit_guard_script();
		$this->print_style();
		login_footer();
		exit;
	}

	/**
	 * リカバリーコードの画面
	 *
	 * @param string $csrf
	 * @param array  $codes
	 *
	 * @return never
	 */
	private function show_recovery_screen( string $csrf, array $codes ): void {
		login_header( self::TITLE_RECOVERY );
		$this->print_form_open( $csrf, self::TITLE_RECOVERY );
		?>
		<p>リカバリーコードを生成しました。</p>
		<ul class="cloudsecurewp-2fa-list">
			<li>必ず<strong>コピーまたはダウンロードして安全な場所に保管</strong>してください。</li>
			<li>このページを離れると、コードは再表示できません。</li>
			<li>各コードは1回のみ使用できます。</li>
		</ul>
		<div id="cloudsecurewp-2fa-setup-codes" class="cloudsecurewp-2fa-codes">
			<?php foreach ( $codes as $code ) : ?>
				<span><?php echo esc_html( (string) $code ); ?></span>
			<?php endforeach; ?>
		</div>
		<div class="cloudsecurewp-2fa-center">
			<button type="button" id="cloudsecurewp-2fa-setup-copy" class="button button-large">コピー</button>
			<button type="button" id="cloudsecurewp-2fa-setup-download" class="button button-large">ダウンロード</button>
		</div>
		<div class="cloudsecurewp-2fa-actions">
			<button type="submit" name="setup_step" value="finish" class="button button-primary button-large">次へ</button>
		</div>
		<?php
		$this->print_form_close( $csrf );
		$this->print_recovery_script();
		$this->two_factor_authentication->print_submit_guard_script();
		$this->print_style();
		login_footer();
		exit;
	}

	/**
	 * 設定完了の画面（ログイン状態にはしない）
	 *
	 * @param bool $is_email     メール認証で登録したかどうか
	 * @param bool $has_recovery リカバリーコードを生成済みかどうか
	 *
	 * @return never
	 */
	private function show_complete_screen( bool $is_email, bool $has_recovery ): void {
		login_header( self::MESSAGE_COMPLETE );
		$this->print_message( self::MESSAGE_COMPLETE, true );
		?>
		<div id="loginform" class="cloudsecurewp-2fa-form cloudsecurewp-2fa-box">
			<div class="cloudsecurewp-2fa-body">
				<ul class="cloudsecurewp-2fa-list">
					<li>認証方法：<?php echo $is_email ? 'メール' : 'Authenticatorアプリ'; ?></li>
					<?php if ( $has_recovery ) : ?>
						<li>リカバリーコード：生成済み</li>
					<?php else : ?>
						<li>リカバリーコード：<span class="cloudsecurewp-2fa-missing"><span class="dashicons dashicons-warning" aria-hidden="true"></span> 未生成</span></li>
					<?php endif; ?>
				</ul>
				<?php if ( $is_email ) : ?>
					<p>次回ログイン時から、登録されているメールアドレスに届く6桁のコードを入力してください。</p>
				<?php else : ?>
					<p>次回ログイン時から、Authenticatorアプリに表示される6桁のコードを入力してください。</p>
				<?php endif; ?>
				<p>認証方法の変更やリカバリーコードの生成・再生成は、管理画面の「2段階認証の設定」から行えます。</p>
				<div class="cloudsecurewp-2fa-actions">
					<a href="<?php echo esc_url( wp_login_url() ); ?>" class="button button-primary button-large">ログイン画面へ</a>
				</div>
			</div>
		</div>
		<?php
		$this->two_factor_authentication->print_submit_guard_script();
		$this->print_style();
		login_footer();
		exit;
	}

	/**
	 * QR コードを表示するスクリプトを出力（既存の設定画面と同じライブラリを使う）
	 *
	 * @return void
	 */
	private function print_qrcode_script(): void {
		?>
		<script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"
				integrity="sha512-CNgIRecGo7nphbeZ04Sc13ka07paqdeTu0WR1IM4kNcpmBAUSHSQX0FslNhTDadL4O5SAGapGt4FodqL8My0mA=="
				crossorigin="anonymous"
				referrerpolicy="no-referrer"></script>
		<script>
		( function() {
			var area = document.getElementById( 'cloudsecurewp-2fa-setup-qrcode' );
			if ( ! area || 'undefined' === typeof QRCode ) {
				return;
			}
			try {
				var qrcode = new QRCode( area, { correctLevel: QRCode.CorrectLevel.M, width: 170, height: 170 } );
				qrcode.makeCode( 'otpauth://totp/' + encodeURIComponent( area.getAttribute( 'data-name' ) ) + '?secret=' + area.getAttribute( 'data-key' ) + '&issuer=' + location.hostname );
			} catch ( e ) {
				area.textContent = '';
			}
		} )();
		</script>
		<?php
	}

	/**
	 * リカバリーコードのコピーとダウンロードのスクリプトを出力（既存の設定画面と同じ動き）
	 *
	 * @return void
	 */
	private function print_recovery_script(): void {
		?>
		<script>
		( function() {
			var area     = document.getElementById( 'cloudsecurewp-2fa-setup-codes' );
			var copy     = document.getElementById( 'cloudsecurewp-2fa-setup-copy' );
			var download = document.getElementById( 'cloudsecurewp-2fa-setup-download' );
			var copied   = <?php echo wp_json_encode( self::MESSAGE_COPIED ); ?>;
			var failed   = <?php echo wp_json_encode( self::MESSAGE_COPY_FAILED ); ?>;
			if ( ! area || ! copy || ! download ) {
				return;
			}

			var codesText = function() {
				return Array.prototype.map.call( area.querySelectorAll( 'span' ), function( item ) {
					return item.textContent;
				} ).join( '\n' );
			};

			// http のサイトでは Clipboard API が使えないため、一時的な入力欄を選択してコピーする
			var fallbackCopy = function() {
				var done     = false;
				var textarea = document.createElement( 'textarea' );
				textarea.value          = codesText();
				textarea.style.position = 'fixed';
				textarea.style.top      = '0';
				textarea.style.left     = '0';
				textarea.style.opacity  = '0';
				document.body.appendChild( textarea );
				textarea.focus();
				textarea.select();
				try {
					done = document.execCommand( 'copy' );
				} catch ( e ) {
					done = false;
				}
				document.body.removeChild( textarea );
				alert( done ? copied : failed );
			};

			copy.addEventListener( 'click', function() {
				if ( navigator.clipboard && navigator.clipboard.writeText ) {
					navigator.clipboard.writeText( codesText() ).then( function() {
						alert( copied );
					} ).catch( fallbackCopy );
				} else {
					fallbackCopy();
				}
			} );

			download.addEventListener( 'click', function() {
				var url  = URL.createObjectURL( new Blob( [ codesText() ], { type: 'text/plain' } ) );
				var link = document.createElement( 'a' );
				link.href          = url;
				link.download      = <?php echo wp_json_encode( self::RECOVERY_FILE ); ?>;
				link.style.display = 'none';
				document.body.appendChild( link );
				link.click();
				setTimeout( function() {
					document.body.removeChild( link );
					URL.revokeObjectURL( url );
				}, 100 );
			} );
		} )();
		</script>
		<?php
	}

	/**
	 * 再送信できるようになるまで、ボタンを押せないようにして、残りの秒数を表示するスクリプトを出力
	 * ボタンの data-wait に、残りの秒数を入れておく
	 *
	 * @param string $button_id 再送信のボタンの id
	 * @param string $text_id   残りの秒数を表示する要素の id（最初の子要素に秒数を入れる）
	 *
	 * @return void
	 */
	private function print_wait_script( string $button_id, string $text_id ): void {
		?>
		<script>
		( function() {
			var button = document.getElementById( <?php echo wp_json_encode( $button_id ); ?> );
			var text   = document.getElementById( <?php echo wp_json_encode( $text_id ); ?> );
			var wait   = button ? parseInt( button.getAttribute( 'data-wait' ) || '0', 10 ) : 0;
			if ( ! button || ! text || ! ( wait > 0 ) ) {
				return;
			}
			var until = Date.now() + wait * 1000;
			var tick  = function() {
				var rest = Math.ceil( ( until - Date.now() ) / 1000 );
				if ( rest <= 0 ) {
					button.disabled    = false;
					text.style.display = 'none';
					return;
				}
				button.disabled                    = true;
				text.style.display                 = '';
				text.firstElementChild.textContent = rest;
				setTimeout( tick, 500 );
			};
			tick();
		} )();
		</script>
		<?php
	}

	/**
	 * 設定画面用のスタイルを出力
	 *
	 * @return void
	 */
	private function print_style(): void {
		?>
		<style>
			#login .cloudsecurewp-2fa-form {
				padding: 0;
				overflow: visible;
				font-size: 13px;
				line-height: 1.7;
				color: #3c434a;
			}
			#login .cloudsecurewp-2fa-box {
				margin-top: 20px;
				background: #fff;
				border: 1px solid #c3c4c7;
				box-shadow: 0 1px 3px rgba(0, 0, 0, .04);
			}
			#login .cloudsecurewp-2fa-sub {
				display: none;
			}
			.cloudsecurewp-2fa-title {
				margin: 0;
				border-bottom: 1px solid #c3c4c7;
				padding: 20px 24px;
				font-size: 14px;
				font-weight: 600;
				line-height: 1.5;
				color: #3c434a;
			}
			.cloudsecurewp-2fa-body {
				padding: 24px;
			}
			#login .cloudsecurewp-2fa-body p {
				margin: 0 0 16px;
			}
			.cloudsecurewp-2fa-info {
				margin: 24px 0;
				padding: 20px 16px;
				background: #f0f4f7;
			}
			.cloudsecurewp-2fa-center {
				text-align: center;
			}
			#login .cloudsecurewp-2fa-center .button {
				float: none;
				min-width: 130px;
				margin: 0 3px;
			}
			#login .cloudsecurewp-2fa-codes + .cloudsecurewp-2fa-center .button {
				min-width: 0;
			}
			#login .cloudsecurewp-2fa-body .cloudsecurewp-2fa-wait {
				margin: 8px 0 0;
				font-size: 12px;
				color: #646970;
			}
			/* 再送信できない間のリンク（管理画面の設定画面の「認証コードを再送信」と同じ見た目） */
			#login .cloudsecurewp-2fa-form .button-link:disabled {
				color: #646970;
				text-decoration: none;
				cursor: not-allowed;
			}
			.cloudsecurewp-2fa-actions {
				display: flex;
				justify-content: flex-end;
				gap: 10px;
				margin-top: 32px;
			}
			/* ボタンが2つ並んでも枠の中に収まるように、文字の大きさと余白をデザインの値に固定する（WordPress の版でボタンの大きさが違うため） */
			#login .cloudsecurewp-2fa-actions .button {
				float: none;
				margin: 0;
				padding: 0 12px;
				font-size: 13px;
			}
			/* 「次へ」は、ログイン画面の「ログイン」のボタンと同じ幅 */
			#login .cloudsecurewp-2fa-actions .button[value="select"],
			#login .cloudsecurewp-2fa-actions .button[value="finish"] {
				min-width: 86px;
			}
			.cloudsecurewp-2fa-methods {
				margin: 24px 0 0;
			}
			#login .cloudsecurewp-2fa-method {
				display: flex;
				align-items: center;
				gap: 12px;
				margin-bottom: 20px;
				font-size: 13px;
				cursor: pointer;
			}
			/* 管理画面の設定画面のラジオボタン（.circle-radio）と同じ見た目にする（WordPress の版で標準の見た目が違うため） */
			#login .cloudsecurewp-2fa-method input[type="radio"] {
				-webkit-appearance: none;
				appearance: none;
				position: relative;
				flex: none;
				margin: 0;
				border: 1px solid #dbdcdd;
				border-radius: 50%;
				width: 16px;
				min-width: 16px;
				height: 16px;
				background: #fff;
				box-shadow: none;
			}
			#login .cloudsecurewp-2fa-method input[type="radio"]:focus {
				border-color: #329ff1;
				box-shadow: 0 0 0 1px #329ff1;
				outline: 2px solid transparent;
			}
			#login .cloudsecurewp-2fa-method input[type="radio"]:checked::before {
				position: absolute;
				top: 3px;
				left: 3px;
				float: none;
				margin: 0;
				border: 0;
				border-radius: 50%;
				width: 8px;
				height: 8px;
				background: #329ff1;
				content: "";
			}
			/* アイコンの画像は周りに余白があるので、絵の部分がデザインの大きさ（高さ約40px）になるよう大きめに表示して、左右の余白を詰める */
			.cloudsecurewp-2fa-method img {
				flex: none;
				margin: 0 -12px;
				width: 52px;
				height: 52px;
			}
			.cloudsecurewp-2fa-method:last-child img {
				margin: 4px -8px;
				width: 44px;
				height: 44px;
			}
			#cloudsecurewp-2fa-setup-qrcode {
				margin: 16px 0;
				min-height: 170px;
			}
			#cloudsecurewp-2fa-setup-qrcode img {
				margin: 0 auto;
			}
			.cloudsecurewp-2fa-key span {
				word-break: break-all;
			}
			/* 別ウィンドウで開くリンクの印（管理画面の「詳細はこちら」と同じ画像と大きさ） */
			.cloudsecurewp-2fa-external::after {
				display: inline-block;
				margin-left: 4px;
				width: 8px;
				height: 8px;
				background: url("<?php echo esc_url( plugin_dir_url( __DIR__ ) . 'assets/images/link.png' ); ?>") center / cover no-repeat;
				vertical-align: middle;
				content: "";
			}
			#login .cloudsecurewp-2fa-form .button-link {
				margin: 0;
				border: 0;
				padding: 0;
				min-height: 0;
				background: none;
				box-shadow: none;
				font-size: 13px;
				line-height: inherit;
				color: #2271b1;
				text-decoration: underline;
				vertical-align: baseline;
				cursor: pointer;
			}
			/* 管理画面の設定画面の「新しいキーを生成」と同じ大きさ（アイコンに下線を付けず、文字との間は空けない） */
			.cloudsecurewp-2fa-form .button-link .dashicons {
				font-size: 20px;
				width: 20px;
				height: 20px;
				vertical-align: text-bottom;
				text-decoration: none;
			}
			.cloudsecurewp-2fa-code {
				display: flex;
				align-items: center;
				justify-content: space-between;
				gap: 8px;
				margin: 24px 0;
			}
			#login .cloudsecurewp-2fa-code label {
				flex: none;
				margin: 0;
				font-size: 13px;
			}
			#login .cloudsecurewp-2fa-code .input {
				margin: 0;
				padding: 6px 8px;
				width: 150px;
				min-height: 36px;
				font-size: 14px;
			}
			.cloudsecurewp-2fa-note {
				display: flex;
				gap: 6px;
				color: #50575e;
			}
			.cloudsecurewp-2fa-enabled {
				color: #00a32a;
				font-weight: 600;
			}
			.cloudsecurewp-2fa-enabled .dashicons,
			.cloudsecurewp-2fa-missing .dashicons {
				font-size: 18px;
				width: 18px;
				height: 18px;
				vertical-align: text-bottom;
			}
			.cloudsecurewp-2fa-missing {
				color: #d63638;
			}
			#login .cloudsecurewp-2fa-list {
				margin: 0 0 16px 1.2em;
				list-style: disc;
			}
			/* 行の高さと項目の間隔は、管理画面のリカバリーコードのモーダルの箇条書きと同じ */
			#login .cloudsecurewp-2fa-list li {
				margin-bottom: 4px;
				line-height: 1.5;
			}
			.cloudsecurewp-2fa-codes {
				display: grid;
				grid-template-columns: 1fr 1fr;
				gap: 8px 12px;
				margin: 16px 0;
				border: 1px solid #dcdcde;
				border-radius: 6px;
				padding: 16px 12px;
				font-family: Consolas, Monaco, monospace;
				text-align: center;
			}
			#login .cloudsecurewp-2fa-success {
				border-left-color: #00a32a;
			}
		</style>
		<?php
	}
}
