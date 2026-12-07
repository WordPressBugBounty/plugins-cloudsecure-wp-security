<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

require_once __DIR__ . '/common.php';
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/htaccess.php';
require_once __DIR__ . '/login-notification.php';
require_once __DIR__ . '/disable-login.php';
require_once __DIR__ . '/rename-login-page.php';
require_once __DIR__ . '/unify-messages.php';
require_once __DIR__ . '/restrict-admin-page.php';
require_once __DIR__ . '/disable-xmlrpc.php';
require_once __DIR__ . '/disable-author-query.php';
require_once __DIR__ . '/disable-restapi.php';
require_once __DIR__ . '/protect-rest-batch.php';
require_once __DIR__ . '/protect-template-traversal.php';
require_once __DIR__ . '/update-notice.php';
require_once __DIR__ . '/captcha.php';
require_once __DIR__ . '/../really-simple-captcha/really-simple-captcha.php';
require_once __DIR__ . '/lib/class-time-based-one-time-password.php';
require_once __DIR__ . '/lib/class-recovery-codes.php';
require_once __DIR__ . '/login-log.php';
require_once __DIR__ . '/two-factor-authentication.php';
require_once __DIR__ . '/server-error-notification.php';
require_once __DIR__ . '/lib/class-waf-rules.php';
require_once __DIR__ . '/waf-engine.php';
require_once __DIR__ . '/waf.php';
require_once __DIR__ . '/disable-access-system-file.php';
require_once __DIR__ . '/lib/class-disable-access-system-file-rules.php';

class CloudSecureWP extends CloudSecureWP_Common {
	private $config;
	private $htaccess;
	private $login_notification;
	private $disable_login;
	private $rename_login_page;
	private $unify_messages;
	private $restrict_admin_page;
	private $disable_xmlrpc;
	private $disable_author_query;
	private $disable_restapi;
	private $protect_rest_batch;
	private $protect_template_traversal;
	private $update_notice;
	private $captcha;
	private $login_log;
	private $two_factor_authentication;
	private $server_error_notification;
	private $waf;
	private $disable_access_system_file;

	function __construct( array $info ) {
		parent::__construct( $info );
		$this->config                     = new CloudSecureWP_Config( $info );
		$this->htaccess                   = new CloudSecureWP_Htaccess( $info );
		$this->login_notification         = new CloudSecureWP_Login_Notification( $info, $this->config );
		$this->disable_login              = new CloudSecureWP_Disable_Login( $info, $this->config );
		$this->rename_login_page          = new CloudSecureWP_Rename_Login_Page( $info, $this->config, $this->htaccess );
		$this->unify_messages             = new CloudSecureWP_Unify_Messages( $info, $this->config, $this->disable_login );
		$this->restrict_admin_page        = new CloudSecureWP_Restrict_Admin_Page( $info, $this->config, $this->htaccess, $this->disable_login );
		$this->disable_xmlrpc             = new CloudSecureWP_Disable_XMLRPC( $info, $this->config, $this->htaccess );
		$this->disable_author_query       = new CloudSecureWP_Disable_Author_Query( $info, $this->config );
		$this->disable_restapi            = new CloudSecureWP_Disable_RESTAPI( $info, $this->config );
		$this->protect_rest_batch         = new CloudSecureWP_Protect_REST_Batch( $info );
		$this->protect_template_traversal = new CloudSecureWP_Protect_Template_Traversal( $info );
		$this->update_notice              = new CloudSecureWP_Update_Notice( $info, $this->config );
		$this->captcha                    = new CloudSecureWP_CAPTCHA( $info, $this->config );
		$this->login_log                  = new CloudSecureWP_Login_Log( $info, $this->config, $this->disable_login );
		$this->two_factor_authentication  = new CloudSecureWP_Two_Factor_Authentication( $info, $this->config, $this->disable_login, $this->login_log, $this->disable_xmlrpc );
		$this->server_error_notification  = new CloudSecureWP_Server_Error_Notification( $info, $this->config );
		$this->waf                        = new CloudSecureWP_Waf( $info, $this->config );
		$this->disable_access_system_file = new CloudSecureWP_Disable_Access_System_File( $info, $this->config );
	}

	/**
	 * プラグイン実行
	 *
	 * @return void
	 */
	public function run() {
		if ( ! $this->check_environment() ) {
			if ( $this->login_notification->is_enabled() ) {
				$this->login_notification->deactivate();
			}

			if ( $this->disable_login->is_enabled() ) {
				$this->disable_login->deactivate();
			}

			if ( $this->rename_login_page->is_enabled() ) {
				$this->rename_login_page->deactivate();
			}

			if ( $this->unify_messages->is_enabled() ) {
				$this->unify_messages->deactivate();
			}

			if ( $this->restrict_admin_page->is_enabled() ) {
				$this->restrict_admin_page->deactivate();
			}

			if ( $this->disable_xmlrpc->is_enabled() ) {
				$this->disable_xmlrpc->deactivate();
			}

			if ( $this->disable_author_query->is_enabled() ) {
				$this->disable_author_query->deactivate();
			}

			if ( $this->disable_restapi->is_enabled() ) {
				$this->disable_restapi->deactivate();
			}

			if ( $this->update_notice->is_enabled() ) {
				$this->update_notice->deactivate();
			}

			if ( $this->captcha->is_enabled() ) {
				$this->captcha->deactivate();
			}

			if ( $this->two_factor_authentication->is_enabled() ) {
				$this->two_factor_authentication->deactivate();
			}

			if ( $this->server_error_notification->is_enabled() ) {
				$this->server_error_notification->deactivate();
			}

			if ( $this->waf->is_enabled() ) {
				$this->waf->deactivate();
			}

			if ( $this->disable_access_system_file->is_enabled() ) {
				$this->disable_access_system_file->deactivate();
			}
		} else {
			if ( $this->waf->is_enabled() ) {
				// WP Mail SMTP等が優先度10でメール処理を初期化した後にWAFを実行する。
				// ログインURL変更とシステム設定ファイルアクセス防止はWAFとの相対順序を維持する。
				add_action( 'plugins_loaded', array( $this->waf, 'waf' ), 11 );
			}

			if ( $this->server_error_notification->is_enabled() ) {
				add_filter( 'wp_php_error_args', array( $this->server_error_notification, 'notification' ), 10, 2 );
			}

			if ( $this->disable_access_system_file->is_enabled() ) {
				add_action( 'plugins_loaded', array( $this->disable_access_system_file, 'init' ), 12 );
			}

			add_action( 'wp_login', array( $this->login_log, 'wp_login' ), 1, 1 );
			add_action( 'wp_login', array( $this->two_factor_authentication, 'cleanup_expired_sessions' ), 2, 0 );
			add_action( 'deleted_user', array( $this->two_factor_authentication, 'delete_login_setup_request' ), 10, 1 );
			add_action( 'profile_update', array( $this->two_factor_authentication, 'delete_login_setup_request_on_account_change' ), 10, 2 );
			add_action( 'xmlrpc_call', array( $this->login_log, 'xmlrpc_call' ), 10 );
			add_action( 'wp_login_failed', array( $this->login_log, 'wp_login_failed' ), 20, 2 );

			if ( $this->login_notification->is_enabled() ) {
				add_action( 'wp_login', array( $this->login_notification, 'notification' ), 10, 2 );
			}

			if ( $this->disable_login->is_enabled() ) {
				add_filter( 'shake_error_codes', array( $this->disable_login, 'shake_error_codes' ) );
				add_filter( 'authenticate', array( $this->disable_login, 'authenticate' ), 99, 3 );
				add_action( 'wp_login_failed', array( $this->disable_login, 'wp_login_failed' ), 10, 2 );
			}

			if ( $this->rename_login_page->is_enabled() ) {
				if ( $this->htaccess->setting_tag_exists( $this->rename_login_page->get_feature_key() ) ) {
					remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
					add_action( 'plugins_loaded', array( $this->rename_login_page, 'wp_register_404' ), 11 );
					add_filter( 'login_init', array( $this->rename_login_page, 'login_init' ), 10, 2 );
					add_filter( 'site_url', array( $this->rename_login_page, 'site_url' ), 10, 4 );
					add_filter( 'network_site_url', array( $this->rename_login_page, 'network_site_url' ), 10, 3 );
					add_filter( 'register', array( $this->rename_login_page, 'register' ), 10, 1 );
					add_filter( 'wp_redirect', array( $this->rename_login_page, 'wp_redirect' ), 10, 2 );
					add_filter( 'auth_redirect_scheme', array( $this->rename_login_page, 'auth_redirect_scheme' ), 99, 1 );

				} else {
					add_action( 'admin_notices', array( $this->rename_login_page, 'admin_notices' ), 10, 0 );
					$this->rename_login_page->deactivate();
				}
			} else {
				if ( $this->htaccess->setting_tag_exists( $this->rename_login_page->get_feature_key() ) ) {
					$this->rename_login_page->deactivate();
				}
			}

			if ( $this->unify_messages->is_enabled() ) {
				add_filter( 'login_errors', array( $this->unify_messages, 'login_errors' ), 10, 1 );
			}

			if ( $this->restrict_admin_page->is_enabled() ) {
				if ( $this->htaccess->setting_tag_exists( $this->restrict_admin_page->get_feature_key() ) ) {
					add_action( 'wp_login', array( $this->restrict_admin_page, 'update' ), 1, 2 );

				} else {
					add_action( 'admin_notices', array( $this->restrict_admin_page, 'admin_notices' ), 10, 0 );
					$this->restrict_admin_page->deactivate();
				}
			} else {
				if ( $this->htaccess->setting_tag_exists( $this->restrict_admin_page->get_feature_key() ) ) {
					$this->restrict_admin_page->deactivate();
				}
			}

			if ( $this->disable_xmlrpc->is_enabled() ) {
				if ( $this->disable_xmlrpc->is_pingback_disabled() ) {
					if ( $this->htaccess->setting_tag_exists( $this->disable_xmlrpc->get_feature_key() ) ) {
						add_action( 'admin_notices', array( $this->disable_xmlrpc, 'admin_notices' ), 10, 0 );
						$this->disable_xmlrpc->deactivate();
					} else {
						add_filter( 'xmlrpc_methods', array( $this->disable_xmlrpc, 'xmlrpc_methods' ) );
					}
				}

				if ( $this->disable_xmlrpc->is_xmlrpc_disabled() ) {
					if ( ! $this->htaccess->setting_tag_exists( $this->disable_xmlrpc->get_feature_key() ) ) {
						add_action( 'admin_notices', array( $this->disable_xmlrpc, 'admin_notices' ), 10, 0 );
						$this->disable_xmlrpc->deactivate();
					}
				}
			} else {
				if ( $this->htaccess->setting_tag_exists( $this->disable_xmlrpc->get_feature_key() ) ) {
					$this->disable_xmlrpc->deactivate();
				}
			}

			if ( $this->disable_author_query->is_enabled() ) {
				add_action( 'pre_get_posts', array( $this->disable_author_query, 'pre_get_posts' ) );
			}

			// wp2shell（CVE-2026-63030）緩和パッチ: 編集権限を持たない /batch/v1 アクセスを常時拒否（設定なし・類似機能より先に評価）
			add_filter( 'rest_pre_dispatch', array( $this->protect_rest_batch, 'rest_pre_dispatch' ), 98, 3 );

			// テンプレート候補トラバーサル緩和パッチ: 優先度1で除外し、PHP_INT_MAX で解決先を再検査する
			foreach ( CloudSecureWP_Protect_Template_Traversal::TEMPLATE_TYPES as $template_type ) {
				$template_hierarchy_hook = "{$template_type}_template_hierarchy";
				add_filter( $template_hierarchy_hook, array( $this->protect_template_traversal, 'template_hierarchy' ), 1, 1 );
				add_filter( $template_hierarchy_hook, array( $this->protect_template_traversal, 'template_hierarchy_final' ), PHP_INT_MAX, 1 );
			}

			if ( $this->disable_restapi->is_enabled() ) {
				add_filter( 'rest_pre_dispatch', array( $this->disable_restapi, 'rest_pre_dispatch' ), 99, 3 );
			}

			if ( $this->update_notice->is_enabled() ) {
				$this->update_notice->set_cron();
				add_action( $this->update_notice->get_cron_key(), array( $this->update_notice, 'update_notice' ) );
			}

			if ( $this->captcha->is_enabled() && 'xmlrpc.php' !== basename( sanitize_text_field( $_SERVER['SCRIPT_NAME'] ) ) && ! is_admin() ) {
				add_filter( 'shake_error_codes', array( $this->captcha, 'shake_error_codes' ) );

				if ( $this->captcha->is_login_form_enabled() ) {
					add_filter( 'login_form', array( $this->captcha, 'login_form' ) );
					add_action( 'wp_authenticate_user', array( $this->captcha, 'wp_authenticate_user' ), 10, 2 );
				}

				if ( $this->captcha->is_comment_form_enabled() ) {
					add_action( 'comment_form_logged_in_after', array( $this->captcha, 'comment_form_default_fields' ), 1 );
					add_action( 'comment_form_after_fields', array( $this->captcha, 'comment_form_default_fields' ) );
					add_filter( 'preprocess_comment', array( $this->captcha, 'preprocess_comment' ) );
					add_action( 'wp_footer', array( $this->captcha, 'comment_captcha_reload_script' ) );
				}

				if ( $this->captcha->is_lost_password_form_enabled() ) {
					add_filter( 'lostpassword_form', array( $this->captcha, 'lostpassword_form' ) );
					add_action( 'lostpassword_post', array( $this->captcha, 'lostpassword_post' ) );
				}

				if ( $this->captcha->is_register_form_enabled() ) {
					add_action( 'register_form', array( $this->captcha, 'register_form' ) );
					add_action( 'register_post', array( $this->captcha, 'register_post' ), 10, 3 );
				}
			}

			if ( $this->two_factor_authentication->is_enabled() ) {
				// 2段階認証のAJAXハンドラー
				add_action( 'wp_ajax_cloudsecurewp_generate_key', array( $this->two_factor_authentication, 'ajax_generate_key' ) );
				add_action( 'wp_ajax_cloudsecurewp_generate_key_and_send_email', array( $this->two_factor_authentication, 'ajax_generate_key_and_send_email' ) );
				add_action( 'wp_ajax_cloudsecurewp_verify_auth_code', array( $this->two_factor_authentication, 'ajax_verify_auth_code' ) );
				add_action( 'wp_ajax_cloudsecurewp_generate_recovery_codes', array( $this->two_factor_authentication, 'ajax_generate_recovery_codes' ) );
				add_action( 'wp_ajax_cloudsecurewp_reset_registration', array( $this->two_factor_authentication, 'ajax_reset_registration' ) );

				if ( is_admin() ) {
					add_action( 'admin_notices', array( $this->two_factor_authentication, 'admin_notice_registration_reset' ) );
				}
			}

			if ( $this->two_factor_authentication->is_enabled() && 'xmlrpc.php' !== basename( sanitize_text_field( $_SERVER['SCRIPT_NAME'] ) ) && ! is_admin() ) {
				// エラーメッセージ表示
				add_filter( 'wp_login_errors', array( $this->two_factor_authentication, 'filter_login_errors' ), 10, 1 );
				// id・passの認証
				add_filter( 'authenticate', array( $this->two_factor_authentication, 'two_factor_disable_login_check' ), 100, 3 );
				add_action( 'wp_authenticate', array( $this->two_factor_authentication, 'mark_signon_started' ), 10, 0 );
				add_filter( 'authenticate', array( $this->two_factor_authentication, 'block_auth_cookies_for_2fa_user' ), PHP_INT_MAX, 3 );
				add_action( 'set_auth_cookie', array( $this->two_factor_authentication, 'collect_auth_cookie_tokens' ), 10, 1 );
				add_action( 'set_logged_in_cookie', array( $this->two_factor_authentication, 'collect_auth_cookie_tokens' ), 10, 1 );
				add_action( 'wp_login', array( $this->two_factor_authentication, 'maybe_show_two_factor_login' ), 0, 2 );
				// 2FAコードの認証
				add_action( 'login_form_cloudsecurewp_validate_2fa', array( $this->two_factor_authentication, 'validate_two_factor_login' ) );
				// 必須で未設定のユーザーの、メールでの本人確認とログイン画面の中での設定
				add_action( 'login_form_cloudsecurewp_2fa_setup', array( $this->two_factor_authentication, 'handle_login_setup' ) );
				add_filter( 'login_message', array( $this->two_factor_authentication, 'filter_login_setup_message' ), 10, 1 );
				// ログインエラーメッセージ統一（優先度10）の後に、設定用リンクの期限切れの案内へ差し替える
				add_filter( 'login_errors', array( $this->two_factor_authentication, 'restore_setup_expired_message' ), 11, 1 );
				add_action( 'wp_login', array( $this->two_factor_authentication, 'redirect_if_not_two_factor_authentication_registered' ), 10, 2 );
			}

			if ( $this->two_factor_authentication->is_enabled() && $this->two_factor_authentication->is_xmlrpc_login_denied() && 'xmlrpc.php' === basename( sanitize_text_field( $_SERVER['SCRIPT_NAME'] ) ) ) {
				add_filter( 'authenticate', array( $this->two_factor_authentication, 'deny_xmlrpc_authentication' ), 50, 3 );
			}

			if ( $this->two_factor_authentication->is_enabled() && is_admin() && current_user_can( 'administrator' ) ) {
				add_filter( 'manage_users_columns', array( $this->two_factor_authentication, 'add_2factor_state_2user_list' ) );
				add_action( 'manage_users_custom_column', array( $this->two_factor_authentication, 'show_2factor_state_2user_list' ), 10, 3 );
				// 管理者による、ユーザーの2段階認証の登録情報の削除
				$two_factor_user_list = $this->two_factor_authentication->get_user_list();
				add_action( 'admin_post_cloudsecurewp_delete_2fa_registration', array( $two_factor_user_list, 'handle_delete' ) );
				add_action( 'admin_notices', array( $two_factor_user_list, 'admin_notices' ) );
				add_action( 'admin_footer-users.php', array( $two_factor_user_list, 'print_modal' ) );
				add_filter( 'removable_query_args', array( $two_factor_user_list, 'removable_query_args' ) );
			}
		}

		if ( is_admin() ) {
			if ( 'cloudsecurewp_rename_login_page' === sanitize_text_field( $_GET['page'] ?? '' ) ) {
				ob_start();
			}

			$this->update();

			add_action( 'admin_notices', array( $this->two_factor_authentication, 'admin_notice_148_xmlrpc' ), 1, 0 );
			add_action( 'wp_ajax_cloudsecurewp_dismiss_notice_148', array( $this->two_factor_authentication, 'ajax_dismiss_notice_148' ) );

			add_action( 'admin_menu', array( $this, 'admin_menu' ) );
		}
	}

	/**
	 * プラグイン有効化
	 */
	public function activate(): void {
		$this->config->rm();
		$this->config->set( 'version', $this->info['version'] );
		$this->config->save();

		$this->login_notification->activate();
		$this->disable_login->activate();
		$this->rename_login_page->activate();
		$this->unify_messages->activate();
		$this->restrict_admin_page->activate();
		$this->disable_xmlrpc->activate();
		$this->disable_author_query->activate();
		$this->disable_restapi->activate();
		$this->update_notice->activate();
		$this->captcha->activate();
		$this->login_log->activate();
		$this->two_factor_authentication->activate();
		$this->server_error_notification->activate();
		$this->waf->activate();
		$this->disable_access_system_file->activate();
	}

	/**
	 * プラグイン無効化
	 */
	public function deactivate(): void {
		$this->config->load_option();
		$this->login_notification->deactivate();
		$this->disable_login->deactivate();
		$this->rename_login_page->deactivate();
		$this->unify_messages->deactivate();
		$this->restrict_admin_page->deactivate();
		$this->disable_xmlrpc->deactivate();
		$this->disable_author_query->deactivate();
		$this->disable_restapi->deactivate();
		$this->update_notice->deactivate();
		$this->captcha->deactivate();
		$this->two_factor_authentication->deactivate();
		$this->server_error_notification->deactivate();
		$this->waf->deactivate();
		$this->disable_access_system_file->deactivate();
	}

	/**
	 * admin menuを追加
	 */
	public function admin_menu(): void {
		require_once __DIR__ . '/admin/common.php';

		wp_enqueue_style( 'cloudsecurewp', $this->info['plugin_url'] . 'assets/css/style.css', array(), $this->info['version'] );

		$slug = 'cloudsecurewp';
		add_menu_page( $this->info['plugin_name'], $this->info['plugin_name'], 'manage_options', $slug, array( $this, 'dashboard' ), $this->info['plugin_url'] . 'assets/images/plugin-icon.png?v=2' );
		add_submenu_page( $slug, 'ダッシュボード', 'ダッシュボード', 'manage_options', $slug, array( $this, 'dashboard' ) );
		add_submenu_page( $slug, 'ログイン無効化', 'ログイン無効化', 'manage_options', $slug . '_disable_login', array( $this, 'm_disable_login' ) );
		add_submenu_page( $slug, 'ログインURL変更', 'ログインURL変更', 'manage_options', $slug . '_rename_login_page', array( $this, 'm_rename_login_page' ) );
		add_submenu_page( $slug, 'ログインエラーメッセージ統一', 'ログインエラーメッセージ統一', 'manage_options', $slug . '_unify_messages', array( $this, 'm_unify_messages' ) );
		add_submenu_page( $slug, '2段階認証', '2段階認証', 'manage_options', $slug . '_two_factor_authentication', array( $this, 'm_two_factor_authentication' ) );
		add_submenu_page( $slug, '画像認証追加', '画像認証追加', 'manage_options', $slug . '_captcha', array( $this, 'm_captcha' ) );
		add_submenu_page( $slug, 'ユーザー名漏えい防止', 'ユーザー名漏えい防止', 'manage_options', $slug . '_disable_author_query', array( $this, 'm_disable_author_query' ) );
		add_submenu_page( $slug, 'XML-RPC無効化', 'XML-RPC無効化', 'manage_options', $slug . '_disable_xmlrpc', array( $this, 'm_disable_xmlrpc' ) );
		add_submenu_page( $slug, 'REST API無効化', 'REST API無効化', 'manage_options', $slug . '_disable_restapi', array( $this, 'm_disable_restapi' ) );
		add_submenu_page( $slug, '管理画面アクセス制限', '管理画面アクセス制限', 'manage_options', $slug . '_restrict_admin_page', array( $this, 'm_restrict_admin_page' ) );
		add_submenu_page( $slug, '設定ファイルアクセス防止', '設定ファイルアクセス防止', 'manage_options', $slug . '_disable_access_system_file', array( $this, 'm_disable_access_system_file' ) );
		add_submenu_page( $slug, 'シンプルWAF', 'シンプルWAF', 'manage_options', $slug . '_waf', array( $this, 'm_waf' ) );
		add_submenu_page( $slug, 'ログイン通知', 'ログイン通知', 'manage_options', $slug . '_login_notification', array( $this, 'm_login_notification' ) );
		add_submenu_page( $slug, 'アップデート通知', 'アップデート通知', 'manage_options', $slug . '_update_notification', array( $this, 'm_update_notice' ) );
		add_submenu_page( $slug, 'サーバーエラー通知', 'サーバーエラー通知', 'manage_options', $slug . '_server_error_notification', array( $this, 'm_server_error_notification' ) );
		add_submenu_page( $slug, 'ログイン履歴', 'ログイン履歴', 'manage_options', $slug . '_login_log', array( $this, 'm_login_log' ) );

		if ( $this->two_factor_authentication->is_enabled_on_screen() && $this->two_factor_authentication->can_view_registration_on_screen( wp_get_current_user() ) ) {
			$hook = add_menu_page( '2段階認証の設定', '2段階認証の設定', 'read', $slug . '_two_factor_authentication_registration', array( $this, 'm_two_factor_authentication_registration' ), 'dashicons-lock', 72 );
			add_action( 'load-' . $hook, array( $this, 'guard_two_factor_authentication_registration' ) );
		}
	}

	/**
	 * ダッシュボードページ
	 *
	 * @return void
	 */
	public function dashboard(): void {
		require_once 'admin/dashboard.php';

		$datas = array(
			$this->login_notification->get_feature_key()         => $this->config->get( $this->login_notification->get_feature_key() ),
			$this->disable_login->get_feature_key()              => $this->config->get( $this->disable_login->get_feature_key() ),
			$this->rename_login_page->get_feature_key()          => $this->config->get( $this->rename_login_page->get_feature_key() ),
			$this->unify_messages->get_feature_key()             => $this->config->get( $this->unify_messages->get_feature_key() ),
			$this->restrict_admin_page->get_feature_key()        => $this->config->get( $this->restrict_admin_page->get_feature_key() ),
			$this->disable_xmlrpc->get_feature_key()             => $this->config->get( $this->disable_xmlrpc->get_feature_key() ),
			$this->disable_author_query->get_feature_key()       => $this->config->get( $this->disable_author_query->get_feature_key() ),
			$this->disable_restapi->get_feature_key()            => $this->config->get( $this->disable_restapi->get_feature_key() ),
			$this->update_notice->get_feature_key()              => $this->config->get( $this->update_notice->get_feature_key() ),
			$this->server_error_notification->get_feature_key()  => $this->config->get( $this->server_error_notification->get_feature_key() ),
			$this->captcha->get_feature_key()                    => $this->config->get( $this->captcha->get_feature_key() ),
			$this->two_factor_authentication->get_feature_key()  => $this->config->get( $this->two_factor_authentication->get_feature_key() ),
			$this->waf->get_feature_key()                        => $this->config->get( $this->waf->get_feature_key() ),
			$this->disable_access_system_file->get_feature_key() => $this->config->get( $this->disable_access_system_file->get_feature_key() ),
		);

		new CloudSecureWP_Admin_Dashboard( $this->info, $datas );
	}

	/**
	 * ログイン通知ページ
	 *
	 * @return void
	 */
	public function m_login_notification(): void {
		require_once 'admin/login-notification.php';
		new CloudSecureWP_Admin_Login_Notification( $this->info, $this->login_notification );
	}

	/**
	 * ログイン無効化ページ
	 *
	 * @return void
	 */
	public function m_disable_login(): void {
		require_once 'admin/disable-login.php';
		new CloudSecureWP_Admin_Disable_Login( $this->info, $this->disable_login );
	}

	/**
	 * ログインURL変更
	 *
	 * @return void
	 */
	public function m_rename_login_page(): void {
		require_once 'admin/rename-login-page.php';
		new CloudSecureWP_Admin_Rename_Login_Page( $this->info, $this->rename_login_page );
	}

	/**
	 * エラーメッセージ単一化機能
	 *
	 * @return void
	 */
	public function m_unify_messages(): void {
		require_once 'admin/unify-messages.php';
		new CloudSecureWP_Admin_Unify_Messages( $this->info, $this->unify_messages );
	}

	/**
	 * 管理画面アクセス制限
	 *
	 * @return void
	 */
	public function m_restrict_admin_page(): void {
		require_once 'admin/restrict-admin-page.php';
		new CloudSecureWP_Admin_Restrict_Admin_Page( $this->info, $this->restrict_admin_page );
	}

	/**
	 * XMLRPC無効化
	 *
	 * @return void
	 */
	public function m_disable_xmlrpc(): void {
		require_once 'admin/disable-xmlrpc.php';
		new CloudSecureWP_Admin_Disable_XMLRPC( $this->info, $this->disable_xmlrpc );
	}

	/**
	 * ユーザー名漏えい防止
	 *
	 * @return void
	 */
	public function m_disable_author_query(): void {
		require_once 'admin/disable-author-query.php';
		new CloudSecureWP_Admin_Disable_Author_Query( $this->info, $this->disable_author_query );
	}

	/**
	 * REST API無効化
	 *
	 * @return void
	 */
	public function m_disable_restapi(): void {
		require_once 'admin/disable-restapi.php';
		new CloudSecureWP_Admin_Disable_RESTAPI( $this->info, $this->disable_restapi );
	}

	/**
	 * アップデート通知
	 *
	 * @return void
	 */
	public function m_update_notice(): void {
		require_once 'admin/update-notice.php';
		new CloudSecureWP_Admin_Update_Notice( $this->info, $this->update_notice );
	}

	/**
	 * 画像認証追加
	 *
	 * @return void
	 */
	public function m_captcha(): void {
		require_once 'admin/captcha.php';
		new CloudSecureWP_Admin_CAPTCHA( $this->info, $this->captcha );
	}

	/**
	 * ログイン履歴
	 *
	 * @return void
	 */
	public function m_login_log(): void {
		require_once 'admin/login-log.php';
		require_once 'admin/login-log-table.php';
		new CloudSecureWP_Admin_Login_Log( $this->info, $this->login_log );
	}

	/**
	 * 2段階認証
	 *
	 * @return void
	 */
	public function m_two_factor_authentication(): void {
		require_once 'admin/two-factor-authentication.php';
		new CloudSecureWP_Admin_Two_Factor_Authentication( $this->info, $this->two_factor_authentication );
	}

	/**
	 * 2段階認証のデバイス登録
	 *
	 * @return void
	 */
	public function m_two_factor_authentication_registration(): void {
		require_once 'admin/two-factor-authentication-registration.php';
		new CloudSecureWP_Admin_Two_Factor_Authentication_Registration( $this->info, $this->two_factor_authentication );
	}

	/**
	 * load-{hook} アクション: 2段階認証の設定画面を表示できるユーザーかを、出力の前に確認
	 *
	 * @return void
	 */
	public function guard_two_factor_authentication_registration(): void {
		if ( ! $this->two_factor_authentication->is_enabled() || ! $this->two_factor_authentication->can_view_registration( wp_get_current_user() ) ) {
			wp_die( 'この画面を表示する権限がありません。', '', array( 'response' => 403 ) );
		}
	}

	/**
	 * サーバーエラー通知
	 *
	 * @return void
	 */
	public function m_server_error_notification(): void {
		require_once 'admin/server-error-notification.php';
		require_once 'admin/server-error-table.php';
		new CloudSecureWP_Admin_Server_Error_Notification( $this->info, $this->server_error_notification );
	}

	/**
	 * シンプルWAF
	 *
	 * @return void
	 */
	public function m_waf(): void {
		require_once 'admin/waf.php';
		require_once 'admin/waf-table.php';
		new CloudSecureWP_Admin_Waf( $this->info, $this->waf );
	}

	/**
	 * 設定ファイルアクセス防止
	 *
	 * @return void
	 */
	public function m_disable_access_system_file(): void {
		require_once 'admin/disable-access-system-file.php';
		new CloudSecureWP_Admin_Disable_Access_System_File( $this->info, $this->disable_access_system_file );
	}

	/**
	 * CLI用のgetterメソッド群
	 * 注意: これらのメソッドはWP-CLI環境でのみ使用されることを想定しています
	 */
	private function validate_cli_access() {
		// WP-CLI環境チェック
		if ( ! defined( 'WP_CLI' ) || ! WP_CLI ) {
			wp_die( 'Unauthorized access: CLI only' );
		}
	}

	public function get_config() {
		$this->validate_cli_access();
		return $this->config;
	}

	public function get_htaccess() {
		$this->validate_cli_access();
		return $this->htaccess;
	}

	public function get_login_notification() {
		$this->validate_cli_access();
		return $this->login_notification;
	}

	public function get_disable_login() {
		$this->validate_cli_access();
		return $this->disable_login;
	}

	public function get_rename_login_page() {
		$this->validate_cli_access();
		return $this->rename_login_page;
	}

	public function get_unify_messages() {
		$this->validate_cli_access();
		return $this->unify_messages;
	}

	public function get_restrict_admin_page() {
		$this->validate_cli_access();
		return $this->restrict_admin_page;
	}

	public function get_disable_xmlrpc() {
		$this->validate_cli_access();
		return $this->disable_xmlrpc;
	}

	public function get_disable_author_query() {
		$this->validate_cli_access();
		return $this->disable_author_query;
	}

	public function get_disable_restapi() {
		$this->validate_cli_access();
		return $this->disable_restapi;
	}

	public function get_update_notice() {
		$this->validate_cli_access();
		return $this->update_notice;
	}

	public function get_captcha() {
		$this->validate_cli_access();
		return $this->captcha;
	}

	public function get_login_log() {
		$this->validate_cli_access();
		return $this->login_log;
	}

	public function get_two_factor_authentication() {
		$this->validate_cli_access();
		return $this->two_factor_authentication;
	}

	public function get_server_error_notification() {
		$this->validate_cli_access();
		return $this->server_error_notification;
	}

	public function get_waf() {
		$this->validate_cli_access();
		return $this->waf;
	}

	public function get_disable_access_system_file() {
		$this->validate_cli_access();
		return $this->disable_access_system_file;
	}

	/**
	 * プラグイン更新時の処理
	 */
	private function update(): void {
		$old_version = $this->config->get( 'version' );
		$now_version = $this->info['version'];

		if ( empty( $old_version ) ) {
			$old_version = '1.0.0';
		}

		if ( 0 <= version_compare( $old_version, $now_version ) ) {
			return;
		}

		if ( version_compare( $old_version, '1.1.0' ) < 0 ) {
			$this->two_factor_authentication->activate();
			$this->server_error_notification->activate();
		}

		if ( version_compare( $old_version, '1.3.0' ) < 0 ) {
			$this->waf->activate();
			$this->disable_access_system_file->activate();
		}

		if ( version_compare( $old_version, '1.3.7' ) < 0 ) {
			$this->waf->activate();
			$this->server_error_notification->activate();
		}

		if ( version_compare( $old_version, '1.3.24' ) < 0 ) {
			$this->htaccess->reorganize_plugin_settings_blocks();
		}

		if ( version_compare( $old_version, '1.4.0' ) < 0 ) {
			$this->two_factor_authentication->setup_2fa_tables();
		}

		if ( version_compare( $old_version, '1.4.6' ) < 0 ) {
			$this->two_factor_authentication->migrate_recovery_codes_to_json();
		}

		if ( version_compare( $old_version, '1.4.8' ) < 0 ) {
			$this->two_factor_authentication->migrate_xmlrpc_login_default();
			$this->two_factor_authentication->send_update_notice();
		}

		if ( version_compare( $old_version, '1.4.10' ) < 0 ) {
			$this->two_factor_authentication->migrate_2fa_setup_secret_transient_keys();
			$this->two_factor_authentication->migrate_2fa_user_data();
		}

		if ( version_compare( $old_version, '1.4.12' ) < 0 ) {
			$this->waf->migrate_waf_backtrack_error_default();
		}

		if ( version_compare( $old_version, '1.4.20' ) < 0 ) {
			add_action( 'init', array( $this->two_factor_authentication, 'initialize_roles_option' ) );
		}

		$this->config->set( 'version', $now_version );
		$this->config->save();
	}
}
