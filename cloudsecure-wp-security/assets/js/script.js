/**
 * REST API無効化ページのボタンの処理
 *
 * @package REST API無効化ページボタン
 */
document.addEventListener(
	'DOMContentLoaded',
	function()
	{
		let disableRestApiExclude = document.querySelector( '#disable_rest_api_exclude' );
		let activePlugins         = document.querySelector( '#active-plugins' );
		if ( activePlugins ) {
			let btnExcludeList = activePlugins.querySelectorAll( '.btn-exclude' );
			btnExcludeList.forEach(
				function(btnExclude)
				{
					btnExclude.addEventListener(
						'click',
						function()
						{
							let li    = this.closest( 'li' );
							let group = li.getAttribute( 'data-group' );
							if ( disableRestApiExclude.value === '' ) {
								disableRestApiExclude.value += li.querySelector( 'span' ).textContent;
							} else {
								disableRestApiExclude.value += String.fromCharCode( 10 ) + li.querySelector( 'span' ).textContent;
							}
							li.parentNode.removeChild( li );

							// 同じグループの項目がなくなったらグループ見出し（-- テーマ -- / -- プラグイン --）も非表示にする
							if ( group && activePlugins.querySelectorAll( 'li[data-group="' + group + '"]:not(.exclude-group-label)' ).length === 0 ) {
								let groupLabel = activePlugins.querySelector( 'li.exclude-group-label[data-group="' + group + '"]' );
								if ( groupLabel ) {
									groupLabel.parentNode.removeChild( groupLabel );
								}
							}
						}
					);
				}
			);
		}
	}
);

/**
 * 警告メッセージの「閉じる」ボタンの処理
 */
document.addEventListener(
	'click',
	function(event)
	{
		let closeButton = event.target && event.target.closest ? event.target.closest( '#cloudsecure-wp-security .warning-box-close' ) : null;
		if ( closeButton && closeButton.parentNode && closeButton.parentNode.parentNode ) {
			closeButton.parentNode.parentNode.removeChild( closeButton.parentNode );
		}
	}
);
