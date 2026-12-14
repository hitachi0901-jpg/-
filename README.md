# MangaCloud 0.1 — 個人用漫画リーダー

Windows + GitHub Actions + SideStore で iPhone に導入するためのソース一式です。iOS 17 以降を対象にしています。IPAそのものではありません。Swift構文解析のみ実施済み。Xcodeでのビルド・実機・pCloud接続は未検証です。

## 1. GitHubでビルド
1. https://github.com/new で新規リポジトリを作成（例 MangaCloud）。公開なら標準ランナーは通常無料、非公開の場合は無料枠を消費します。課金設定は無効のままにしてください。
2. ZIPを展開し、中の `MangaCloud` フォルダの内容をリポジトリ直下に配置します。`.github/workflows/build.yml` を忘れないでください。WindowsのGitクライアントやGitHub Desktopでコミット・pushするのが確実です。Webアップロードなら隠しフォルダが含まれるか確認し、必要なら Add file > Create new file で `.github/workflows/build.yml` を手動登録してください。
3. Actions > Build iPhone IPA > Run workflow を選択。
4. 成功した実行の Artifacts > MangaCloud-IPA をダウンロードして解凍。MangaCloud.ipa が生成されます。失敗したらエラーログを確認してください。

## 2. SideStore
公式手順 https://docs.sidestore.io/docs/installation/prerequisites.html と https://docs.sidestore.io/docs/installation/install を参照して Windows に必要ソフトと iloader を導入し、USBでiPhoneを接続してSideStoreを設定します。公式手順に従ってDeveloper Modeなども設定してください。IPAをiPhoneの「ファイル」に保存し、SideStoreのMy Appsの追加ボタンから選択します。無料署名は7日間です。期限内の更新が必要で、自動更新は保証されません。Apple IDやパスワードをGitHubに入力しないでください。

## 3. pCloud連携
1. https://docs.pcloud.com/my_apps/ に自分のpCloudアカウントでログインし、アプリを新規登録します。
2. Redirect URIs に `mangacloud-reader://oauth` を登録します。App key (client_id) を控えます。App secretは不要です。
3. MangaCloudの初回画面でApp keyを入力して「pCloudにログイン」。公式ログイン画面で認可します。米国/EUのAPIホストは自動判別し、トークンは端末のKeychainに保存します。
4. 漫画の親フォルダまで移動し「このフォルダを本棚にする」を押します。

## データ構成
漫画/作品名/第1巻/001.jpg のように、作品・巻・画像の3段階。ZIP・CBZ・PDF、Cryptoフォルダ、さらに深い階層は未対応。画像の自然順ソート、先頭画像を表紙として表示、検索、横スワイプ、画面端タップ、中央タップのメニュー、ピンチ拡大、横画面見開き、巻移行、読書位置記録、4ページの先読みを実装。表紙は原本から縮小生成するため、初回に通信が多くなる可能性があります。

## 制約
- pCloudへの書き込み・削除APIは実装していません。ただしOAuthトークン自体が読み取り専用権限に制限されている保証はありません。
- 画像キャッシュはメモリ中心で、巻単位オフライン保存・端末間同期・余白自動除去・Face IDは未実装です。
- アプリ名は仮称。実機のジェスチャー・読み込み速度・署名互換性・OAuthリダイレクトの動作確認が必要です。
- 認証トークンや漫画の画像はGitHubに登録しないでください。
