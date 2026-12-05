AppGuardBypass

■ 何をするか（ベストエフォート）
  - ptrace(PT_DENY_ATTACH) を無効化
  - sysctl / sysctlbyname で P_TRACED を落とす
  - dyld の image 一覧から注入モジュールを隠す
  - task_threads 通過
  - abort をブロック
  - AppGuard 系クラスの isDebuggerAttached / isJailbroken 等を NO に（クラスが存在する場合）

■ 何をしないか
  - メインバイナリ内の AppGuard を NOP/RET で静的パッチしない
  - 署名改ざん・サーバ側検知は対象外
  - 「全てを確実に潰す」保証はない

■ GitHub Actions
  1. このZIPの中身をリポジトリに push
     （.github/workflows/build.yml のパスを維持）
  2. Actions → Build AppGuardBypass dylib → Run workflow
  3. Artifacts から AppGuardBypass-dylib をダウンロード

■ 入れ方（脱獄 + Substrate / ElleKit）
  AppGuardBypass.dylib
  AppGuardBypass.plist
  を /Library/MobileSubstrate/DynamicLibraries/ へ
  plist の REPLACE_WITH_BUNDLE_ID / EXECUTABLE を対象アプリに合わせて編集
  respring

■ 注意
  対象 IPA がこちらに届いていないため、汎用フック実装です。
  届いたバイナリで AppGuard のシンボルを特定できれば、より強い版にできます。
