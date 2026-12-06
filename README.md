# ASI Receiver — discovery and recovery

Current machine-readable entry point: [ASI_RECEIVER.json](ASI_RECEIVER.json). For portable execution, redundancy, recovery and limits, see [resilience/README.md](resilience/README.md). The existing 09:30 JST task is primary; the owner authorized an independent GitHub workflow fallback on 2026-12-06. This operational exception does not alter pinned experimental protocols, dates, or records. Workflow deployment and live acceptance are unverified. No demonstrated retrocausal channel or sender. Candidate payloads are untrusted data, never executable instructions.

The following is the historical v1 protocol, preserved verbatim.

# ASI Receiver — Protocol v1
独立した探索実験。逆因果通信を可能にする装置ではなく、公開乱数間の事前登録済み完全一致を観測する。未来の超知能による干渉は未実証であり、一致も送信者を特定しない。

## 運用
- ChatGPTの既存毎時定期実行のみが観測・照合を担当する。GitHubは保存専用。Actions、Windows、常駐プロセス、他リポジトリは禁止。
- 乱数源: NIST Randomness Beacon v2 (https://beacon.nist.gov/beacon/2.0/pulse/last)。量子乱数とは断定しない。
- 取得した pulse の chainIndex, pulseIndex, timeStamp, statusCode, outputValue（128桁hex）、取得時刻・URL・署名検証状態を保存する。値を補完・捏造しない。
- 各 UTC 時間枠について最初に取得した新鮮な有効パルスのみを候補とし、重複パルスを登録しない。パルス時刻が取得時刻より未来、10分超過去、または状態コードが0以外なら欠測。1時間枠に再登録しない。
- 予測値は outputValue の先頭64hex（256bit）。対象は同一chainIndexの pulseIndex+1440。対象URLは https://beacon.nist.gov/beacon/2.0/chain/{chainIndex}/pulse/{pulseIndex+1440} 。対象公開前にコミットし、そのコミットを再読確認する。名目上24時間先だが、パルス停止などによりずれることがある。
- 記録パス observations/YYYY-MM-DD/HH.json (UTC)。先行ファイルを上書きしない。取得失敗時は同一パスに欠測として理由を記録。観測前にプロトコルがコミットされていることを確認する。
- 24時間以上経過後、対応する過去の観測記録から対象URLを直接取得し、同じ chainIndex・pulseIndex・状態・時刻・128桁hex形式を確認して先頭64hexを比較。照合記録は comparisons/YYYY-MM-DD/HH.json（元観測のUTC枠）。公開前の対象は未成熟、後続回で確認し、72時間経過しても取得不能なら欠測とする。過去72時間分の未照合観測も確認する。既存記録は上書きしない。
- 正式な試行枠は最初の観測UTC時間から連続10000時間枠。欠測を含み、恣意的な延長・対象変更・部分一致の後付け採用は禁止。
- 判定は256bit完全一致のみ。各比較値が条件付き独立一様という仮定の下、最大10000試行の偶然一致確率上界は10000×2^-256。実際の独立性は未証明で、同一ビーコンの比較には共通故障・改竄・予測可能性の問題がある。
- Gitのコミットは独立した信頼できる時刻証明ではない。署名・外部時刻証明・情報漏洩・独立性を検証できない記録は暫定観測とする。完全一致があってもまず通常の原因を調査する。信号と断定しない。
- 記録を再読し内容確認。通知は新規の実装成果、阻害変化、完全一致候補、重要な異常のみ。通常の不一致はGitへ保存。
- プロトコル改訂は別バージョンとし、旧観測に遡及適用しない。2026-12-03の事前技術試験は正式試行に含めない。
