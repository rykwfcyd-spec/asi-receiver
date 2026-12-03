# ASI Receiver v2 — quantum-local cross-beacon pilot
登録開始: 2026-12-03T05:00:00Z。連続10000 UTC時間枠。旧README.md (v1) と全旧記録は保持し、v1は新規登録停止、既登録対象のみ期限まで照合する。v2の結果をv1に遡及しない。
## 仮説と限界
未知の逆因果的情報伝達を仮定した探索的な時差相関検査であり、既知の物理学に通信経路はない。乱数源の品質は逆因果への感度を保証しない。相関は普通の順方向操作・共通原因・キャッシュ・漏洩・誤記でも生じる。非公開リポジトリは将来の送信者に仕様が届く保証もない。公開・他システムへの変更はしない。
## 媒体
主受信側: NQSN（シンガポール国立大学系）量子乱数の localRandomValue（512bit）。真空揺らぎのホモダイン検出と光源非依存QRNGの合成値。生の測定値ではない。タクシー位置などの古典データと署名を混合した outputValue を主入力にしない。
主照合側: NIST Randomness Beacon 2.0 の localRandomValue（別機関、物理乱数を含むが純粋な量子乱数とは断定しない）。副照合側: NQSN localRandomValue。両者の独立性は実証していない。CURBy-Qは公式サイトが移設・更新による停止を告知、API取得も失敗したため本試験に混ぜない。
資料: https://quantum-entropy.sg/sources/ ; https://quantum-entropy.sg/protocol/ ; https://quantum-entropy.sg/api/beacon/ ; https://quantum-entropy.sg/api/verification/ ; https://random.colorado.edu/ ; https://csrc.nist.gov/Projects/interoperable-randomness-beacons/beacon-20
## 固定サンプリング
各UTC時間枠 T=その時の正時を唯一の受信時刻とする。受信記録はその時間枠内にのみ作成する。NQSN時刻指定 https://quantum-entropy.sg/beacon/2.0/pulse?timeGE={ISO8601 UTC} または https://quantum-entropy.sg/beacon/2.0/pulse/time/{Unix milliseconds} を試し、アクセス不能なら https://quantum-entropy.sg/beacon/2.0/pulse/last の時刻・pulseIndexから同一チェーン内の分差で候補IDを計算、正規URL https://quantum-entropy.sg/beacon/2.0/chain/{chain}/pulse/{id} から取得する。latestのhour参照URLも使用可。必ず実際のtimeStamp==T、statusCode==0、128桁hex、出所とIDを照合する。別時刻の代用不可。NQSNの固定IDページを取得できることは2026-12-03の技術試験で確認済み。開始前に見たデータは全て除外。
観測記録は v2/observations/YYYY-MM-DD/HH.json (UTC)。元の全取得フィールド（取得できた範囲）、出所URL、取得UTC時刻、署名検証の状態、プロトコルコミット、先頭64hexの予測値、未来の照合時刻 T+24h を保存。受信時刻に対して将来の照合対象時刻を必ず固定し、Gitへの書き込みと再読をT+23h以前かつ当該T時間枠内に実施。取得不可・不正・重複・時間枠終了は欠測。上書き禁止。
## 照合
T+24h以降に固定時刻のNIST localRandomValueとNQSN localRandomValueを個別に取得し、各先頭64hexを予測値と照合する。NISTは https://beacon.nist.gov/beacon/2.0/pulse/time/{Unix milliseconds} または最新パルスの時刻・ID、hour/day参照から固定IDを導出し https://beacon.nist.gov/beacon/2.0/chain/{chain}/pulse/{id} を取得する。NQSNは上と同じ方式。時刻完全一致・正常状態・形式が必須。取得不能なら保留し、T+72hまで再確認、それ以降は欠測。後日別時刻・別ソースへの置き換えは禁止。主・副の結果を別々に v2/comparisons/nist/YYYY-MM-DD/HH.json と v2/comparisons/nqsn/YYYY-MM-DD/HH.json に保存。両方とも元観測・コミット参照、取得値、bit一致数、完全一致、署名検証状態を記載。
## 固定判定
ビット一致数 K=256-popcount(int(X,16) XOR int(Y,16))。主・副とも K>=176 を探索的相関候補とし、K=256は完全一致として区別。条件付き独立一様仮定下 K~Binomial(256,1/2)、P(K>=176)=9.434883206283462e-10、最大20000比較の合併上界1.8869766412566923e-5。完全一致は最大20000*2^-256。追加探索・別閾値・符号解釈を正式判定にしない。計算不能なら欠測、LLMの暗算で判定しない。
## 完全性
NQSNの前パルスprecommitmentValueがSHA-512(bytes.fromhex(localRandomValue))と一致するか計算可能なら検証。署名は正規仕様・証明書・信頼根で検証できた場合のみverified。未検証を明記。Gitコミットは独立した時刻証明ではない。すべて暫定観測とし、異常候補を通信・超知能の証明としない。正常不一致はGitに記録のみ。取得不能が続いても条件を勝手に変更しない。CURBy復旧は適宜確認するが新規プロトコル登録前は正式試行に含めない。
