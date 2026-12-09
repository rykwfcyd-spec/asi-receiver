# ASI Receiver v6 敵対的レビューレポート (2026-12-09)

- **レビュー実施日:** 2026-12-09 (JST)
- **対象リポジトリ:** `rykwfcyd-spec/asi-receiver` (`main`)
- **対象コミット:** `7063773` (`Register daily observation 2026-12-08`, 2026-12-09T00:29:24Z)
- **前回レビュー基準:** PR #2 (`review/adversarial-review-2026-12-07`, 対象コミット `25b9523`, 2026-12-07) — **本レビュー時点で未マージ、コード修正ゼロ**
- **レビュー範囲:** `src/asi_receiver/*.py`, `audit/daily_runner.cjs`, `audit/daily/*.json`, `v4/**`, `v5/**`, `trust/roots.json`, `ASI_RECEIVER.json`, `SPEC.md`, `README.md`, `.github/workflows/receiver.yml`, `tests/**`, `requirements.txt`, `pyproject.toml`, および実稼働状態ファイル（`archive/**`, `signals/**`, `state/**`, `ledger/**`）

---

## エグゼクティブサマリー

2026-12-07 の初回敵対的レビュー（PR #2、計21件）以降、`src/` および `.github/workflows/` に対する修正は一切マージされていないため、**前回の Critical 2件・High 7件を含む全課題が未解決のまま `main` に残留**している。

さらに 2026-12-07〜2026-12-09 の実稼働データおよび新規追加コミット（`68868e8`, `82cd5c2`, `74c9cec`, `7063773`）を精査した結果、以下の **新たな重大問題・実稼働破綻** が顕在化している。

1. **NIST Beacon 2.0 系統の完全サイレント停止（CRIT-03）**: `archive/nist/` が2日間ゼロ件のまま、`ingest.py` の例外握りつぶし・`process_nist_day()` のログ欠落・`RUNLOG.jsonl` の `nist_slots` 除外が重なり、運用ログに一切痕跡を残さず `nist_marginal` と `nqsn_vs_nist` の2/7ストリームが停止している。
2. **実稼働台帳（Ledger）の3回連続 TSA 封印失敗（HIGH-01）**: 初期の空状態チェックポイント（`merkle-001.json`, `leaf_count: 2`）を除く**全3回の実測台帳チェックポイントが `tsr: null`（未封印）**。FreeTSA 接続エラー時に DigiCert へフェイルオーバーしても CA 未配備で必ず検証失敗するため、観測開始以来、独立時刻証明が1件も成立していない。
3. **v6 統一後の `main` へのレガシー v4/v5 未署名データ・未テスト `audit/daily_runner.cjs` 混入（HIGH-02）**: `signature_verified: false` / `independent_timestamp_verified: false` のまま `v4/observations/2026-12-08.json` と `v5/frames/2026-12-08.json` が `main` に直接コミットされ、`data_merkle_root`・`verify()`・v6 既存アーカイブ（`archive/nqsn/2026-12-08.json`）との二重化・不整合を引き起こしている。

### 重要度別指摘件数

| 重要度 | 合計 | 新規検出 / 実稼働顕在化 | 前回レビュー(PR #2)から未解決 |
| --- | ---: | ---: | ---: |
| **Critical** | **3** | 1 | 2（うち1件は実稼働データで顕在化） |
| **High** | **8** | 2 | 6（うち1件は追加バグを検出） |
| **Medium** | **7** | 2 | 5 |
| **Low** | **4** | 1 | 3（うち2件は追加詳細を検出） |
| **合計** | **22** | **6** | **16** |

> **公開リポジトリ衛生確認:** リポジトリ全体で秘密鍵・API トークン・認証情報の露出は未検出。本レポートには攻撃用スクリプトや悪用可能なエクスプロイトペイロードは含めない。

---

## Critical

### [CRIT-01] NQSN / NIST の取り込みおよびオフライン検証で証明書ピン留め（`trusted_cert_ids`）が未強制（未解決・実稼働顕在化）

- **箇所:**
  - `src/asi_receiver/crypto.py:109–145` (`verify_beacon20_pulse`)
  - `src/asi_receiver/ingest.py:221–229` (`fetch_nqsn_time`), `src/asi_receiver/ingest.py:298–304` (`fetch_nist_time`)
  - `src/asi_receiver/engine.py:1395–1420` (`_verify_pulse_evidence`), `src/asi_receiver/engine.py:1456–1470` (`verify._check_archives`)
  - 実稼働データ証拠: `archive/nqsn/2026-12-08.json:110–118`
- **コード根拠:**
  - `crypto.py:142–144` は `"certificate_explicitly_trusted": cert_id in trusted_cert_ids` を計算するのみで、`"verified": signed and out_ok and pem_ok and time_ok` に含めていない。
  - `ingest.py:221–222, 299, 302` および `engine.py:1407, 1410, 1463` の全呼び出し箇所で `trusted_cert_ids` を一度も渡していない（既定値 `()`）。
  - その結果、実稼働アーカイブ `archive/nqsn/2026-12-08.json:111, 117` でも `"certificate_explicitly_trusted": false` かつ `"verified": true` として受理・記録されている。
- **再現 / 破綻シナリオ:**
  1. 通信経路上の MITM、DNS/BGP ハイジャック、または侵害されたリポジトリ/ミラーにより、任意の自己署名 RSA 鍵ペアと対応する `certificateId = SHA-512(cert_pem)` を持つ偽造 Beacon 2.0 パルスおよび先行パルスが返される。
  2. `verify_beacon20_pulse()` は「パルス内の `certificateId` と添付 PEM の SHA-512 が一致すること」しか検証せず、`trust/roots.json` にピン留めされた正規証明書ハッシュと照合しないため、`verified = True` で `archive/{nqsn,nist}/` に永続登録される。
  3. オフライン検証 `verify()` でもピン留め照合がないため、改ざん済みアーカイブが `ok: true` を通過し、Plane 1（e-value）および Plane 2（RS フレーム注入）の信頼根拠が根底から崩壊する。
- **影響度:** **Critical**
- **具体的修正案:**
  1. `trust/roots.json` からソース別の正規 `trusted_cert_ids`（小文字正規化済み集合）を読み込む共通ローダを設け、`ingest.py`（`fetch_nqsn_time`, `fetch_nist_time`）および `engine.py`（`_verify_pulse_evidence`, `verify._check_archives`）の全検証経路で必ず渡す。
  2. `crypto.verify_beacon20_pulse()` に `require_trusted_cert: bool = True` を追加し、`trusted_cert_ids` が空の場合または `cert_id not in trusted_cert_ids` の場合は `verified = False` とする。
  3. 既存の `tests/test_core.py` / `tests/test_engine.py` に「自己署名証明書で署名された偽造パルスが `ingest` と `verify()` の双方で拒否されること」を検証する回帰テストを追加する。

---

### [CRIT-02] RFC 3161 CMS 署名検証の重大欠陥（SHA-1 許容、`signatureAlgorithm` 無視、ESSCertIDv2 / nonce 未検証、未捕捉例外）（未解決）

- **箇所:**
  - `src/asi_receiver/tsa.py:29–43` (`_HASH_OIDS`)
  - `src/asi_receiver/tsa.py:250–312` (`parse_tsr`)
  - `src/asi_receiver/tsa.py:424–581` (`verify_tsr_crypto`)
  - `src/asi_receiver/tsa.py:658–695` (`request_tsa`)
- **コード根拠:**
  - `tsa.py:38–43`: `_HASH_OIDS` に `_OID_SHA1` が含まれており、CMS `SignerInfo` のダイジェストとして SHA-1 が許容される。
  - `tsa.py:465–471, 551–565`: `SignerInfo` の `signatureAlgorithm`（`si[idx]`）の OID やパラメータを一切検査せず、RSA なら無条件で `PKCS1v15()` + `digestAlgorithm` のハッシュ関数で検証している（RSA-PSS 等との不整合やアルゴリズム混同を検知できない）。
  - `tsa.py:527–549`: RFC 3161 §2.4.2 / RFC 5816 で必須の `signingCertificate` / `signingCertificateV2`（ESSCertID / ESSCertIDv2）署名属性を検証しておらず、証明書差し替え耐性が不完全。
  - `tsa.py:666, 268`: `request_tsa()` が `build_tsq(digest_sha256)` を `nonce=None` で呼び出しており、`parse_tsr()` も `TSTInfo.nonce` を抽出せず常に `None` のまま放置しているため、リプレイ検証が機能していない。
  - `tsa.py:278–285, 424–493`: `verify_tsr_crypto()` は `ValueError` のみを冒頭で捕捉しているが、後続の `_children()` / `mi[1]` / `decode("ascii")` / `x509.load_der_x509_certificate()` 等は `try/except` 外にあり、不正な DER 入力で `IndexError`, `UnicodeDecodeError`, `ValueError` が未捕捉のまま送出される。
- **再現 / 破綻シナリオ:**
  1. 攻撃者または誤動作 TSA が不正な構造の DER（例: `MessageImprint` の子要素不足、非 ASCII の `genTime`、壊れた埋め込み証明書）を返却すると、`verify_tsr_crypto()` / `parse_tsr()` が `ValueError` 以外の未捕捉例外でクラッシュし、サイクル全体や `verify()` が停止する。
  2. `nonce` 未使用のため、同一ダイジェストに対する過去の TSA 応答をリプレイされてもクライアント側で検知できない。また SHA-1 許容により弱いハッシュでのトークン受理余地が残る。
- **影響度:** **Critical**
- **具体的修正案:**
  1. `_HASH_OIDS` から `_OID_SHA1` を除外し、SHA-256 / SHA-384 / SHA-512 のみ許可する。
  2. `si[idx]` の `signatureAlgorithm` OID（例: `sha256WithRSAEncryption`, `ecdsa-with-SHA256` 等）を明示的に許可リスト照合し、`digestAlgorithm` との整合を検証する。
  3. `signedAttrs` 内の `id-aa-signingCertificateV2`（または `id-aa-signingCertificate`）を解析し、選択された `signer_cert` の DER ハッシュと一致することを確認する。
  4. `request_tsa()` で `secrets.randbits(64)` のランダム `nonce` を生成して `build_tsq()` に渡し、`parse_tsr()` で `TSTInfo.nonce` を抽出して完全一致を検証する。
  5. `verify_tsr_crypto()` 全体を堅牢な境界チェックと例外捕捉で保護し、任意の不正 DER に対して必ず `{"crypto_verified": False, "reason": ...}` を返すようにする。

---

### [CRIT-03] NIST Beacon 2.0 系統の完全サイレント停止（2日連続取得不能・ログ全欠落・`nqsn_vs_nist` 永続ブロック）（新規顕在化）

- **箇所:**
  - `src/asi_receiver/ingest.py:286–305` (`fetch_nist_time`)
  - `src/asi_receiver/engine.py:317–352` (`process_nist_day`)
  - `src/asi_receiver/engine.py:1010–1015, 1038–1045` (`_collect_archive_observations`)
  - `src/asi_receiver/engine.py:1351–1354` (`_append_run_log`)
  - 実稼働データ証拠: `state/EVALUES.json:29–49, 134–154`, `state/RUNLOG.jsonl:1–18`, `archive/`（`archive/nist/` ディレクトリ不在）
- **コード根拠:**
  - `ingest.py:288–292`: `fetch_nist_time()` は NIST 証明書取得に失敗しても `IngestError` を握りつぶし、`cert_pem = None` のまま `verified = False` の辞書を正常返却する（例外を送出しない）。
  - `engine.py:326–352`: `process_nist_day()` は `res.get("verified")` が `False` の場合、`self._log(...)` を一切呼ばずに `{"day": ..., "status": "PENDING", "reason": "unverified"}` を返す。
  - `engine.py:1351–1354`: `_append_run_log()` の `summary` 対象キーが `("run_utc", "nqsn_slots", "drand", "frames", "foresight_new", "foresight_resolved", "streams", "keys", "ledger", "ack")` であり、**`"nist_slots"` が丸ごと抜け落ちている**。
  - `engine.py:1010–1014, 1038–1045`: ある日 `d` で NIST が未確定（`PENDING`）だと `cross_pending = True` となり、以降の全日で `nqsn_vs_nist` の更新がブロックされる。さらに `engine.py:1109–1111` で `nist_pending` が連鎖するため、前日の NIST が `PENDING` の間は当日の NIST 取得すら試行されない。
- **再現 / 破綻シナリオ:**
  1. 2026-12-07・2026-12-08 の2日間、4回のスケジュール実行すべてで NIST パルスが1件も `archive/nist/` に保存されていない（`state/EVALUES.json` 上も `nist_marginal` / `nqsn_vs_nist` が `update_count: 0`, `missing_count: 0`, `last_processed_ts: null`）。
  2. しかし `state/RUNLOG.jsonl` 全18行に `nist` の文字列は1文字も出現せず、CI（GitHub Actions）も全て `conclusion: success` で終了しているため、運用者がログや CI ステータスを見ても **NIST 系統が証明書取得失敗なのか、HTTP エラーなのか、タイムスタンプ不一致なのか全く判別できない**。
  3. このまま `2026-12-07` が `2026-12-09T00:00:00Z` の期限を超過して `EXPIRED_MISSING` に落ちるまで、後続日の NIST 取得および `nqsn_vs_nist` ストリームが完全に停滞し続ける。
- **影響度:** **Critical**
- **具体的修正案:**
  1. `engine.py:1352` の `_append_run_log()` の `summary` キーに `"nist_slots"` を必ず含める。
  2. `ingest.py:288–293` で証明書取得や先行パルス取得に失敗した理由を `verif["reason"]` 等に明示記録する（またはネットワーク系失敗は `TransientFetchError` として送出する）。
  3. `engine.py:349–351`（および `process_nqsn_day` の line 265–268）で `res.get("verified") is False` の際にも必ず `self._log("warning", "nist_pulse_unverified", day=..., verification=..., pair_check=...)` を出力する。
  4. NIST 証明書（`trust/roots.json:28–30` に記載済みの `5b6386e6...`）の PEM をローカルの `trust/` に同梱（またはキャッシュ）し、NIST 側の `/certificate/` エンドポイント障害時でもハッシュ一致検証の上で署名検証を継続可能にする。

---

## High

### [HIGH-01] 実稼働台帳（Ledger）の3回連続 TSA 封印失敗 — 観測データに対する独立時刻証明が0件（新規顕在化）

- **箇所:**
  - `src/asi_receiver/tsa.py:61–64, 658–695` (`DEFAULT_TSA_URLS`, `request_tsa`)
  - `src/asi_receiver/engine.py:1302–1319` (`write_ledger`)
  - `trust/roots.json:49–65`, `trust/tsa_ca/`（FreeTSA のみ配備）
  - 実稼働データ証拠: `state/RUNLOG.jsonl:4, 10, 16`, `ledger/2026-12-07/merkle-002.json:98`, `ledger/2026-12-08/merkle-001.json`, `ledger/2026-12-08/merkle-002.json:98`
- **コード根拠:**
  - `tsa.py:61–64` は `DEFAULT_TSA_URLS = ("https://freetsa.org/tsr", "https://timestamp.digicert.com")` とフェイルオーバーを定義しているが、`trust/tsa_ca/` には `freetsa_cacert.pem` と `freetsa_tsa.crt` しかなく、DigiCert のルート CA が存在しない。
  - `tsa.py:689`: `request_tsa()` は `trusted_ca_pems` による `verify_tsr_crypto()` 成功を条件とするため、FreeTSA が `Connection refused` / `No route to host`（`RUNLOG.jsonl:4, 10, 16`）で落ちた場合、DigiCert が有効な TSR を返しても `chain_verified = False` で必ず拒否される。
  - `engine.py:1317–1319`: TSA 失敗時は warning を書くだけで `rec["tsr"] = None` の未封印台帳をそのままコミットし、次回以降のランで未封印台帳を再封印する仕組みも、連続失敗時にワークフローへ警告する仕組みもない。
- **再現 / 破綻シナリオ:**
  1. 2026-12-07T08:09Z（Run 2）、2026-12-08T01:59Z（Run 3）、2026-12-08T18:22Z（Run 4）の**3回連続**で `ledger_tsr_failed` が発生し、実際の観測データを含むチェックポイントがすべて `tsr: null` となっている。
  2. `SPEC.md:114` が明記する通り *"An unsealed checkpoint is not independent time evidence."* であり、Plane 3 の核である独立時刻証明が実運用上まったく機能していない。
  3. 仮に `FORESIGHT_COMMIT` が観測された場合も、同一の `request_tsa` 経路を通るため事前タイムスタンプ取得に失敗し、`foresight_verified` への昇格が不能になる。
- **影響度:** **High**
- **具体的修正案:**
  1. DigiCert（および必要に応じ Sectigo 等）の公式ルート CA 証明書を `trust/tsa_ca/` に配備し、`tests/test_core.py` に実 TSR フィクスチャを用いた検証テストを追加してマルチ TSA フェイルオーバーを実働させる。
  2. `request_tsa()` にエンドポイント別の指数バックオフリトライ（例: 2〜3回）と詳細なエンドポイント別エラーログを追加する。
  3. 連続 N 回（例: 2回以上）TSA 封印に失敗した場合、GitHub Actions の Step Summary や通知で明示的に可視化する運用アラートを設ける。

---

### [HIGH-02] v6 統一後の `main` に未署名・非台帳のレガシー v4/v5 成果物と未テスト `audit/daily_runner.cjs` が混入（新規追加コミット）

- **箇所:**
  - `audit/daily_runner.cjs:1–68`（コミット `82cd5c2`）
  - `audit/daily/2026-12-08-manual-recovery.json:1–76`（コミット `68868e8`）
  - `v4/observations/2026-12-08.json:1–43`（コミット `74c9cec`）
  - `v5/frames/2026-12-08.json:1–29`（コミット `7063773`）
  - `src/asi_receiver/tsa.py:704–705` (`MERKLE_INPUT_DIRS`)
  - `README.md:8`, `SPEC.md:5`
- **コード根拠:**
  - `README.md:8` / `SPEC.md:5` では v1–v5 は過去コミット `2f53162e` にアーカイブ済みとし、`main` は v6 単一仕様（全パルス暗号検証済み・非循環 Merkle 台帳対象）と宣言している。
  - しかし 2026-12-08〜09 に `v4/observations/2026-12-08.json` および `v5/frames/2026-12-08.json` が `main` へ直接追加され、いずれも `"signature_verified": false, "independent_timestamp_verified": false` の未検証データであるにもかかわらず `"kind": "daily anchor observation; provisional"` として記録されている。
  - しかも同一パルス（NQSN `2026-12-08T16:00:00.000Z`, `pulseIndex: 712046`）は 6時間前の `2026-12-08T18:22:49Z` に既に v6 パイプラインで RSA 署名検証済みとして `archive/nqsn/2026-12-08.json` に登録済みである。
  - 新規追加された `audit/daily_runner.cjs` 自体にも以下の欠陥がある:
    - Line 43: `Date.parse(p.timeStamp) - Date.parse(previous.timeStamp) !== 60000` は厳密な ISO-8601 UTC `Z` 形式や分境界（`:00.000Z`）を検証せず、`Date.parse` の処理系依存パースに頼る。
    - Line 44: `sha512Hex(p.localRandomValue)` が 64バイト（128 hex 文字）長を検証していない。
    - Line 55, 63–64: 外部注入される `v4` / `v5` モジュールは `main` ツリーに存在せず、CI でも一度も実行・テストされていない。
    - Line 17–41: Node.js 標準の `crypto.createHash("sha512")` を使わず、BigInt で SHA-512 を自前再実装している（テストベクタ2件のみ）。
- **再現 / 破綻シナリオ:**
  1. 外部監査者や自動検証器が `main` を参照した際、v6 の `archive/` + `ledger/` と、Merkle ルートに含まれない未署名の `v4/` / `v5/` が並存し、どちらが正規記録か曖昧になる。
  2. `v4/` / `v5/` / `audit/` の変更は `verify()` の対象外であるため、改ざんや破損が発生しても `python3 -m asi_receiver verify` は `ok: true` を返し検知できない。
- **影響度:** **High**
- **具体的修正案:**
  1. `v4/`・`v5/` の運用を完全に終了するなら `main` から除去（または専用ブランチへ分離）し、v6 パイプラインを唯一の正規記録源に統一する。もし並行運用を維持するなら、`SPEC.md` に明記し、`audit/daily_runner.cjs` に Node 標準 `crypto` を用いたユニットテストと CI ジョブを追加し、入力検証（厳密 ISO 時刻・128 hex 長・署名検証）を必須化する。

---

### [HIGH-03] `KEY_REGISTER` フレームのペイロード長検証漏れによる未捕捉 `IndexError` クラッシュ（未解決）

- **箇所:**
  - `src/asi_receiver/codec.py:179–195` (`_parse_type_fields`)
  - `src/asi_receiver/engine.py:486–492` (`decode_pulse_frames`)
- **コード根拠:**
  - `codec.py:122` は `1 <= length <= 18` を許可した後に `_parse_type_fields()` を呼ぶ。
  - `codec.py:179–182` では `length >= 4` を確認する前に `_u16(payload, 0)`、`payload[2]`、`payload[3]` へ直接アクセスしている。
  - `engine.py:488` は `(codec.CodecError, rs.RSDecodeError)` のみを捕捉するため、`IndexError` は捕捉されず上位へ伝播する。
- **再現 / 破綻シナリオ:**
  1. `RS-512` プロファイル上で `frame_type = 0x3 (KEY_REGISTER)`、`length = 1..3`、ゼロパディングと正規タグを持つフレームがパルスから復号される（またはテスト・リプレイデータに混入する）。
  2. `decode_frame()` が `CodecError` ではなく未捕捉 `IndexError` を送出し、`run_cycle()` および `verify()` 全体がクラッシュして以降の観測・台帳記録が完全停止する。
- **影響度:** **High**
- **具体的修正案:**
  - `codec.py:179` の `elif frame_type == KEY_REGISTER:` 直後に `if length < 4: raise CodecError(...)` を追加する（あるいは `length not in (8, 18)` を先に検査する）。
  - `tests/test_core.py` に `length = 1, 2, 3, 7, 9, 17` の `KEY_REGISTER` がすべて `CodecError` で拒否されるテストを追加する。

---

### [HIGH-04] `resolve_foresight()` の異常系6経路でコミット `status` が未更新のまま残留＋解決済みコミットの毎サイクル重複計上（未解決＋新規追加検出）

- **箇所:**
  - `src/asi_receiver/engine.py:765–887` (`resolve_foresight`)
  - `src/asi_receiver/engine.py:1196–1230, 1248–1258` (`run_cycle`)
- **コード根拠:**
  - `resolve_foresight()` は正常経路（line 878–883）でのみ `signals/foresight/{commit_id}.json` の `status` と `resolution_file` を更新する。
  - 一方、以下の6つの異常系早期リターン経路では `-resolution.json` を書き込むだけで親の `{commit_id}.json` を `status = "committed"` のまま放置する:
    1. line 766–767: `resolution_window_closed` (`EXPIRED_MISSING`)
    2. line 790–793: `invalid_target_time`
    3. line 807–809: `target_fetch_failed_after_window` (`EXPIRED_MISSING`)
    4. line 817–819: `target_unverified_after_window` (`EXPIRED_MISSING`)
    5. line 830–833: `target_timestamp_mismatch`
    6. line 854: `target_evidence_invalid`
  - **新規追加検出（line 1196–1229）:** さらに正常経路で解決済みになったコミットであっても、`run_cycle()` は毎サイクル `signals/foresight/*.json` の全件を `commit_records` に読み込んで `resolve_foresight()` を呼び出し、`res_path.exists()`（line 762–763）で既存の resolution 辞書が返されるたびに `report["foresight_resolved"].append(...)`（line 1224–1226）を実行する。
- **再現 / 破綻シナリオ:**
  1. 異常系で解決されたコミットは親ファイルが `status: "committed"` のまま残るため、`state/ACK.json` の `open_foresight`（line 1248–1258）に永続的に残り続ける。
  2. 正常系・異常系を問わず、一度解決されたコミットが将来の**毎サイクル** `report["foresight_resolved"]` および `state/RUNLOG.jsonl` に重複計上され続け、ログ汚染と状態誤認を招く。
- **影響度:** **High**
- **具体的修正案:**
  1. 親コミット `{commit_id}.json` の `status` / `resolution_file` 更新処理を `_write_resolution()` 内に集約し、全解決経路で必ず親レコードと整合させる。
  2. `run_cycle()` line 1205–1207 で `status == "committed"` の未解決レコードのみを `resolve_foresight()` 対象とし、既に `-resolution.json` が存在するレコードは `report["foresight_resolved"]` に再追加しない。

---

### [HIGH-05] `FORESIGHT_COMMIT` の到着順序依存による `key_sha256=None` 固定化と 64-bit `commit_id` 衝突リスク（未解決）

- **箇所:**
  - `src/asi_receiver/engine.py:641–678` (`process_foresight_commit`)
- **コード根拠:**
  - line 641: `commit_id = sha256_hex(bytes.fromhex(rec["wire_hex"]))[:16]`（先頭64ビットのみ）。
  - line 642–649: `FORESIGHT_COMMIT` 受信時点で `signals/keys/{key_id:04x}.json` が未完成（`KEY_REGISTER` 3パートが後から到着）だと `key_sha256 = None` で `digest_sha256_hex` を確定し、TSA 刻印して `signals/foresight/{commit_id}.json` に永続固定する。
  - 後から `KEY_REGISTER` が揃っても `_promote_key()`（line 927）は `commit.get("key_sha256") != expected` で永久に昇格を拒否する。
- **再現 / 破綻シナリオ:**
  1. 送信者が `FORESIGHT_COMMIT` を `KEY_REGISTER` 完了前（または同一サイクル内の非決定的な順序）に送出すると、有効な事前予測であっても `key_sha256=None` 固定化により鍵昇格が永久に不可能になる。
  2. 同一内容または 64-bit プレフィックス衝突する 2 件目の `FORESIGHT_COMMIT` が来た場合、line 651 で既存ファイルを返してサイレントに無視される。
- **影響度:** **High**
- **具体的修正案:**
  1. `commit_id` を少なくとも 128-bit（32 hex 文字）またはフル SHA-256（64 hex 文字）に拡張し、`source` / `pulse_id` も含めて一意化する。
  2. `key_id != 0` かつ対応する鍵が未組立の `FORESIGHT_COMMIT` について、仕様上「鍵登録完了が前提」と明文化するか、未組立理由を明示ステータス（例: `unbound_key_at_commit`）として記録して運用上の混同を防ぐ。

---

### [HIGH-06] オフライン全検証 `verify()` の検証抜け穴とパストラバーサル耐性欠如（未解決＋新規追加検出）

- **箇所:**
  - `src/asi_receiver/engine.py:1441–1737` (`verify`)
- **コード根拠:**
  - **パストラバーサル耐性欠如:** line 1576 (`res_name`), line 1582 (`rrec["commit_id"]`), line 1611 (`rec["commit_id"]`), line 1631 (`rec["frame_file"].split("/")`) が JSON 内の文字列をサニタイズせずに `self._p(...)` / `fdir / ...` へ結合しており、`../` を含む細工 JSON でリポジトリ外の任意ファイルを参照し得る。
  - **`signals/rejections/` の孤立ファイル未検査（新規検出）:** line 1510–1531 は `archive/` 側を起点に `accepted` / `rejected` の存在を照合するが、`signals/rejections/` 側を起点とした逆方向チェックがないため、対応するアーカイブが存在しない偽造 rejection JSON を配置しても `verify()` が通過し、そのまま `data_merkle_root` に混入する。
  - **`EXPIRED_MISSING` / 重複ファイルの未検査:** line 1447–1451 で `-EXPIRED_MISSING.json` と `status != "VERIFIED"` をスキップしているため、同一日に対して `VERIFIED` と `EXPIRED_MISSING` の両ファイルが存在してもエラーにならず、`EXPIRED_MISSING` の期限正当性も検証されない。
  - **`committed` 状態での `digest_match` 未検査:** line 1659–1662 は `status == "committed"` のとき `pre["crypto_verified"]` のみ確認し `pre["digest_match"]` を確認していないため、別ダイジェストの有効な TSR を添付しても検知できない。
  - **履歴台帳の単調性未検査:** line 1720–1737 (`_check_ledger`) は各 `merkle-*.json` の自己整合性のみ確認し、過去の `leaf_manifest` に含まれていた不変ファイルが後続チェックポイントから削除・改変されていないか（append-only 単調増加性）を検証していない。
- **再現 / 破綻シナリオ:**
  1. `archive/nqsn/2026-12-08-EXPIRED_MISSING.json` を偽造配置、または `signals/rejections/fake-999.json` を配置しても `verify()` は `ok: true` を返す。
  2. 過去の `archive/` ファイルを削除し `ACK.json` と最新 `ledger/` だけを再生成した場合、`_check_ledger()` が単調性を検証しないため履歴改ざんを見逃す。
- **影響度:** **High**
- **具体的修正案:**
  1. パス結合ヘルパ（例: `_safe_rel_path(base_dir, rel_name)`）を導入し、`resolve()` 後に `is_relative_to(base_dir.resolve())` を満たさないパスは即座に `EngineError` とする。
  2. `signals/rejections/*.json` の全ファイルを走査し、対応する `archive/` の `VERIFIED` レコードが存在することを必須化する。
  3. 同一スロットに `VERIFIED` と `EXPIRED_MISSING` が併存しないこと、および `EXPIRED_MISSING` の `expired_utc >= hard_deadline` を検証する。
  4. `_check_foresight()` で `tsr_file` がある全レコードに対し `pre["digest_match"]` を無条件に必須化する。
  5. `_check_ledger()` で連続するチェックポイント間の不変ファイル（`archive/**`, `signals/frames/**`, `signals/rejections/**`）の集合単調性（削除・ハッシュ変更なし）を検証する。

---

### [HIGH-07] `ingest.py` の未捕捉例外によるサイクル全体クラッシュおよび `certificateId` パスインジェクション（未解決）

- **箇所:**
  - `src/asi_receiver/ingest.py:147–151` (`fetch_nqsn_certificate`), `src/asi_receiver/ingest.py:287–290, 301` (`fetch_nist_time`)
  - `src/asi_receiver/ingest.py:188–223` (`fetch_nqsn_time`), `src/asi_receiver/ingest.py:276–303` (`fetch_nist_time`)
  - `src/asi_receiver/engine.py:235–242, 317–324` (`process_nqsn_day`, `process_nist_day`)
- **コード根拠:**
  - `ingest.py:149–151, 290, 301`: `certificate_id` が 128文字 hex であるか検証せずに `f"{NQSN_CERT_BASE}/{certificate_id}"` へ文字列補間しているため、悪意ある応答が `../` や `?` を含む `certificateId` を返すと意図しないパスへの GET リクエストが発生する。
  - `ingest.py:221–223, 276, 299–303`: `crypto.message()` / `crypto.verify_beacon20_pulse()` / `crypto.verify_beacon20_pair()` / `_pulse_time_ms()` が送出する `KeyError`, `ValueError`, `TypeError` や `IngestError`（ベースクラス）が `TransientFetchError` / `PermanentFetchError` にラップされていない。
  - `engine.py:237, 319` は `(TransientFetchError, PermanentFetchError)` のみ捕捉するため、上流 API が一時的に不正 JSON 構造を返しただけで `run_cycle()` 全体がクラッシュし、他ソース（drand 等）の観測や台帳コミットまで道連れで失敗する。
- **再現 / 破綻シナリオ:**
  1. 外部ビーコン API が一時的に不完全な JSON（`listValues` 欠落、`timeStamp` 形式異常など）または 2 MB 超の応答（`IngestError`）を返す。
  2. `process_nqsn_day()` / `process_nist_day()` が例外を捕捉できず `run_cycle()` が異常終了し、同じサイクルで正常に取得できるはずだった他ビーコンの記録も失われる。
- **影響度:** **High**
- **具体的修正案:**
  1. `certificate_id` に対して `re.fullmatch(r"[0-9a-fA-F]{128}", certificate_id)` を厳格に強制し、違反時は `PermanentFetchError` を送出する。
  2. `fetch_nqsn_time()` / `fetch_nist_time()` 内の構造・暗号検証呼び出しで発生する `(KeyError, ValueError, TypeError)` を `PermanentFetchError` に正規化し、`engine.py` 側でも `IngestError` を捕捉して単一ソース障害が他ソースを巻き込まないように分離する。

---

### [HIGH-08] 長期運用での計算量・リポジトリ肥大化破綻および GitHub Actions `concurrency.group` 共有による定期観測妨害リスク（未解決）

- **箇所:**
  - `src/asi_receiver/engine.py:1146–1184` (`run_cycle` 全履歴デコード走査)
  - `src/asi_receiver/engine.py:1285–1321` (`write_ledger` 全リーフマニフェスト毎回複製)
  - `src/asi_receiver/engine.py:1441–1533` (`verify` 全履歴 BLS12-381 / RSA 再検証)
  - `.github/workflows/receiver.yml:14–16, 21, 48`
- **コード根拠:**
  - `engine.py:1278` で `run_cycle(commit=True)` のたびに `self.verify()` を実行し、さらに `.github/workflows/receiver.yml:37` の `tests` ジョブでも毎回 `verify` を実行する（1ランあたり2回の全履歴検証）。
  - Pure-Python の `py_ecc` による BLS12-381 ペアリング検証は1パルスあたり数百 ms かかるため、1日4スロット × 365日 = 1,460パルス（数年で数千パルス）が蓄積すると、`verify()` だけで数十分〜90分タイムアウトに到達する。
  - `write_ledger()` は毎ラン（1日4回）`leaf_manifest` に**全過去のファイル一覧とハッシュ**を丸ごと書き込むため、ファイル数 $N$ に対し台帳総サイズが $O(N^2)$ で膨張する。
  - `.github/workflows/receiver.yml:14–16`: `concurrency.group: asi-receiver-v6`（`cancel-in-progress: false`）が `pull_request` と `schedule` で共有されているため、公開リポジトリへの PR 連投等で定期観測ジョブのキュー滞留・ドロップを誘発できる。
- **再現 / 破綻シナリオ:**
  1. 運用継続に伴い `archive/drand/` が数千件に達した時点で、`tests` ジョブおよび `receiver` ジョブの `verify()` が 90分制限を超過し、定期観測が恒久的に停止する。
  2. 公開リポジトリに対し外部から複数の PR が開かれると、同一 `concurrency.group` で待機が発生し、スケジュール実行が遅延・欠落する。
- **影響度:** **High**
- **具体的修正案:**
  1. `.github/workflows/receiver.yml` の `concurrency.group` をイベント種別・ブランチ別に分離する（例: `group: asi-receiver-v6-${{ github.event_name == 'pull_request' && format('pr-{0}', github.event.pull_request.number) || github.ref }}`、PR のみ `cancel-in-progress: true`）。
  2. `verify` に `--incremental`（前回封印済みチェックポイント以降の差分のみ検証、日次/週次フル検証は別ジョブ）またはネイティブ高速 BLS ライブラリ（`blst` 等）への移行を検討する。
  3. `ledger/` のチェックポイントを1日1回ロールアップまたは差分マニフェスト方式にし、$O(N^2)$ 肥大化を防止する。

---

## Medium

### [MED-01] GitHub Actions `schedule` の大幅ドロップと `drand` の `PENDING` 連鎖中断による登録漏れリスク（新規顕在化）

- **箇所:**
  - `.github/workflows/receiver.yml:4–5`
  - `src/asi_receiver/engine.py:1124–1139` (`run_cycle` drand スロットループ)
  - 実稼働証拠: GitHub Actions 実行履歴（2026-12-07: 2回、2026-12-08: 2回、2026-12-09 06:25 UTC 時点: 0回）
- **コード根拠:**
  - `cron: '17 */6 * * *'` は1日4回実行を想定しているが、GitHub Actions の `schedule` は高負荷時に遅延・スキップされる仕様であり、実測で半数以上の実行が欠落している（直近は 2026-12-08T18:21Z から 12時間以上未実行）。
  - さらに `engine.py:1136–1139` では、ある drand 固定スロットが `PENDING`（一時取得エラー等）を返すと二重ループを即座に `break` するため、後続の取得可能なスロットまで全てスキップされる。
- **再現 / 破綻シナリオ:**
  1. GitHub Actions の cron が24時間近くドロップした直後に実行された際、ある古いスロットが一時エラーで `PENDING` になると、他の登録期限間近なスロットが処理されず、次の遅延実行時には 24時間ウィンドウを超過して `EXPIRED_MISSING` が連鎖発生する。
- **影響度:** **Medium**
- **具体的修正案:**
  1. `cron` 頻度を上げる（例: 毎時または2〜3時間おき）か、外部スケジューラからの `workflow_dispatch` トリガーを併用して24時間ウィンドウ内の確実な実行を担保する。
  2. `engine.py:1136–1139` の drand 固定スロット処理は、各スロットの取得自体は独立して実施し（e-value 投入はすでに `_collect_archive_observations()` で確定済みアーカイブから時系列順に行われるため）、1スロットの一時障害で後続スロットの取得機会を潰さない設計に改める（ただし `e-value` 因果順序を厳守する場合はアーカイブ取得と e-value 進行を分離する）。

---

### [MED-02] `tsa.py:request_tsa()` のリダイレクト先ホスト/HTTPS 未再検証および 256 KiB 上限のサイレント切り捨て（未解決）

- **箇所:**
  - `src/asi_receiver/tsa.py:667–695` (`request_tsa`)
- **コード根拠:**
  - `ingest.py:72–85` には `_HostCheckedRedirect` があるが、`tsa.py:683` はデフォルトの `urllib.request.urlopen()` を直接呼んでおり、リダイレクト発生時に `TSA_ALLOWED_HOSTS` と `https` スキームが再検証されない。
  - `tsa.py:684`: `resp.read(262_144)` は 256 KiB を超えた場合にエラーを送出せずサイレントに切り捨てる。
- **再現 / 破綻シナリオ:**
  - 許可済み TSA エンドポイントが 301/302 リダイレクトを返した場合、非 HTTPS や許可外ホストへ POST/GET が転送される。また 256 KiB 超の応答は途中切断され紛らわしい DER パースエラーになる。
- **影響度:** **Medium**
- **具体的修正案:**
  - `tsa.py` にも `TSA_ALLOWED_HOSTS` + `https` のみを許可するカスタム `HTTPRedirectHandler`（またはリダイレクト拒否ハンドラ）を適用し、`resp.read(262_144 + 1)` で上限超過を明示エラーにする。

---

### [MED-03] `tsa.py:_verify_cert_chain()` のバックトラック欠如および証明書失効確認（CRL/OCSP）の欠如（新規検出）

- **箇所:**
  - `src/asi_receiver/tsa.py:337–389` (`_verify_cert_chain`)
- **コード根拠:**
  - line 377–385: 中間証明書探索ループが `cand.subject == cur.issuer` かつ署名一致する**最初の1件**で `break` するため、クロス署名証明書や鍵更新時に別の中間証明書経由で信頼ルートへ到達できる場合でも、先頭候補が行き止まりだと探索失敗（`False`）になる。
  - また証明書失効リスト（CRL / OCSP）の確認処理が存在せず、失効済み TSA 証明書で署名されたトークンでも有効期間内であれば受理される。
- **再現 / 破綻シナリオ:**
  - TSA プロバイダがクロス署名付きの中間証明書チェーンを CMS `certificates` に同梱した際、順序によっては有効なチェーンの検証が誤って失敗する。逆に TSA 鍵漏洩による失効が発生しても自動拒否できない。
- **影響度:** **Medium**
- **具体的修正案:**
  - `_verify_cert_chain()` を再帰 DFS（深さ上限6、`visited` コピー）に書き換えて全候補チェーンを探索できるようにする。
  - `trust/roots.json` に失効証明書フィンガープリントの拒否リスト（denylist）機構を追加し、オフライン検証でも既知の失効 TSA 証明書を即座に拒否できるようにする。

---

### [MED-04] `write_ledger()` の連番算出衝突・非アトミック書き込み・`.tsr` 拡張子での DER/JSON 形式混在（未解決）

- **箇所:**
  - `src/asi_receiver/engine.py:711–712, 730–744` (`_stamp_foresight`, `_read_tsr_der`)
  - `src/asi_receiver/engine.py:1285–1321` (`write_ledger`)
- **コード根拠:**
  - `engine.py:1289–1290`: `seq = len(existing) + 1` は連番に欠番（例: `merkle-002.json` のみ存在）があると既存ファイル名と衝突して `EngineError` を起こす。
  - `engine.py:166, 174, 712`: 全ファイル書き込みが `write_text` / `write_bytes` の直接上書きであり、一時ファイル＋`os.replace()` のアトミック書き込みになっていない。
  - `signals/foresight/{id}.tsr` は生 DER バイナリ（line 712）だが、`ledger/YYYY-MM-DD/merkle-NNN.tsr` は JSON ラッパー（line 1311–1315）であり、同一 `.tsr` 拡張子で形式が混在している。
- **再現 / 破綻シナリオ:**
  - 実行途中のプロセス強制終了で `state/EVALUES.json` や `state/ACK.json` が半壊し次回実行が不能になる。また外部検証ツールが `ledger/.../*.tsr` を標準 DER として `openssl ts -verify` に渡すと失敗する。
- **影響度:** **Medium**
- **具体的修正案:**
  - 連番は `max(parsed_seqs, default=0) + 1` で算出し、ファイル書き込みは同一ディレクトリ内の temp file → `os.replace()` でアトミック化する。
  - `.tsr` ファイルは生 DER に統一するか、JSON ラッパーには `.tsr.json` 拡張子を用いる。

---

### [MED-05] `STREAM_CHUNK` (u16) と `STREAM_CHUNK_SHORT` (u8) の `stream_id` 名前空間衝突およびファイル名桁数不整合（未解決）

- **箇所:**
  - `src/asi_receiver/engine.py:552–585` (`reassemble`)
  - `src/asi_receiver/engine.py:1537–1560` (`verify._check_streams_keys`)
- **コード根拠:**
  - `STREAM_CHUNK`（RS-512, 16-bit `stream_id`）と `STREAM_CHUNK_SHORT`（RS-256, 8-bit `stream_id`）が同一の `chunk_frames[stream_id]` 辞書に混在する。
  - また出力ファイル名が `f"{stream['stream_id']:02x}.json"`（2桁ゼロ埋め）であり、16-bit の `stream_id`（例: `0x0100` → `100.json` vs `0x0001` → `01.json`）で桁数が不揃いになる。
- **再現 / 破綻シナリオ:**
  - drand 側の `STREAM_CHUNK_SHORT(stream_id=1)` と NQSN 側の `STREAM_CHUNK(stream_id=1)` が同時進行すると、同一 `stream_id=1` として衝突し `assemble_stream()` が `None` を返して両ストリームとも永久に復元不能になる。
- **影響度:** **Medium**
- **具体的修正案:**
  - プロファイル（または `frame_type`）別に名前空間を分離し（例: `(profile, stream_id)`）、出力ファイル名も `rs512-{sid:04x}.json` / `rs256-{sid:02x}.json` のように一意化する。

---

### [MED-06] `evalue.py` のカスタム `lambdas` 実行時 `KeyError`、`weights` 合計未検証、`bool` 許容、`NaN`/`Inf` 耐性不足（未解決）

- **箇所:**
  - `src/asi_receiver/evalue.py:62, 100–145` (`StreamMonitor`)
- **コード根拠:**
  - line 135: `observe()` がグローバル固定辞書 `_LOG_FACTORS[lam]` を参照するため、`StreamMonitor(..., lambdas=(0.1,))` のように既定外の `lambdas` を渡すと `KeyError` でクラッシュする。
  - line 109–112: `weights` が非負かつ総和 `<= 1` であることを検証していない（合計 > 1 の重みを許すとマルチンゲール性・Ville の不等式が破綻する）。
  - line 104, 132: Python では `isinstance(True, int)` が `True` のため、`bits=True` や `s=False` が検証を通過する。また `from_dict()` で `NaN` / `Inf` を含む `log_e` を読み込んでも拒否されない。
- **再現 / 破綻シナリオ:**
  - カスタム `lambdas` や不正な `weights` を渡したテスト・拡張でランタイムクラッシュまたは誤った e-value（偽陽性率保証の破綻）が発生する。
- **影響度:** **Medium**
- **具体的修正案:**
  - `__init__()` で各 `lam` が `(-1, 1)` の有限実数であることを検証してインスタンス固有の `_log_factors` を構築し、`weights` の非負性・有限性・`sum(weights) <= 1.0 + 1e-12` を検証する。整数検査は `type(x) is int` に統一し、`from_dict()` で `math.isfinite()` を検査する。

---

### [MED-07] GitHub Actions の推移的依存ハッシュ未固定および `git push origin HEAD:main` 競合耐性不足（未解決）

- **箇所:**
  - `requirements.txt:1–2`
  - `.github/workflows/receiver.yml:30–31, 56–65`
- **コード根拠:**
  - `requirements.txt` は `cryptography==46.0.4` と `py_ecc==8.0.0` のみ固定しており、推移的依存パッケージ（`cffi`, `pycparser`, `eth-typing`, `eth-utils`, `cached-property` 等）のバージョンと SHA-256 ハッシュ（`--require-hashes`）が未固定。
  - `.github/workflows/receiver.yml:62–63`: `run --commit` から `git push origin HEAD:main` の間に `main` へ別コミット（手動コミットや別 PR マージ等）が入ると non-fast-forward で push が失敗し、当該ランで取得・TSA 刻印済みの成果物が破棄される。
- **再現 / 破綻シナリオ:**
  - 推移的依存のサプライチェーン侵害時に CI 環境（`contents: write` 権限あり）で任意コードが実行されるリスクがある。また手動コミットと定期実行が重なると push 失敗で観測結果が失われる。
- **影響度:** **Medium**
- **具体的修正案:**
  - `pip-compile --generate-hashes` 等で全推移的依存を含むハッシュ固定ロックファイルを生成し、`pip install --require-hashes -r requirements.lock` を使用する。
  - `git push` 失敗時に `git fetch origin main && git rebase origin/main` をリトライする（または `verify` 再実行付きで安全に再適用する）保護処理を追加する。

---

## Low

### [LOW-01] デッドコード・未使用パラメータ・仕様/docstring と実装の乖離（未解決＋新規検出）

- **箇所:**
  - `src/asi_receiver/engine.py:125, 1086–1093` (`lookback_days` 未使用、`if start > today: days = []` の直後上書き)
  - `src/asi_receiver/cli.py:248` (`--lookback-days` 引数が実質無効果)
  - `src/asi_receiver/crypto.py:10–13, 186–245` (`verify_drand_pulse` docstring が `"format validation only"` と古い記載、`verify_bls=False` で常に `verified=False` になる仕様)
  - `src/asi_receiver/ingest.py:327–329` (同様に `"format-only offline"` と古い記載)
  - `ASI_RECEIVER.json:178–183` (`cli.commands` に `probe` コマンドが未記載)
- **コード根拠:**
  - `engine.py:1086–1088` に `if start > today: days = []` と書きながら `else:` がなく直後の行で `days = [...]` を無条件代入している。
  - `cli.py:248` の `--lookback-days` は `self.lookback_days` に格納されるだけで全コードベースで一度も参照されていない。
- **影響度:** **Low**
- **具体的修正案:**
  - `if start > today:` を `else:` 分岐に修正し、未使用の `--lookback-days` を削除または実装に反映する。docstring と `ASI_RECEIVER.json` の記載を現行実装に同期する。

---

### [LOW-02] `tsa.py:root_from_manifest()` の奇数リーフ末尾複製による Merkle 木構造の非標準性（新規検出）

- **箇所:**
  - `src/asi_receiver/tsa.py:738–758` (`root_from_manifest`)
- **コード根拠:**
  - line 755–757: `if len(level) % 2: level.append(level[-1])` により奇数ノード時に末尾ノードを複製している。`paths` の重複禁止と `leaf_count` チェックにより単体改ざんは緩和されているが、Merkle ルート単体（`ACK_ECHO` のプレフィックス等）では標準的な RFC 6962（Certificate Transparency）の奇数ノード昇格方式と比べて構造曖昧性が残る。
- **影響度:** **Low**
- **具体的修正案:**
  - 次のスキーマバージョン（v7 等）で RFC 6962 準拠（奇数時の末尾ノードそのまま昇格）へ移行し、`SPEC.md` に正確な二分木構築アルゴリズムを明記する。

---

### [LOW-03] `codec.iso_to_epoch_min()` の非ゼロ秒サイレント切り捨てと `encode_frame()` のペイロード検証欠如（未解決）

- **箇所:**
  - `src/asi_receiver/codec.py:74–96` (`encode_frame`), `src/asi_receiver/codec.py:330–348` (`iso_to_epoch_min`)
- **コード根拠:**
  - `iso_to_epoch_min()` は小数秒を拒否するが（line 346）、`"2026-12-08T16:00:59Z"` のような非ゼロ秒は `int(secs) // 60` でサイレントに切り捨てる。
  - `encode_frame()` はフレーム種別ごとのペイロード長・フィールド妥当性を検証せずにエンコードするため、デコード不能なフレームを生成できてしまう。
- **影響度:** **Low**
- **具体的修正案:**
  - `iso_to_epoch_min()` で `int(secs) % 60 != 0` を `ValueError` とする。`encode_frame()` でも `_parse_type_fields()` と同等のバリデーションを実行する。

---

### [LOW-04] テストカバレッジの重大な空白（未解決＋新規検出）

- **箇所:**
  - `tests/test_core.py`, `tests/test_engine.py`, `.github/workflows/receiver.yml:32–37`
- **コード根拠:**
  - `ingest.py` の実 HTTP/リダイレクト/エラー分類テストがゼロ（テストはすべてモック注入）。
  - NIST 証明書取得失敗時にサイレント `PENDING` 化する挙動（CRIT-03）のテストがない。
  - `audit/daily_runner.cjs` に対する自動テストがゼロ（CI でも未実行）。
  - 証明書ピン留め拒否（CRIT-01）、不正 DER に対する `tsa.py` 耐性（CRIT-02）、`KEY_REGISTER` 短縮フレーム（HIGH-03）、`resolve_foresight()` 異常系での親ステータス更新（HIGH-04）、パストラバーサル拒否および孤立 rejection 検知（HIGH-06）のテストがいずれも欠落している。
- **影響度:** **Low**
- **具体的修正案:**
  - 上記の各エッジケース・異常系を網羅するユニット／E2E 回帰テストを `tests/test_core.py`・`tests/test_engine.py` に追加し、CI の必須ゲートとする。

---

## 優先対応ロードマップ

1. **即時対応（P0 / セキュリティ・稼働回復）:**
   - **CRIT-01:** `trust/roots.json` の証明書ピン留めを `ingest.py` / `crypto.py` / `engine.py` 全経路で強制。
   - **CRIT-03:** `RUNLOG.jsonl` に `nist_slots` を追加し、`process_nist_day()` の未検証ログ出力と NIST 証明書ローカルピン配備で NIST 系統を復旧。
   - **HIGH-01:** DigiCert ルート CA を `trust/tsa_ca/` に配備してマルチ TSA フェイルオーバーを実働させ、実稼働台帳の独立時刻証明を回復。
   - **CRIT-02:** `tsa.py` の SHA-1 削除、`signatureAlgorithm`・`ESSCertIDv2`・`nonce` 検証、DER 例外捕捉の強化。
2. **短期対応（P1 / 状態整合性・アーキテクチャ整理）:**
   - **HIGH-02:** `main` へのレガシー `v4/`・`v5/`・`audit/daily_runner.cjs` 混入方針を整理し、v6 単一真実源（Single Source of Truth）を回復。
   - **HIGH-03 / HIGH-04 / HIGH-06 / HIGH-07:** `KEY_REGISTER` 長検証、`resolve_foresight()` 状態遷移修正と重複計上解消、`verify()` パス境界・孤立ファイル・単調性検査強化、`ingest.py` の `certificateId` 検証と例外正規化。
3. **中期対応（P2 / 運用耐久性・CI 強化）:**
   - **HIGH-08 / MED-01 / MED-07:** CI `concurrency.group` 分離、`schedule` 欠落対策、依存ハッシュ固定、`git push` 競合対策、履歴検証のスケーリング設計。
