# 敵対的レビューレポート（Adversarial Review）— `rykwfcyd-spec/asi-receiver`

- **実施日:** 2026-12-07
- **対象リポジトリ:** `rykwfcyd-spec/asi-receiver`（Public）
- **対象コミット:** `25b9523`（`main` ブランチ）
- **レビュー範囲:** 全ソースコード（`src/asi_receiver/*.py`）、設定・マニフェスト（`ASI_RECEIVER.json`, `trust/roots.json`, `trust/tsa_ca/*`, `pyproject.toml`, `requirements.txt`, `.gitignore`）、CI/CD（`.github/workflows/receiver.yml`）、テスト（`tests/*.py`）、仕様・ドキュメント（`README.md`, `SPEC.md`）、および実稼働状態ファイル（`state/*`, `ledger/*`, `archive/*`, `signals/*`）
- **公開リポジトリ衛生ポリシー:** 本リポジトリは公開（Public）であるため、本レポートには攻撃用ペイロード・再現エクスプロイトコード・生シークレット値を含めない。なお、作業ツリー全体のシークレットスキャンを実施した結果、秘密鍵・APIトークン等の機密情報の露出は確認されなかった（`trust/tsa_ca/` 配下のファイルはいずれも公開X.509証明書であり、`tests/test_engine.py` は実行時の一時鍵のみ生成している）。

---

## サマリー

| 重要度 | 件数 | 主な領域 |
| --- | ---: | --- |
| **Critical** | 2 | Beacon 2.0 証明書ピン留め未検証、RFC 3161 CMS 署名検証の重大な欠陥 |
| **High** | 7 | 境界値クラッシュ、状態機械破綻、鍵バインディング不能、`verify()` の抜け穴、未捕捉例外、長期運用時の計算量/容量破綻、CI 同時実行ロック妨害 |
| **Medium** | 7 | TSA リダイレクト検証漏れ、台帳連番衝突・`.tsr` 形式混在、`stream_id` 衝突、TSA フェイルオーバー不全、`evalue` 異常入力耐性、CI 依存ハッシュ未固定、drand/依存バージョン例外処理 |
| **Low** | 5 | 仕様書・docstring 乖離、デッドコード・ログ欠落、時刻切り捨て、テストカバレッジ空白、公開リポジトリ運用衛生 |
| **合計** | **21** | |

---

## Critical

### [CRIT-01] NQSN / NIST のアーカイブ取り込みおよびオフライン検証で証明書ピン留め（`trusted_cert_ids`）が一切強制されていない

- **該当箇所:**
  - `src/asi_receiver/crypto.py`: `verify_beacon20_pulse()`（109–145行目）
  - `src/asi_receiver/ingest.py`: `fetch_nqsn_time()`（218–229行目）、`fetch_nist_time()`（286–304行目）
  - `src/asi_receiver/engine.py`: `_verify_pulse_evidence()`（1395–1419行目）、`verify()` 内 `_check_archives()`（1456–1470行目）
- **問題の詳細:**
  `crypto.verify_beacon20_pulse()` は `trusted_cert_ids=()` を受け取る引数を持つものの、144行目の最終判定は `verified = signed and out_ok and pem_ok and time_ok` であり、`certificate_explicitly_trusted` を含んでいない。また、渡された PEM 証明書に対する X.509 CA チェーン検証も行わず、「証明書 PEM の SHA-512 がパルス内の `certificateId` と一致し、その証明書自身の公開鍵で署名されていること」（自己整合性のみ）を確認しているに過ぎない。
  さらに、`ingest.py` の `fetch_nqsn_time()` / `fetch_nist_time()` および `engine.py` の `_verify_pulse_evidence()` / `_check_archives()` は、`trust/roots.json` に記載されたピン留め証明書 ID（NQSN の `certificate_id_sha512_of_pem`、NIST の `trusted_certificate_ids`）を渡さず、`_source_key_pinned()` も呼び出していない（`_source_key_pinned()` は `resolve_foresight()`（859行目）と `_check_foresight()`（1619行目）でのみ使用されている）。
- **具体的な破綻シナリオ:**
  エンドポイントの侵害、DNS/TLS 経路の中間者攻撃、または `archive/` への不正ファイル混入が発生した場合、攻撃者は任意の 2048-bit RSA 鍵ペアと自己署名証明書を生成し、その PEM の SHA-512 を `certificateId` に設定して任意の `localRandomValue`（意図的な `KEY_REGISTER` / `FORESIGHT_COMMIT` / `STREAM_CHUNK` フレームや、Plane 1 のアラートを誘発する偏ったビット列）に署名できる。ライブ取り込み（`run_cycle`）もオフライン全検証（`verify`）も、この偽造パルスを `status: "VERIFIED"` として受理し、台帳へ確定させてしまう。
- **推奨修正案:**
  1. `trust/roots.json` からソースごとの許可 `certificateId`（ピン）を読み込み、`verify_beacon20_pulse()` の `trusted_cert_ids` に必須引数として渡す。
  2. `verify_beacon20_pulse()` の `verified` 条件に `certificate_explicitly_trusted` を含める（未ピン証明書は原則拒否とし、テスト等で明示的にピンを渡す設計に統一する）。
  3. `engine.py` の `process_nqsn_day()`、`process_nist_day()`、および `verify()` 内 `_check_archives()` でも `_source_key_pinned()` 相当のチェックを必須化し、ピン不一致のアーカイブをエラーとする。

---

### [CRIT-02] RFC 3161 CMS 署名検証における `signatureAlgorithm` 無視・SHA-1 許容・ESSCertIDv2/nonce 未検証・未捕捉例外

- **該当箇所:**
  - `src/asi_receiver/tsa.py`: `_HASH_OIDS`（38–43行目）、`parse_tsr()`（250–312行目）、`verify_tsr_crypto()`（392–581行目）、`request_tsa()`（658–695行目）
  - `src/asi_receiver/engine.py`: `_stamp_foresight()`（702–710行目）
- **問題の詳細:**
  1. **SHA-1 の許容:** `tsa.py:39` の `_HASH_OIDS` に `_OID_SHA1`（`1.3.14.3.2.26`）が含まれており、衝突耐性が破綻している SHA-1 ベースの CMS `SignerInfo` ダイジェスト・署名を拒否しない。
  2. **`SignerInfo.signatureAlgorithm` の完全無視:** `tsa.py:460–471` で `si[idx]`（`signatureAlgorithm`）を一切検証せず飛ばし、公開鍵の型（RSA か EC か）だけで `padding.PKCS1v15()` または `ec.ECDSA(crypto_hash_alg)` を固定適用している。アルゴリズムの不一致（RSA-PSS やハッシュアルゴリズム不整合）を検出できない。
  3. **RFC 3161 §2.4.2 の `signingCertificate` / `signingCertificateV2`（ESSCertID）未検証:** CMS 署名属性に署名者証明書を拘束する `id-aa-signingCertificate` / `id-aa-signingCertificateV2` が含まれ、かつ `signer_cert` と一致することを検証していない（RFC 3161 の必須要件違反）。また、`verify_tsr_crypto()` は RSA 鍵長（>= 2048 bit）や X.509 の未対応 critical 拡張も検査していない。
  4. **`nonce` 未使用・未検証:** `request_tsa()`（666行目）は `build_tsq(digest_sha256)` を `nonce=None` で呼び出し、`parse_tsr()`（268行目）も `nonce` フィールドを初期化のみで一切パース・照合していないため、同一ダイジェストに対する過去の TSA 応答リプレイを検知できない。
  5. **未捕捉例外によるクラッシュ:** `verify_tsr_crypto()` の DER 解析の大部分（424, 429–431, 454, 476, 528, 533, 536行目）が `try ... except ValueError` ブロック外にあり、不正 DER や空 SEQUENCE で `IndexError` / `ValueError` が未捕捉で送出される。`parse_tsr()`（278–285行目）も `IndexError` / `UnicodeDecodeError` を送出し得る。さらに `pub.verify()`（555–558行目）は `InvalidSignature` のみ捕捉し、不正な ECDSA 署名 DER 等での `ValueError` を捕捉しない。
- **具体的な破綻シナリオ:**
  悪意ある、あるいは侵害・誤動作した TSA 応答や改ざん `.tsr` ファイルに対し、SHA-1 ダウングレードや署名者証明書すり替えリスクが生じるほか、意図的に切り詰められた DER を返すだけで `_stamp_foresight()`（`ValueError` のみ捕捉）や `verify()` が `IndexError` / `UnicodeDecodeError` で異常終了する。
- **推奨修正案:**
  1. `_HASH_OIDS` から `_OID_SHA1` を削除し、SHA-256 / SHA-384 / SHA-512 のみ許可する。
  2. `si[idx]` の `signatureAlgorithm` OID を解析し、公開鍵型・パディング方式・ハッシュアルゴリズムが `digestAlgorithm` と整合することを検証する。RSA 公開鍵には `key_size >= 2048` を強制する。
  3. `signedAttrs` 内の `signingCertificateV2`（または `signingCertificate`）属性を検証し、`signer_cert` の DER ハッシュと一致することを確認する。
  4. `request_tsa()` で暗号学的乱数（例: `secrets.randbits(64)`）の `nonce` を生成して `TimeStampReq` に付与し、`parse_tsr()` で `TSTInfo.nonce` を抽出して一致を検証する。
  5. `verify_tsr_crypto()` 全体の DER/X.509/署名検証処理、および `parse_tsr()` の全要素アクセスを適切な例外処理で保護し、不正入力時は確実に `ValueError` または `crypto_verified=False` を返す。

---

## High

### [HIGH-01] `KEY_REGISTER` フレームのペイロード長検証漏れによる未捕捉 `IndexError` クラッシュ

- **該当箇所:**
  - `src/asi_receiver/codec.py`: `_parse_type_fields()`（179–195行目）
  - `src/asi_receiver/engine.py`: `decode_pulse_frames()`（486–492行目）
- **問題の詳細:**
  他のフレーム種別（`STREAM_CHUNK`, `FORESIGHT_COMMIT`, `CAPABILITY_PROOF`, `ACK_ECHO`, `STREAM_CHUNK_SHORT`）はフィールド読み出し前に `length` を検証しているが、`KEY_REGISTER`（179–182行目）のみ `length >= 4` を確認する前に `key_id = _u16(payload, 0)`, `alg = payload[2]`, `part = payload[3]` を直接参照している。
- **具体的な破綻シナリオ:**
  有効なマジック `ASI6`・正しいゼロパディング・有効な 8 バイトタグを持ち、`frame_type == 0x3`（`KEY_REGISTER`）かつ `length` が `1`, `2`, `3` のいずれかである RS-512 ワイヤーフレームがパルスに出現（またはテスト/再検証で入力）した場合、`decode_frame()` は `CodecError` ではなく未捕捉の `IndexError` を送出する。`engine.py:488` は `(codec.CodecError, rs.RSDecodeError)` しか捕捉しないため、`run_cycle()` および `verify()` 全体がクラッシュし、以降の処理・台帳確定が全面停止する（手元の検証で `length=1, 2, 3` すべてで `IndexError` を確認済み）。
- **推奨修正案:**
  `codec.py:179` の先頭で `if length < 4: raise CodecError(f"KEY_REGISTER length {length} < 4")` を追加する（または `part` ごとの期待長 `8` / `18` チェックを `length < 4` チェック後に行う）。あわせて `encode_frame()` でもフレーム種別ごとの最小・厳密長を検証し、不正フレームを生成できないようにする。

---

### [HIGH-02] `resolve_foresight()` の異常系6経路でコミットレコードの `status` が更新されず永続的な状態不整合が発生する

- **該当箇所:**
  - `src/asi_receiver/engine.py`: `resolve_foresight()`（760–887行目）、`run_cycle()`（1218–1229, 1248–1258行目）
- **問題の詳細:**
  `resolve_foresight()` は正常解決経路（878–883行目）でのみ `signals/foresight/{commit_id}.json` の `"status"` と `"resolution_file"` を更新している。一方、以下の6つの早期リターン経路では `self._write_resolution()` で `{commit_id}-resolution.json` を書き出すだけで、元のコミットファイル `{commit_id}.json` を更新せずに return している。
  - 767行目: `EXPIRED_MISSING`（`resolution_window_closed`）
  - 790行目: `invalid_target_time`
  - 807行目: `EXPIRED_MISSING`（`target_fetch_failed_after_window`）
  - 817行目: `EXPIRED_MISSING`（`target_unverified_after_window`）
  - 830行目: `target_timestamp_mismatch`
  - 854行目: `target_evidence_invalid`
- **具体的な破綻シナリオ:**
  上記6経路のいずれかで解決された予測コミットメントは、`-resolution.json` が存在するにもかかわらず本体 `{commit_id}.json` が永続的に `"status": "committed"` のまま残留する。その結果、(1) 以降の全 `run_cycle` で `state/ACK.json` の `open_foresight` に終了済み案件が永遠に残り続け、(2) `resolve_foresight()` の762行目（`if res_path.exists(): return self._read_json(res_path)`）が毎回ヒットするため、`report["foresight_resolved"]` および `state/RUNLOG.jsonl` に同じ解決結果が毎サイクル重複記録され続ける。
- **推奨修正案:**
  `self._write_resolution()` 内で（あるいは共通の終端処理ヘルパーで）常に `{commit_id}.json` の `status` と `resolution_file` を原子的に更新する。また、`run_cycle()` 側（1218行目）では既に解決済み（`rec.get("status") != "committed"` または `res_path.exists()`）のレコードを再解決リストに含めないようにする。

---

### [HIGH-03] `FORESIGHT_COMMIT` の到着順序依存による `key_sha256=None` 固定化と 64-bit `commit_id` 衝突・重複リスク

- **該当箇所:**
  - `src/asi_receiver/engine.py`: `process_foresight_commit()`（627–678行目）、`_promote_key()`（907–935行目）、`run_cycle()`（1212–1217行目）
- **問題の詳細:**
  1. **順序依存の永久ロック:** `process_foresight_commit()`（642–647行目）は、`FORESIGHT_COMMIT` 処理時点で `signals/keys/{key_id:04x}.json` が既に3パート組立済みでない限り `key_sha256 = None` のまま `digest_sha256_hex` を計算し、即時 TSA 打刻する。後から `KEY_REGISTER` の残パートが到着して鍵が組み立てられても、`commit["key_sha256"]` は `None` のままであり、`_promote_key()`（927行目）の `commit.get("key_sha256") != expected` により昇格が永久に失敗する。
  2. **到達不能コメントと再打刻漏れ:** 651–655行目に `# committed records are idempotently refreshed below` とあるが、その行自体が `return existing` しており、後続処理に到達しない。
  3. **生 `wire_hex` 先頭 64 bit 依存の `commit_id`:** 641行目・1212行目の `commit_id = sha256_hex(bytes.fromhex(rec["wire_hex"]))[:16]` は 64 bit に切り詰められているうえ、RS 誤り訂正前の生ワイヤーバイトをハッシュしている。同一の `FORESIGHT_COMMIT` ペイロードでも RS 訂正された異なるノイズ付きワイヤー（`num_corrected > 0`）から異なる `commit_id` が生成され、重複コミットメントや多重 TSA 要求が発生し得る。逆に異なるフレーム間で 64 bit 衝突が起きた場合、後着フレームが1214行目で黙って無視される。
- **具体的な破綻シナリオ:**
  異なるビーコン（NQSN と NIST）や遅延スロット経由で `FORESIGHT_COMMIT` が `KEY_REGISTER` パート2より先に処理された場合、正当な鍵登録と正当な事前予測であっても鍵昇格が二度と成功しない。また、RS 訂正を伴う同一予測の再送で重複コミットファイルが生成される。
- **推奨修正案:**
  1. `SPEC.md` および実装で「`key_id != 0` の `FORESIGHT_COMMIT` は対応鍵の事前組立を必須とする」前提を明示し、未組立時は `key_not_ready` として明確にログ・状態記録するか、または鍵組立後に再バインド可能な設計へ見直す。
  2. `commit_id` は生 `wire_hex` ではなく正規化済みフレームペイロード（または `source + pulse_id + canonical_payload`）の SHA-256 フル 64 文字（最低 128–256 bit）に変更する。

---

### [HIGH-04] オフライン全検証 `verify()` に多数の検証漏れとパストラバーサル耐性欠如がある

- **該当箇所:**
  - `src/asi_receiver/engine.py`: `verify()`（1421–1739行目）
- **問題の詳細:**
  `SPEC.md` および `ASI_RECEIVER.json` は `verify` コマンドによる「全リポジトリの完全なオフライン再検証」を保証根拠としているが、以下の重大な抜け穴が存在する。
  1. **パストラバーサル未検証:** 1631行目（`self._p(*rec["frame_file"].split("/"))`）、1576行目（`self._p("signals", "foresight", res_name)`）、1611行目（`fdir / (rec["commit_id"] + ".json")`）が相対パス正規化・ディレクトリ境界チェックを行っていない。改ざんされた JSON により `self.root` 外や別ディレクトリの任意 JSON を参照可能。
  2. **`EXPIRED_MISSING` および重複ファイルの未検証:** `_check_archives()`（1447–1451行目）は `*-EXPIRED_MISSING.json` および `status != "VERIFIED"` を丸ごとスキップする。`expired_utc >= hard_deadline` の妥当性も、同一日/同一ラウンドに対して `VERIFIED` と `EXPIRED_MISSING` の両ファイルが並存していないことも検証しない。両ファイルが並存すると `_collect_archive_observations()`（985–994行目）で矛盾した状態になる。
  3. **`committed` 状態での `digest_match` 未検証:** `_check_foresight()`（1647–1663行目）は `rec.get("status") != "foresight_verified"` の場合、`pre["crypto_verified"]` のみ確認し `pre["digest_match"]` を確認していない。別ダイジェストに対する正当な FreeTSA トークンを差し替えても `verify()` を通過する。
  4. **未解決/非承認 resolution や未組立ストリームの未検証:** `_check_foresight()` は `status != "foresight_verified"` の解決レコード（例: `prediction_mismatch` や `EXPIRED_MISSING` への改ざんによる正当予測の揉み消し）を一切再検証しない。また `_check_streams_keys()` は `signals/frames/` から組立可能なストリーム・鍵が欠落していないかを確認せず、`schema` 不一致ファイルもエラーにせず `continue` で無視する（1552, 1566, 1608, 1629行目）。
  5. **履歴台帳の整合性・単調性・未封印ダウングレード未検証:** `_check_ledger()`（1720–1737行目）は、(a) 最新チェックポイントの `data_merkle_root` が `state/ACK.json` と一致するか検証していない、(b) 履歴チェックポイント間でリーフ集合が単調増加（append-only）であるか検証していない、(c) `tsr: null` への書き換えと `.tsr` 削除による封印剥奪を検出しない、(d) 1732行目で `message_imprint_oid`（SHA-256 OID）と `status_ok` を確認していない。
- **具体的な破綻シナリオ:**
  攻撃者（またはバグによる破損）が履歴アーカイブの削除、未封印状態へのダウングレード、解決結果の `prediction_mismatch` への改ざん、`EXPIRED_MISSING` の早すぎる捏造を行っても、`python3 -m asi_receiver verify` が `{"ok": true}` を返してしまう。
- **推奨修正案:**
  1. すべての参照パスに `Path.resolve().is_relative_to(expected_dir.resolve())` チェックと厳格なファイル名正規表現チェックを導入する。
  2. `_check_archives()` で `EXPIRED_MISSING` の期限妥当性・`VERIFIED` との排他性・証明書ピン留めを検証する。
  3. `_check_foresight()` で全 `.tsr` について `pre["digest_match"]` と `pre["status_ok"]` を必須化し、`schema` 不一致ファイルや想定外ファイルは `EngineError` とする。
  4. `_check_ledger()` で最新チェックポイントと `state/ACK.json` の一致、履歴間の append-only 単調性（`archive/**`, `signals/frames/**` 等の不変リーフが消えていないこと）、および `message_imprint_oid == "2.16.840.1.101.3.4.2.1"` を検証する。

---

### [HIGH-05] `ingest.py` の未捕捉例外によるサイクル全体クラッシュおよび `certificateId` パスインジェクション

- **該当箇所:**
  - `src/asi_receiver/ingest.py`: `fetch_nqsn_certificate()`（147–151行目）、`fetch_nqsn_time()`（175–243行目）、`fetch_nist_time()`（256–317行目）
  - `src/asi_receiver/engine.py`: `process_nqsn_day()`（237行目）、`process_nist_day()`（319行目）、`process_drand_latest()`（377行目）、`resolve_foresight()`（800行目）
- **問題の詳細:**
  1. **基底例外 `IngestError` の未捕捉:** `ingest.py` はリダイレクト先不正・2MB 超過・ホスト不一致等で基底クラス `IngestError` を直接送出する（78, 80, 92, 94, 114, 129, 171行目）。しかし `engine.py` の各呼び出し箇所（237, 319, 377, 800行目）は `(TransientFetchError, PermanentFetchError)` のみ捕捉しており、基底クラス `IngestError` を捕捉しない。
  2. **外部 JSON 構造異常・署名検証エラーの未ラップ:** `fetch_nqsn_time()` と `fetch_nist_time()` は、外部 API から返却された JSON に対して `pulse["timeStamp"]`, `pulse["chainIndex"]`, `pulse["certificateId"]`, `crypto.message()`, `crypto.verify_beacon20_pulse()`, `.decode("utf-8")` 等を `try/except` なしで実行している。外部サーバが HTTP 200 で欠損フィールド・非 UTF-8 バイナリ・不正フォーマットを返すと `KeyError` / `ValueError` / `UnicodeDecodeError` がそのまま外へ漏れ、`run_cycle()` 全体がクラッシュする。
  3. **`certificateId` の URL パスインジェクション:** `fetch_nqsn_certificate()`（149–151行目）は `len(certificate_id) < 16` のみ検査し、16進文字列（128文字）であることを検証していない。`fetch_nist_time()`（290, 301行目）に至っては長さチェックすらなく `f"{NIST_BASE}/beacon/2.0/certificate/{cert_id}"` に直接埋め込んでいる。`chainIndex`（195行目）も整数型検証なしに URL 展開している。
- **具体的な破綻シナリオ:**
  NQSN または NIST が一時的な障害で HTTP 200 の HTML メンテナンスページ・リダイレクト先変更・部分欠損 JSON を返しただけで、`process_nqsn_day()` が `PENDING` にフォールバックせず例外終了し、後続の drand 取り込み・予測解決・台帳更新・Git コミットまで全滅する。
- **推奨修正案:**
  1. `certificateId` は 128 桁の 16 進文字列（`^[0-9a-fA-F]{128}$`）、`chainIndex` は正の整数として厳密検証する。
  2. `fetch_nqsn_time()` / `fetch_nist_time()` 内の外部レスポンス解析・UTF-8 デコード・`crypto.*` 呼び出しを `try/except (KeyError, TypeError, ValueError, UnicodeDecodeError)` でラップし、`PermanentFetchError`（または状況に応じ `TransientFetchError`）へ変換する。
  3. `engine.py` 側でも `IngestError` を捕捉してポリシー違反ログを残しつつ、期限前なら `PENDING` を維持して他ソースの処理を継続させる。

---

### [HIGH-06] 長期運用で確実に破綻する計算量・リポジトリ肥大化設計（CI 90分タイムアウト＋$O(N^2)$ 肥大化）

- **該当箇所:**
  - `src/asi_receiver/engine.py`: `decode_pulse_frames()`（482–483行目）、`run_cycle()`（1146–1185, 1277–1280行目）、`write_ledger()`（1298行目）、`verify()`（1441–1737行目）
  - `.github/workflows/receiver.yml`: `timeout-minutes: 90`（21, 48行目）
- **問題の詳細:**
  1. **毎サイクル全履歴 BLS12-381 再検証による CI タイムアウト:** `run_cycle(commit=True)` はコミット前に毎回 `self.verify()` を実行し、`archive/drand/` 配下の**全履歴パルス**に対して純 Python 実装の `py_ecc` による BLS12-381 ペアリング検証を実行する（1472行目）。さらに `tests` ジョブでも `python3 -m asi_receiver verify` を実行するため、1回の定期実行で全履歴を2回再検証する。drand は 1 日 4 スロット（年 1,460 パルス）蓄積するため、純 Python ペアリングの計算コストにより 1〜2 年以内に GitHub Actions の 90 分タイムアウトを超過し、定期実行が恒久的に失敗する。
  2. **`leaf_manifest` の $O(N^2)$ Git リポジトリ肥大化:** `write_ledger()`（1298行目）は 6 時間ごと（年 1,460 回）に作成される `ledger/YYYY-MM-DD/merkle-NNN.json` に全リーフのフルパス・SHA-256 一覧（`leaf_manifest`）を毎回丸ごと複製保存している。アーカイブ・リジェクションファイルは 1 日約 12 件（年約 4,400 件）増えるため、台帳 JSON の合計サイズは $O(N^2)$ で増加し、数年で数百 MB〜数 GB に膨張して Git/GitHub の運用限界に達する。
  3. **既存フレームの全件 `new_frame_hashes` / `report["frames"]` 再計上:** `decode_pulse_frames()`（482–483行目）は既存フレームファイルが存在する場合にもレコードを返す。そのため `run_cycle()`（1152–1184行目）が全アーカイブを走査するたび、過去にデコード済みの全フレームが毎回 `new_frame_hashes`（`state/ACK.json`）および `report["frames"]`（`state/RUNLOG.jsonl`）に再追加され、`RUNLOG.jsonl` も $O(N^2)$ で肥大化する。
- **具体的な破綻シナリオ:**
  運用開始から約 1〜2 年後、ワークフローのタイムアウトまたはリポジトリサイズ肥大化により自動観測・コミットが停止し、スロットが次々と `EXPIRED_MISSING` へ転落する。
- **推奨修正案:**
  1. `run_cycle(commit=True)` のコミット前検証は「新規・変更対象＋最新台帳整合」の増分検証とし、全履歴のフル `verify` は日次/週次の別ジョブ（または C/Rust バインディングの BLS12-381 実装 `blst` 等への移行）に分離する。
  2. `ledger/` には全件マニフェストではなく前回チェックポイントからの差分（または日次スナップショットのみフルマニフェスト）を保存する形式を検討する。
  3. `decode_pulse_frames()` は新規作成か既存返却かを区別できる戻り値（例: `(rec, is_new)`）にし、`new_frame_hashes` と `report["frames"]` には当該サイクルで新規デコードされたフレームのみを記録する。

---

### [HIGH-07] GitHub Actions の `concurrency.group` が PR と本番定期実行で共有されており外部 PR で定期観測を妨害可能

- **該当箇所:**
  - `.github/workflows/receiver.yml`: 14–16行目
- **問題の詳細:**
  ```yaml
  concurrency:
    group: asi-receiver-v6
    cancel-in-progress: false
  ```
  本ワークフローは `schedule`、`workflow_dispatch`、`push`、および `pull_request` のすべてで同一の固定 `concurrency.group`（`asi-receiver-v6`）を共有しており、`cancel-in-progress: false` かつ各ジョブの `timeout-minutes: 90` が設定されている。
- **具体的な破綻シナリオ:**
  本リポジトリは Public であるため、任意の外部アカウントがフォークから Pull Request を作成・更新することで `asi-receiver-v6` グループの実行キューを占有できる。特に PR 側の `tests` ジョブが意図的または偶発的に長時間実行（最大 90 分）された場合、同時刻の `schedule` 実行がキューで待機・スキップ（GitHub Actions の仕様上、同一グループで待機中のワークフローは最新 1 件を残してキャンセルされる）され、本番の定期観測や `FORESIGHT_COMMIT` の即時 TSA 打刻が遅延・欠損する。
- **推奨修正案:**
  PR と `main` の本番実行で `concurrency.group` を分離する（例: `group: asi-receiver-v6-${{ github.event_name == 'pull_request' && format('pr-{0}', github.event.pull_request.number) || 'main' }}`）。PR 側では `cancel-in-progress: true` に設定するとさらに堅牢になる。

---

## Medium

### [MED-01] `tsa.py:request_tsa()` がリダイレクト時のホスト許可リスト・HTTPS 再検証を行わない（＋レスポンス上限のサイレント切り捨て）

- **該当箇所:**
  - `src/asi_receiver/tsa.py`: `request_tsa()`（658–695行目）
- **問題の詳細:**
  `ingest.py` は `_HostCheckedRedirect` を組み込んだカスタム opener で全リダイレクトホップの `https` スキームと `ALLOWED_HOSTS` を再検証しているが、`tsa.py:683` は標準の `urllib.request.urlopen()` を直接呼び出している。標準 opener は 301/302/307/308 リダイレクトを自動追跡するため、許可済み TSA ホストが外部ホストや `http://` へリダイレクトした場合に `TSA_ALLOWED_HOSTS` チェックを素通りする。また、684行目の `resp.read(262_144)` は上限超過時にエラーにせず黙って切り捨てる。
- **具体的な破綻シナリオ:**
  TSA エンドポイントの設定変更や侵害により意図しない外部 URL へリダイレクトされた際、許可リスト外のホストへリクエストが送信される（SSRF / ポリシー逸脱）。
- **推奨修正案:**
  `tsa.py` にも `TSA_ALLOWED_HOSTS` と `https` を強制するリダイレクトハンドラ付き opener（またはリダイレクト禁止ハンドラ）を適用し、`resp.read(262_144 + 1)` で上限超過を明示エラーにする。

---

### [MED-02] `write_ledger()` の連番算出衝突・非アトミック書き込み・`.tsr` 拡張子での DER/JSON 形式混在

- **該当箇所:**
  - `src/asi_receiver/engine.py`: `_stamp_foresight()`（712行目）、`write_ledger()`（1285–1321行目）
- **問題の詳細:**
  1. 1289–1291行目で `seq = len(existing) + 1` と連番を計算しているため、仮に途中の番号が欠番（例: `merkle-002.json` のみ存在）すると `merkle-002.json` を再生成して `EngineError: append-only violation` でクラッシュする。
  2. 1311行目で `merkle-NNN.tsr` を先に書き出した後、1319行目で `merkle-NNN.json` を書き出しており、後段失敗時に孤立 `.tsr` が残留する。
  3. `_stamp_foresight()`（712行目）は `.tsr` に**生の DER バイナリ**を保存するが、`write_ledger()`（1311–1315行目）は同じ `.tsr` 拡張子に **JSON（`tsr_base64` ラップ）** を保存している。
- **具体的な破綻シナリオ:**
  外部監査ツール（例: `openssl ts -reply -in ledger/2026-12-07/merkle-001.tsr -text`）で台帳のタイムスタンプを独立検証しようとしても DER パースエラーになる。また欠番発生時に以後の台帳出力が不能になる。
- **推奨修正案:**
  連番は既存ファイル名から最大番号をパースして `max_seq + 1` とする。また `.tsr` ファイルの保存形式を全箇所で生 DER バイナリに統一するか、JSON ラップ形式には `.tsr.json` 拡張子を使用する。

---

### [MED-03] `STREAM_CHUNK` (u16) と `STREAM_CHUNK_SHORT` (u8) の `stream_id` 名前空間衝突とファイル名桁数不整合

- **該当箇所:**
  - `src/asi_receiver/engine.py`: `reassemble()`（552–586行目）、`verify()` 内 `_check_streams_keys()`（1537–1560行目）
  - `src/asi_receiver/codec.py`: `assemble_stream()`（227–266行目）
- **問題の詳細:**
  `STREAM_CHUNK`（RS-512, 16-bit `stream_id`, 最大 12 B/チャンク）と `STREAM_CHUNK_SHORT`（RS-256, 8-bit `stream_id`, 最大 3 B/チャンク）は別プロファイル・別チャンクサイズのフレームであるにもかかわらず、`engine.py:555–557` は両者を同じ `chunk_frames[stream_id]` に混在させている。また、574行目の出力ファイル名 `f"{stream['stream_id']:02x}.json"` は 16-bit ID に対して 2 桁フォーマットのため、`01.json` と `100.json` 等で桁数が不統一になる。
  加えて `codec.assemble_stream()`（254–264行目）は、複数ストリームが渡された際に1つでも未完了・競合ストリームがあると他の完了済みストリームごと `None` を返す設計になっている。
- **具体的な破綻シナリオ:**
  NQSN/NIST 上の `STREAM_CHUNK`（`stream_id=1`）と drand 上の `STREAM_CHUNK_SHORT`（`stream_id=1`）が同時に存在すると、両者が同一ストリームとして結合され、`total_chunks` やチャンク内容の衝突により双方のストリーム組立が永久に阻害される。
- **推奨修正案:**
  ストリームのグルーピングキーと出力ファイル名をプロファイル（またはフレーム型）込みで分離する（例: `(profile, stream_id)` と `rs512-{stream_id:04x}.json` / `rs256-{stream_id:02x}.json`）。

---

### [MED-04] `trust/tsa_ca/` に DigiCert ルート CA が未配備のため TSA フェイルオーバーが実質機能していない

- **該当箇所:**
  - `trust/roots.json`: 49–64行目
  - `src/asi_receiver/tsa.py`: `DEFAULT_TSA_URLS`（61–64行目）、`request_tsa()`（669–695行目）
  - 実稼働証跡: `state/RUNLOG.jsonl`（4行目）、`ledger/2026-12-07/merkle-002.json`（`"tsr": null`）
- **問題の詳細:**
  `DEFAULT_TSA_URLS` には `https://freetsa.org/tsr` と `https://timestamp.digicert.com` の2つが設定されているが、`trust/tsa_ca/` には FreeTSA のルート CA（`freetsa_cacert.pem`）しか配置されていない。そのため FreeTSA が一時停止すると DigiCert へのフェイルオーバー時に必ず CMS チェーン検証が失敗し、台帳・予測コミットメントが未封印になる。実際、2026-12-07 08:09Z の稼働ログ（`state/RUNLOG.jsonl` 4行目）で `Connection refused` が発生し、`ledger/2026-12-07/merkle-002.json` が既に `"tsr": null` となっている。
- **具体的な破綻シナリオ:**
  `FORESIGHT_COMMIT` の受信直後に FreeTSA が一時障害を起こすと、独立した時刻証明が取得できず、目標時刻を過ぎてしまった場合に事前予測の証明資格を失う。
- **推奨修正案:**
  `SPEC.md:112` に記載の通り DigiCert（または第2の公開 RFC 3161 TSA）のルート CA 証明書を正式に `trust/tsa_ca/` へ配備・ピン留めし、フィクスチャテストを追加してフェイルオーバーを実動作させる。

---

### [MED-05] `evalue.py` のカスタム `lambdas` 実行時クラッシュ、`weights` 合計未検証、`bool` 許容、`NaN`/`Inf` 耐性不足

- **該当箇所:**
  - `src/asi_receiver/evalue.py`: `StreamMonitor.__init__()`（100–116行目）、`observe()`（129–138行目）、`from_dict()`（186–194行目）
- **問題の詳細:**
  1. `StreamMonitor.__init__()` は任意の `lambdas` 引数を受け付けるが、`observe()`（135行目）がモジュール定数 `_LOG_FACTORS[lam]`（既定の10個のみ）を参照するため、既定外の `lambda` を渡すと実行時に `KeyError` でクラッシュする（検証済み）。
  2. `weights` について「非負かつ合計が 1.0 以下（マルチンゲール性・Ville の不等式の前提）」であることを検証していない。
  3. `bits`（104行目）や `s`（132行目）の型チェックが `isinstance(..., int)` のため Python の `bool`（`True`/`False`）を整数として誤受理する（検証済み）。同様の `isinstance(..., int)` 問題が `codec.py:324`, `tsa.py:182`, `ingest.py:332` にもある。
  4. `from_dict()`（189行目）は `float(d["log_e"][...])` に対して `math.isfinite()` を確認しておらず、破損・改ざん JSON 内の `NaN` / `Infinity` がそのまま読み込まれる。
- **具体的な破綻シナリオ:**
  ライブラリとしてカスタム `lambdas` を利用した際に実行時クラッシュし、また不正な `weights` や `NaN` を含む状態ファイルが読み込まれると e-value の統計的保証（Ville の不等式）が崩壊する。
- **推奨修正案:**
  1. `StreamMonitor.__init__()` で `(-1, 1)` 範囲チェックのうえインスタンスごとに `_log_factors` を計算し、`weights` は全要素 `>= 0` かつ `abs(sum(weights) - 1.0) <= 1e-12` を強制する。
  2. 整数チェックは `crypto.py` と同様に `type(x) is int`（または `isinstance(x, int) and not isinstance(x, bool)`）へ統一する。
  3. `from_dict()` で `math.isfinite()` を検証し、非有限値を拒否する。

---

### [MED-06] GitHub Actions の推移的依存パッケージのハッシュ未固定および `git push` 競合耐性不足

- **該当箇所:**
  - `.github/workflows/receiver.yml`: 31行目、57行目、63行目
  - `requirements.txt`: 1–2行目
- **問題の詳細:**
  1. `requirements.txt` は直接依存（`cryptography==46.0.4`, `py_ecc==8.0.0`）のみピン留めしており、`cffi`, `pycparser`, `eth-typing`, `eth-utils` 等の推移的依存のバージョンおよび SHA-256 ハッシュ（`pip install --require-hashes`）が固定されていない。`receiver` ジョブは `contents: write` 権限で `main` に直接 push するため、推移的依存のサプライチェーン侵害が即座にリポジトリ改ざんに直結する。
  2. 63行目の `git push origin HEAD:main` は、ジョブ実行中（最大90分）に別のコミットや手動マージが `main` に入った場合に non-fast-forward で失敗し、せっかく取得した観測・TSA 証跡を破棄してしまう。
- **具体的な破綻シナリオ:**
  推移的依存パッケージの悪意ある更新が `receiver` ジョブで実行されるリスクがある。また、メンテナーが PR をマージした直後に定期実行ジョブが終了すると push に失敗し、当該サイクルの台帳・TSA 記録が失われる。
- **推奨修正案:**
  1. `pip-compile --generate-hashes` 等で全推移的依存を含むハッシュ付きロックファイルを生成し、CI で `pip install --require-hashes -r requirements.lock` を実行する。
  2. push 前に競合検出・安全なリトライ（あるいは `main` ブランチ保護と連携した再実行戦略）を導入する。

---

### [MED-07] `crypto.py:verify_drand_pulse()` の例外握りつぶし・naive timestamp のローカル TZ 依存・`cryptography` バージョン前提の未明示

- **該当箇所:**
  - `src/asi_receiver/crypto.py`: `verify_beacon20_pulse()`（136行目）、`verify_drand_pulse()`（206–233行目）
  - `src/asi_receiver/tsa.py`: `_verify_cert_chain()`（359, 371行目）、`verify_tsr_crypto()`（522行目）
- **問題の詳細:**
  1. `verify_drand_pulse()`（208–221行目）は `except Exception: bls_ok = False` で `ImportError`（`py_ecc` 未導入）を含む全例外を理由出力なしで握りつぶすため、環境不備と署名偽造が区別できない。
  2. 同関数 225–232行目で `pulse.get("time")` にタイムゾーン情報がない（naive な）ISO 文字列が渡された場合、`dt.timestamp()` が OS のローカルタイムゾーンで解釈され、実行環境（UTC vs JST 等）によって検証結果が変わる。
  3. `cert.not_valid_before_utc` / `cert.not_valid_after_utc` は `cryptography >= 42.0` 専用 API だが、コード内でバージョン検証やエラーメッセージ出力がないため、OS 同梱の古い `cryptography`（例: 38.x）環境で実行すると `AttributeError` で原因不明のクラッシュを起こす。
- **具体的な破綻シナリオ:**
  ローカル検証者がシステム Python 環境で `verify` やテストを実行した際、`py_ecc` 欠如が「BLS12-381 署名検証失敗」と誤認されたり、`cryptography` 旧版で `AttributeError` になったりする。また、タイムゾーンなし `time` を含むパルスが環境依存で通過/失敗する。
- **推奨修正案:**
  1. `py_ecc` の `ImportError` は明確に `RuntimeError` として送出するか、戻り値に `bls_error` 理由を記録する。
  2. `pulse.get("time")` は `dt.tzinfo is None` の場合に即 `ts_ok = False` とする。
  3. モジュール初期化時に `cryptography` のバージョン（または `not_valid_before_utc` の存在）を確認し、要件未達時は明快な `RuntimeError` を出す。

---

## Low

### [LOW-01] 仕様書・マニフェスト・docstring と実装の乖離

- **該当箇所:**
  - `SPEC.md`: 97行目
  - `ASI_RECEIVER.json`: 178–183行目
  - `src/asi_receiver/crypto.py`: 5行目、10–13行目
  - `src/asi_receiver/ingest.py`: 327–329行目
  - `src/asi_receiver/tsa.py`: 10行目
  - `src/asi_receiver/engine.py`: 17行目
- **問題の詳細:**
  - `SPEC.md:97`、`tsa.py:10`、`engine.py:17` は Merkle ルートの対象を `archive/**`, `signals/**`, `state/EVALUES.json` と記述しているが、実装（`tsa.py:705`）および `trust/roots.json:73` では `state/SCHEDULE.json` も含めている。
  - `ASI_RECEIVER.json:178–183` の CLI コマンド一覧に `cli.py:243` の `probe` コマンドが欠落している。
  - `crypto.py:10–13` および `ingest.py:327–329` の docstring に旧仕様の「format validation only」という記述が残っており、実際の BLS12-381 ペアリング検証と矛盾している。また `crypto.py:5` は存在しないローカルパス `/workspace/asi-receiver/audit/auth.py` を参照している。
- **推奨修正案:**
  ドキュメント・マニフェスト・docstring を現行 v6 実装と完全に同期させ、外部検証者が仕様書から独立実装しても Merkle ルートが一致するようにする。

---

### [LOW-02] 未使用パラメータ・デッドコード・`RUNLOG.jsonl` の `nist_slots` 欠落

- **該当箇所:**
  - `src/asi_receiver/cli.py`: 248行目（`--lookback-days`）
  - `src/asi_receiver/engine.py`: 125行目（`self.lookback_days`）、440–461行目（`feed_evalues()`）、651–655行目（冗長分岐）、768–776行目（未使用変数 `tsr_info`）、1086–1088行目（直後に上書きされる `days = []`）、1351–1354行目（`_append_run_log()` の `summary` キー一覧）
  - `src/asi_receiver/ingest.py`: 27行目（未使用 `from html.parser import HTMLParser`）
- **問題の詳細:**
  - CLI オプション `--lookback-days` は `ReceiverEngine.lookback_days` に格納されるだけでどこからも参照されない。
  - `engine.py:1351–1354` の `_append_run_log()` は `nqsn_slots` と `drand` のみを `RUNLOG.jsonl` に出力し、`nist_slots` を落とし続けている。
  - `feed_evalues()` と `resolve_foresight()` 内の `tsr_info` パース処理は呼び出し元・参照元が存在しないデッドコードである。
- **推奨修正案:**
  `_append_run_log()` のサマリーキーに `"nist_slots"` を追加し、未使用の `--lookback-days`・デッドコード・未使用 import を整理・削除する。

---

### [LOW-03] `codec.iso_to_epoch_min()` の非ゼロ秒サイレント切り捨てと `encode_frame()` のペイロード検証欠如

- **該当箇所:**
  - `src/asi_receiver/codec.py`: `encode_frame()`（74–95行目）、`iso_to_epoch_min()`（330–348行目）
- **問題の詳細:**
  - `iso_to_epoch_min()` は 346行目でサブ秒（小数秒）を `ValueError` で拒否するにもかかわらず、348行目で `int(secs) // 60` により非ゼロ秒（例: `2026-01-01T00:00:59Z` → `0`）を黙って切り捨てる（検証済み）。
  - `encode_frame()` はプロファイルの最大長（1..18 / 1..6）しか見ず、フレーム種別固有のペイロード長や値域を検証しないため、デコード不能またはクラッシュするフレームを生成できる。
- **推奨修正案:**
  `iso_to_epoch_min()` で `int(secs) % 60 != 0` の場合に `ValueError("timestamp must be minute-aligned")` を送出する。また `encode_frame()` でも `_parse_type_fields()` 相当の検証を実行する。

---

### [LOW-04] テストカバレッジの重大な空白と誤解を招くテストコメント

- **該当箇所:**
  - `tests/test_core.py`: 456–466行目（`test_biased_stream_alerts`）
  - `tests/test_engine.py`: 全体
- **問題の詳細:**
  - `ingest.py` に対するユニットテストが **0件**（リダイレクト許可リスト、2MB 上限、タイムスタンプ厳密一致、不正 JSON 時の例外変換が一切未テスト）。
  - `tsa.py` の `verify_tsr_crypto()` に対する異常系テスト（SHA-1 拒否、`signedAttrs` 改ざん、EKU 欠如、CA 証明書による直接署名、不正 DER）が不足。
  - `codec.py` の `KEY_REGISTER` 短縮ペイロード（`length=1..3`）や `engine.py` の `resolve_foresight()` 異常系における `{commit_id}.json` 状態遷移、`STREAM_CHUNK` / `STREAM_CHUNK_SHORT` 混在のテストが存在しない。
  - `tests/test_core.py:461` では 512-bit ストリーム `nqsn_marginal` に `s=64` を渡しつつ `# all bits matched` と誤記している（実際は 64/512 であり負の $\lambda$ でアラート発火している）。
- **推奨修正案:**
  上記すべての異常系・境界値・セキュリティ回帰テスト（モック HTTP サーバを用いた `ingest.py` / `request_tsa()` テストを含む）を追加する。

---

### [LOW-05] 公開リポジトリとしてのセキュリティ衛生（ポジティブ確認と改善余地）

- **該当箇所:**
  - `.github/workflows/receiver.yml`、`trust/tsa_ca/*`、リポジトリ全体
- **確認結果と推奨:**
  - **良好な点:** 秘密鍵・トークン等の機密情報露出なし。`actions/checkout` はフルコミット SHA（`11bd7190...`）でピン留め済み。`tests` ジョブは `contents: read` および `persist-credentials: false` を徹底し、`pull_request_target` を使っていない。デコード済みペイロードは hex/JSON の不活性データとして扱われ、`eval` / `exec` / シェル展開を伴う実行経路は存在しない。
  - **改善余地:** `git config` / `git commit` を行う `receiver` ジョブでも、不要なステップへの `GITHUB_TOKEN` 露出を避けるため `persist-credentials: false` のうえ最終 push 時のみ認証を渡す構成や、`CODEOWNERS` / ブランチ保護ルール（`main` への強制 push 禁止・必須レビュー）の明文化が望ましい。

---

## 優先対応ロードマップ

1. **即時対応（Critical / High セキュリティ・クラッシュ）:**
   - **CRIT-01**: NQSN / NIST の証明書ピン留め検証を `ingest.py` と `engine.py`（取り込み・`verify()` 双方）で必須化
   - **CRIT-02**: `tsa.py` の SHA-1 削除、`signatureAlgorithm`・`ESSCertIDv2`・`nonce` 検証追加、DER/X.509 例外保護
   - **HIGH-01 / HIGH-05**: `KEY_REGISTER` 長さチェック追加、`ingest.py` の `certificateId` 検証および `IngestError` / 解析例外の捕捉
   - **HIGH-07**: `.github/workflows/receiver.yml` の `concurrency.group` を PR と本番定期実行で分離
2. **短期対応（High 状態整合性・監査性）:**
   - **HIGH-02 / HIGH-03**: `resolve_foresight()` 異常系でのコミット状態更新、`commit_id` 設計と鍵バインディング順序の整理
   - **HIGH-04**: `verify()` のパス境界検証、`EXPIRED_MISSING`・`digest_match`・履歴単調性・最新 ACK 整合チェックの補完
   - **MED-04**: 第2 TSA（DigiCert 等）のルート CA 配備によるフェイルオーバー復旧
3. **中長期対応（スケーラビリティ・保守性）:**
   - **HIGH-06**: 増分検証・高速 BLS 実装への移行、台帳マニフェストおよび `RUNLOG.jsonl` の肥大化対策
   - **MED-01〜07 / LOW-01〜05**: リダイレクト検証統一、`stream_id` 名前空間分離、依存ハッシュ固定、仕様書同期、異常系テスト拡充
