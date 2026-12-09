# META Auto Dump

## 実行方法

```bash
python -m pip install -r requirements.txt
python mtk_meta_emmc_dump.py --output ./dump/mmcblk0.img
```

既存の出力ファイルを置き換える場合のみ、次を指定します。

```bash
python mtk_meta_emmc_dump.py --output ./dump/mmcblk0.img --overwrite
```

自己テスト:

```bash
python mtk_meta_emmc_dump.py --self-test
```

## 処理の流れ

1. PreloaderのUSBシリアル `0E8D:2000` を検出します。
2. `READY` を確認し、`METAMETA` とV1/V2パラメータを所定の順序で送信します。
3. `ATEMATEX` の受信後に `DISCONNECT` を送り、旧接続を閉じます。`OK\n` は必須とせず、同じUSBポート上で `0E8D:2007` が再列挙されたことを確認します。
4. METAシリアルを開き、`TestAlive` で通信を確認します。
5. `FileOperation` で `/dev/block/mmcblk0` を読み出し、IMGとして保存します。
6. EOF・転送offsetを確認し、SHA-256を計算します。
7. 端末のpolicyによってはダンプが許可されていない場合があります。

## 進捗と保存
mmcblk0の全体サイズは取得出来なくてもそのまま進行します。
転送中のデータは `mmcblk0.img.part` に保存されます。転送が正常に完了した場合だけ `mmcblk0.img` に確定し、途中で失敗した場合は `.part` を残します。
