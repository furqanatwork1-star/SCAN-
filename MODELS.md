# SCAM model registry

The app never runs ML on the phone. It calls the FastAPI server, reads
`GET /api/v1/models`, and shows a card as **Coming soon** whenever a model is
disabled. Enabling one of models 2–4 therefore needs **no app rebuild**: drop
the files into `server/app/model_registry/<id>/` and set `"enabled": true`.

## Registry layout

```
server/app/model_registry/
├── fake_profile/          # model 1 – enabled
│   ├── config.json
│   ├── hf_config.json
│   ├── model.int8.onnx    # 82.6 MB, ONNX Runtime int8
│   └── tokenizer/
│       ├── vocab.json
│       ├── merges.txt
│       └── tokenizer_config.json
├── fake_website/          # model 2 – disabled (config only)
│   └── config.json
├── spam_message/          # model 3 – disabled (config only)
│   └── config.json
└── image_verify/          # model 4 – disabled (config only)
    └── config.json
```

Each `config.json` declares:

| key | meaning |
| --- | --- |
| `id` | stable id used by `/api/v1/models` and `ScanResult.model_id` |
| `enabled` | feature flag read at boot |
| `available` | computed: `enabled` **and** `required_files` present |
| `kind` | `text` / `url` / `image` |
| `model_file` | path relative to the model folder |
| `tokenizer_dir` | optional, for text models |
| `labels` | class index → label string |
| `fake_label_index` | index that means *fake / positive* |
| `required_files` | files that must exist for `available: true` |
| `endpoint` | route the app calls |
| `name` / `description` | `{en, hi}` copy shown in the UI |

`GET /api/v1/models` returns `enabled`, `available` and `coming_soon` for every
registry entry. The dashboard trusts that response, so a missing/corrupt model
degrades to "Coming soon" instead of an error.

## Model 1 — `fake_profile`

- **Source:** `hannahishimwe/fakeprofiledetection_roberta` on Hugging Face,
  trained on Tweepfake data (human tweets vs GPT-2 / RNN tweets).
- **Author's code:** `HUMAN_LABEL = 1`, so **index 0 = fake/bot**,
  **index 1 = genuine**. This mapping is in `config.json`; inverting it would
  flip every result.
- **Published metrics:** ~85.6% accuracy / 0.86 F1 **on the tweet test set**.
- **Serving:** ONNX Runtime CPU, 2 threads. FP32 was 328.6 MB; dynamic int8
  quantization reduced the shipped file to **82.6 MB** with no measurable
  label change on the calibration sample.
- **Tokenizer:** DistilRoBERTa vocab/merges, `RobertaTokenizerFast`,
  `max_length = 256`.

### Known limitation (important)

This checkpoint detects **machine-written tweets**. It was not trained on
profile bios, and it is not a scam classifier. Formal, genuine bios written by
a company or a careful person can look "bot-like" to it.

The profile endpoint therefore uses it as **one weak signal**:

```python
MODEL_WEIGHT = 0.30
fake_probability = min(0.99, max(rule_score, bot_probability * MODEL_WEIGHT))
```

- Transparent scam-pattern rules (money bait, off-platform handles/links,
  throwaway account age, follower ratio, empty-but-promotional accounts) drive
  the risk score.
- A 99% "bot" model output alone can raise risk to about 30% — never enough to
  condemn a genuine profile. The reasons list always explains which signals
  fired.
- The published 85.6% must not be quoted as "accuracy for scam profiles". The
  About screen and every report carry the "not a final verdict" disclaimer.

## Enabling model 2, 3 or 4 later

1. Add the model files under `server/app/model_registry/<id>/`.
2. Set `"enabled": true`, fill `model_file`, `labels`, `fake_label_index`,
   `required_files` and copy.
3. Implement / point the matching predictor in `server/app/inference/`.
4. Restart the server. The app picks the change up from `/api/v1/models` on the
   next launch/refresh — no APK update, no rebuild.

The disabled configs are valid placeholders: they surface as "Coming soon" with
the correct bilingual names and descriptions.
