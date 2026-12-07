# SCAN — check before you trust

Flutter (Android-first) app + FastAPI inference server + Supabase backend that
flags fake profiles, fake websites, spam/fraud messages and manipulated images.
Every result is a **risk estimate**, never a guarantee.

```
app/                    Flutter app (Riverpod, go_router, Material 3)
server/                 FastAPI inference server (ONNX Runtime, CPU)
supabase/migrations/    Postgres schema, RLS, admin rules, storage
scripts/                icon generator + end-to-end verification
docs/                   deployment, OAuth, release, testing
MODELS.md               model registry + model 1 limitations
```

## Features

- **Model registry / feature flags.** The app reads `GET /api/v1/models`.
  Disabled models render as **Coming soon**; enabling one later needs only files
  + `config.json` on the server, no APK update.
- **Model 1 live:** RoBERTa fake-profile detector, exported to 82.6 MB int8
  ONNX, loaded once, CPU-only. It detects machine-written tweets, so on bios it
  is only one weak signal (`MODEL_WEIGHT = 0.30`) combined with transparent
  scam-pattern rules. See `MODELS.md`.
- **Trust score:** `round((1 - fake_probability) * 100)`, zones RED 0–29,
  YELLOW 30–69, GREEN 70–100 in one config constant, shown as number + text +
  icon (never colour alone). Confidence < 60% → “Not sure, please verify
  manually”.
- **Auth:** Google + email/password via Supabase. Splash → Google → set password
  (min 8) → fill info → dashboard. Deep link
  `com.scam.app://login-callback/`.
- **Dashboard:** four detector cards + history, drawer with edit profile, theme
  (system / light / dark), language (English / हिन्दी), logout, admin entry.
- **Reports:** branded one-page PDF + PNG card rendered on the device with the
  Flutter text engine (Devanagari shapes correctly), saved to Downloads with
  MediaStore on Android 10+ (no legacy storage permission), Open + share sheet,
  and re-open/re-download/re-share from History.
- **Back button:** dashboard is the root; Back shows “Press back again to exit”
  and exits only on a second press within 2 s. Auth screens are never reachable
  with Back after login.
- **Admin:** exactly four admins enforced by the database. Users can never write
  their own `role`/`is_blocked`; admins cannot block, delete or demote admins.
  Every admin RPC writes an audit row.
- **Themes:** dark = pure black + gold/rose-gold; light = white + sky blue
  `#1E88E5`. System default, remembered.
- **Privacy:** images are processed in memory and never stored; messages/bios
  are not retained (only a ≤500-char summary in History). The APK contains only
  the Supabase URL + anon key — never the service_role key.

## Quick start

### 1. Server

```powershell
cd server
python -m venv .venv; .\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env      # fill SUPABASE_*
uvicorn app.main:app --port 8000
python -m pytest -q              # 10 passed
```

### 2. Supabase

Run `supabase/migrations/0001…0004` in order, then
`supabase/scripts/configure_admins.sql` with the real four Gmail addresses.
Full steps: `docs/SUPABASE_SETUP.md`.

### 3. App

```powershell
cd app
flutter pub get
flutter analyze
flutter test                     # 9 passed
flutter run --dart-define=DEMO_MODE=true          # offline UI preview
```

Production run/build:

```powershell
flutter build apk --release --split-per-abi `
  --obfuscate --split-debug-info=build/symbols --tree-shake-icons `
  --dart-define=SUPABASE_URL=https://<ref>.supabase.co `
  --dart-define=SUPABASE_ANON_KEY=<anon-key> `
  --dart-define=INFERENCE_URL=https://<server-host>
```

Artifacts: `build/app/outputs/flutter-apk/`. Details and AAB command:
`docs/RELEASE_SIGNING.md`.

## Configuration

| define | required | notes |
| --- | --- | --- |
| `SUPABASE_URL` | yes | project URL |
| `SUPABASE_ANON_KEY` | yes | publishable/anon key only |
| `INFERENCE_URL` | yes | public HTTPS FastAPI base URL |
| `DEMO_MODE` | no | preview builds only; never ship |

Missing values degrade gracefully: the login screen says the backend is not
configured, and detector screens explain the server is unavailable instead of
crashing.

## Android

- `applicationId` / `namespace`: **`com.scam.app`**
- minSdk 24, targetSdk 36
- INTERNET, CAMERA (requested at runtime for photo capture),
  READ_MEDIA_IMAGES / READ_EXTERNAL_STORAGE (≤ 32)
- HTTPS only (`usesCleartextTraffic=false`)
- R8 minify + resource shrink, `en`/`hi` only, tree-shaken icons, split ABIs
- Release keystore: `app/android/scam-release.jks` (alias `scam`), credentials in
  gitignored `app/android/key.properties`
- Google OAuth fingerprints and console steps: `docs/GOOGLE_OAUTH.md`

## Docs

- `MODELS.md` — registry contract and the profile-model limitation
- `docs/DEPLOYMENT.md` — Hugging Face Spaces / Render
- `docs/SUPABASE_SETUP.md` — migrations, RLS, admin verification
- `docs/GOOGLE_OAUTH.md` — SHA-1/SHA-256, clients, redirect URIs
- `docs/RELEASE_SIGNING.md` — keystore, build commands, size report
- `docs/TESTING.md` — test matrix, back-button, RLS, blockers

## Status

Implemented and passing locally: server (10 tests), Flutter analysis,
9 Dart tests, admin schema/RLS, PDF/PNG reports, Android release pipeline.

Waiting on user-supplied credentials to finish live integration: Supabase keys,
four admin Gmails, HF/Render token, Google OAuth client, package confirmation.
See `docs/TESTING.md` → “Current blockers”.
