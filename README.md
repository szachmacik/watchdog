# watchdog

Infrastructure monitor (`watchdog.py`). It checks Coolify-hosted apps on an interval, uses a local Ollama model to analyse anomalies, and reports through Supabase.

## How to run

`pip install -r requirements.txt`, then `python watchdog.py`. The `Dockerfile` runs the same command.

## Environment variables

- `CHECK_INTERVAL`
- `COOLIFY_TOKEN`
- `COOLIFY_URL`
- `OLLAMA_MODEL`
- `OLLAMA_URL`
- `SUPABASE_KEY`
- `SUPABASE_URL`
