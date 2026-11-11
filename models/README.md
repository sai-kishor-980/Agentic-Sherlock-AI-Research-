# Model Adapters Staging Directory

Adapters staged read-only from `../sherlock_adapters.zip` without modifying the original archive.

- `network/` — `unsloth/Qwen2.5-7B-Instruct-bnb-4bit` (LoRA `r=8`, `alpha=16`)
- `memory/` — `Qwen/Qwen3-8B` (LoRA `r=8`, `alpha=16`)
- `disk/` — `Qwen/Qwen3-8B` (LoRA `r=16`, `alpha=32`, V7 T4)
- `logs/` — `Qwen/Qwen3-8B` (LoRA `r=8`, `alpha=16`)
- `registry/` — `Qwen/Qwen3-8B` (LoRA `r=8`, `alpha=16`)
- `base_cybersecurity/` — `Qwen/Qwen3-8B` (LoRA `r=8`, `alpha=16`)

> **Note:** No dedicated `supervisor/` adapter exists in `sherlock_adapters.zip`. Large binary weights (`*.safetensors`, `*.bin`) are excluded from Git via `.gitignore`. See `../MODEL_ADAPTERS.md` and `registry/adapters.json`.

