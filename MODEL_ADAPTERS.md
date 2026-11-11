# Model Adapter Compatibility Report (`sherlock_adapters.zip`)

## 1. Archive Inspection Summary

Inspected `../sherlock_adapters.zip` (`574,493,539` bytes, unmodified) directly via Python `zipfile` and `safetensors` header parsing.

Staged read-only into `Agentic-Sherlock-AI/models/adapters/<discovered_name>/` (weights `*.safetensors` and `*.bin` excluded from Git via `.gitignore`).

---

## 2. Discovered Adapters & Exact Configuration Matrix

| Discovered Folder | Target Agent Mapping | Base Model (`base_model_name_or_path`) | Architecture / Class | LoRA Rank (`r`) | LoRA Alpha | Dropout | Target Modules | PEFT Version | Tensors / Dtype | Max Context / Pad Token |
|---|---|---|---|---:|---:|---:|---|---|---|---|
| `network` | **Network Agent** | `unsloth/Qwen2.5-7B-Instruct-bnb-4bit` | `Qwen2ForCausalLM` (`unsloth_fixed: true`) | `8` | `16` | `0.0` | `q_proj, k_proj, v_proj, o_proj, gate_proj, up_proj, down_proj` | `0.20.0` | `392` (`F32`), `[8, 3584]` / `[8, 18944]` | `32768` / `<|vision_pad|>` |
| `memory` | **Memory Agent** | `Qwen/Qwen3-8B` | Qwen3-8B | `8` | `16` | `0.05` | `q_proj, k_proj, v_proj, o_proj, gate_proj, up_proj, down_proj` | `0.21.0` | `504` (`F32`), `[8, 4096]` / `[8, 12288]` | `131072` / `<|endoftext|>` |
| `disk` | **Disk Agent** | `Qwen/Qwen3-8B` | Qwen3-8B | **`16`** | **`32`** | `0.05` | `q_proj, k_proj, v_proj, o_proj, gate_proj, up_proj, down_proj` | `0.21.0` | `504` (`F32`), `[16, 4096]` / `[16, 12288]` | `131072` / `<|endoftext|>` |
| `logs` | **Log Agent** | `Qwen/Qwen3-8B` | Qwen3-8B | `8` | `16` | `0.05` | `q_proj, k_proj, v_proj, o_proj, gate_proj, up_proj, down_proj` | `0.19.1` | `504` (`F32`), `[8, 4096]` / `[8, 12288]` | `131072` / `<|endoftext|>` |
| `registry` | **Registry Agent** | `Qwen/Qwen3-8B` | Qwen3-8B | `8` | `16` | `0.05` | `q_proj, k_proj, v_proj, o_proj, gate_proj, up_proj, down_proj` | `0.21.0` | `504` (`F32`), `[8, 4096]` / `[8, 12288]` | `131072` / `<|endoftext|>` |
| `base_cybersecurity` | **Base Domain Adapter (Supervisor Fallback Candidate — Not Dedicated Supervisor)** | `Qwen/Qwen3-8B` | Qwen3-8B | `8` | `16` | `0.05` | `q_proj, k_proj, v_proj, o_proj, gate_proj, up_proj, down_proj` | *(unset)* | `504` (`F32`), `[8, 4096]` / `[8, 12288]` | `131072` / `<|endoftext|>` |

### Additional Discovered Artifacts Inside ZIP
- `disk/V7_T4_TRAINING_SUMMARY.json`: confirms V7 training on Tesla T4, 4-bit NF4 double quantization (`paged_adamw_8bit`), `613` train / `500` validation examples, `3` epochs, `max_length=640`, `max_target_length=320`, final `training_loss=0.078189`, `global_step=462`.
- `base_cybersecurity/` ships full tokenizer files (`vocab.json`, `merges.txt`, `added_tokens.json`, `special_tokens_map.json`), including `<think>` (`151667`), `</think>` (`151668`), `<tool_call>` (`151657`), `</tool_call>` (`151658`).
- `disk/`, `logs/`, `memory/`, `registry/`, `network/` ship `tokenizer.json`, `tokenizer_config.json`, `chat_template.jinja`, `adapter_config.json`, `adapter_model.safetensors`, and `README.md`.

---

## 3. Critical Compatibility Findings

1. **Split Base-Model Requirement (Critical):**
   - `network` is trained on **`unsloth/Qwen2.5-7B-Instruct-bnb-4bit`** (28 layers, `3584` hidden dim, `392` LoRA tensors).
   - `disk`, `logs`, `memory`, `registry`, and `base_cybersecurity` are trained on **`Qwen/Qwen3-8B`** (36 layers, `4096` hidden dim, `504` LoRA tensors).
   - **Implication:** A single base model cannot host all 5 agent adapters simultaneously. The Inference Gateway (`inference/`) **must** maintain base-model compatibility checks (`adapter_base_model == loaded_base_model`) and load or route across **two** base models (`Qwen/Qwen3-8B` multi-adapter host + `unsloth/Qwen2.5-7B-Instruct-bnb-4bit` host, or VRAM-managed swap on a single 24GB RTX 4090 / 15GB T4 Colab GPU).
2. **Missing Dedicated `supervisor` Adapter (Critical Disclosure):**
   - `sherlock_adapters.zip` contains **no** `supervisor/` folder.
   - `Agentic-Sherlock-AI` does **not** fabricate a `supervisor` adapter. The Supervisor Agent uses deterministic cross-agent coordination + RAG + explicit base-model / `base_cybersecurity` (`Qwen/Qwen3-8B`) synthesis, and the Adapter Registry explicitly records `supervisor_adapter_present: false`, `configured_adapter: "base_cybersecurity"`.
3. **Different LoRA Rank on `disk` (`r=16` vs `r=8`):**
   - `peft` supports multi-adapter hot-swapping across different ranks (`r=8` and `r=16`) on the same `Qwen/Qwen3-8B` base model via `PeftModel.load_adapter(..., adapter_name=...)` + `set_adapter(...)`, provided `peft>=0.21.0` (matching the highest config `peft_version: 0.21.0`).
4. **Different Pad Token on `network`:**
   - `network/tokenizer_config.json` uses `pad_token: "<|vision_pad|>"` and `model_max_length: 32768`; Qwen3 adapters use `pad_token: "<|endoftext|>"` and `model_max_length: 131072`. Each base model slot must load its matched tokenizer.
5. **Local Workstation Runtime Gap (Honest Verification Status):**
   - Current host has `torch 2.13.0+cpu` (`cuda: False`) and lacks `transformers`, `peft`, `bitsandbytes`, and `accelerate`. Live weight inference validation is therefore **blocked on this CPU-only environment** and must be executed against either a CUDA workstation (RTX 4090 with `inference/requirements-gpu.txt`) or the Google Colab GPU Bridge notebook (`inference/colab/Agentic_Sherlock_Inference_Bridge.ipynb`). Structural integrity (`safetensors` header verification, JSON config validation, tensor shapes vs base-model specs) passes locally and is enforced in unit tests.

