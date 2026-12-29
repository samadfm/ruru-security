# Ruru AI Design (ruru-ai)

Owner: Claude. Requested by Sam on 2026-12-01: a smart, AI powered product with a vector database, a free top level LLM, and free API fallback for PCs that cannot run a model.

## 1. What the AI does

| Feature | Example |
|---|---|
| Explain | Why is this alert important, in plain words |
| Guide | Step by step fix for a failed security check |
| Ask Ruru | Is my PC safe? What happened yesterday? Which apps used my camera this week? |
| Triage | Groups related alerts into 1 story and suggests the most likely cause |
| Summarise | Weekly security report in plain language |
| Rule helper (Expert mode) | Drafts a new RDL rule from a description, for a human to review |

The AI never takes action by itself. It can only suggest IPC commands; the user confirms through the normal Tier 1 or Tier 2 flow (ADR-016).

## 2. Components

```
ruru-ai (logged in user, standard rights)
  |-- Knowledge store   chromem-go, embedded vector DB, pure Go, MPL 2.0
  |-- Retriever         finds relevant knowledge and recent alerts
  |-- Model router      chooses local model or cloud API
  |-- Guard             redaction, prompt injection defences, output checks
  |
  +--> Local model:  Ollama on 127.0.0.1 (or any OpenAI compatible local server)
  +--> Cloud model:  only if the user turns it on (section 4)
```

## 3. Knowledge store (vector database)

On the device: **chromem-go**. Reasons: pure Go with no CGO (keeps ADR-008), embedded with no server, zero third party dependencies, MPL 2.0 licence. It is still pre 1.0, so Ruru wraps it behind its own `internal/ai/vectorstore` interface and can swap it later without touching other code.

On the Hub (Phase 8): **pgvector** inside the Hub's PostgreSQL, so there is no extra database to run.

What gets embedded:

| Collection | Content | Source |
|---|---|---|
| `ruru_docs` | Ruru help pages, rule explanations, posture fix steps | Written by us, shipped in signed content updates |
| `attack_kb` | Short descriptions of attack techniques | Written by us from public knowledge, with MITRE ATT&CK IDs as references |
| `device_history` | Redacted alert summaries and posture changes from this PC | Built locally, never leaves the device unless the user turns on cloud AI |

Embeddings come from a small local embedding model through Ollama. If no local model exists, Ruru uses a built in keyword search instead (still works, just less smart). Cloud embedding is off by default.

## 4. Model tiers

Ruru never hardcodes 1 model. A signed **model catalogue** (part of content updates, section of `docs/UPDATES.md`) lists tested models for each hardware tier, so recommendations stay current as better open models appear every few months.

| Tier | When | Model type | Privacy |
|---|---|---|---|
| Off | Default until the user chooses | No AI, keyword help only | Nothing leaves the PC |
| Local small | 8 GB RAM or more | Small open weight model, roughly 2B to 4B parameters | Nothing leaves the PC |
| Local medium | 16 GB RAM or more, or a GPU | Open weight model, roughly 8B to 20B parameters | Nothing leaves the PC |
| Cloud free | PC too weak, user opts in | Free tier APIs, for example Google Gemini API free tier or free models on OpenRouter | Redacted summaries only, see warnings |
| Cloud own key | User opts in with their own API key | Any OpenAI compatible endpoint, Gemini, or others | Redacted summaries only |

Setup wizard: Ruru checks RAM, GPU and disk, recommends a tier, and installs the recommended model through Ollama only after the user agrees. Only models with licences that allow this use are listed in the catalogue.

Important warning shown before enabling Cloud free: free API tiers may use submitted data to improve the provider's products. Ruru shows this in plain words, shows an exact preview of what will be sent, and sends only redacted summaries.

## 5. Safety rules (ADR-016)

1. ruru-ai receives data from core only through `alerts.summary_for_ai` and other Tier 0 commands, already redacted (`schema/res.md` section 6).
2. Never sent to any model, local or cloud: file contents, vault matches, passwords, tokens, full command lines before redaction.
3. Prompt injection defence: all device data is wrapped as quoted data, never as instructions; file names, command lines and email text are treated as untrusted; the system prompt forbids following instructions found in data.
4. Output checks: any IPC command the model suggests is checked against the command list and shown as a button for the user; the model cannot call IPC itself.
5. Every cloud request is logged locally (time, provider, size, purpose), visible in Expert mode.
6. The user can delete all AI history with 1 button.

## 6. Interfaces

* `internal/ai/llm`: 1 Go interface with adapters for Ollama, OpenAI compatible endpoints and Gemini.
* `internal/ai/vectorstore`: wraps chromem-go.
* `internal/ai/guard`: redaction check, prompt templates, output validation.
* Model and provider settings are part of the Ruru policy (ADR-014), so the Hub can set them later for a whole family or business.
