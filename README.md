# yct-developer

Public, clean runtime distribution and prebuilt multi-platform releases for **`yct-developer`** — the native Go Pre / In / Post engineering gate, static/AST auditor, and compiled rule-card engine.

This repository is automatically synced from the private upstream knowledge repository (`g-developer/yct-developer-dev`) via a strict runtime allowlist:
- **Contains**: Go CLI source (`yct-developer/`), compiled rule snapshots (`catalog/cards-v2.snapshot.json`, `catalog/p3-bindings.v1.json`, `catalog/v2-*.yaml`), schemas (`schemas/`), skill instructions (`SKILL.md`, `core/`, `assets/`), and evaluation specs (`eval/`).
- **Excludes**: raw PDFs, book texts, raw ingested sources, full asset maps, and internal governance history.

## Quick Install (Recommended)

Installs the prebuilt `yct-developer` binary (`~/.local/bin/yct-developer`), skill bundle (`~/.agents/skills/yct-developer`), and rule snapshot (`~/.local/catalog/cards-v2.snapshot.json`) with SHA-256 verification:

```bash
curl -fsSL https://raw.githubusercontent.com/g-developer/yct-developer/main/install.sh | bash
```

With project onboarding (`doctor`):

```bash
curl -fsSL https://raw.githubusercontent.com/g-developer/yct-developer/main/install.sh | bash -s -- --root /path/to/your/repo
```

## Install via `go install`

```bash
go install github.com/g-developer/yct-developer/yct-developer/v2/cmd/yct-developer@latest
```

## Build from Source

```bash
git clone --depth 1 https://github.com/g-developer/yct-developer.git ~/.agents/skills/yct-developer
cd ~/.agents/skills/yct-developer/yct-developer
go build -o ~/.local/bin/yct-developer ./cmd/yct-developer
yct-developer init --global
yct-developer doctor --root /path/to/your/repo --fix \
  --snapshot-source ~/.agents/skills/yct-developer/catalog/cards-v2.snapshot.json --json
```
