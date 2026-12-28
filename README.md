---
license: other
license_name: bsl-1.1
license_link: LICENSE
tags:
  - cli
  - context-compression
  - llm-tools
  - memory-management
---

<p align="center">
  <img src="logo.jpg" alt="Shakal — AI Mode Tools" width="320">
</p>

**English** | [Русский](README.ru.md)

**Official Mirrors:** [GitHub (`pigeondoves/Shakal`)](https://github.com/pigeondoves/Shakal) · [Gitee (`dimpablo/Shakal`)](https://gitee.com) · [Hugging Face (`dimpablo/Shakal`)](https://huggingface.co)

# Shakal — AI Mode Tools

Zero-GPU CLI toolkit (**< 60 MB RAM**) for long-running **Google AI Mode (`udm=50`)** sessions on modest hardware: memory-guarded thread archiving, 4-cascade dialogue compression, and long-context capacity spectrometry.

**Principle:** *Lossy on browser fluff, lossless on the "polymers".* Instead of loading a multi-gigabyte neural model just to clean text, `shakal` strips HTML/JS chrome, dead-end tracebacks, and repeated listings while keeping **100% of CLI commands, file paths, commit hashes, and DOIs** intact.

## Benchmark Metrics (`Shakality` Scale)

Measured across 8 multi-turn development sessions (`chat_stories/`, **5.86 MB** of raw logs with embedded DOM and code blocks):

| Pipeline Stage | Data Volume | Blocks | Notes |
| :--- | :---: | :---: | :--- |
| **Raw Session Dumps (`01..08`)** | **5,856.8 KB** | — | Unfiltered thread dumps with HTML menus & tracebacks |
| **After HTML Strip & C++ Dedup** | **5,021.7 KB** | 1,397 | UI noise, dead-end errors & repeated blocks removed |
| **Final Digest (`shakal_digest.md`)** | **148.2 KB** | ~37k tok | **`Shakality = 39.5x`** (zero lost commands or DOIs) |

## Installation (`pip -e`)

```bash
git clone https://github.com/pigeondoves/Shakal.git
cd Shakal
pip install --break-system-packages -e .
```

## CLI Usage

```bash
# 0. Optional: open a visible browser window to initialize or refresh ~/.camoufox_profile
shakal -login

# 1. Compress a folder of raw chat logs (*.md / *.txt) into a single clean digest
shakal ../chat_stories --budget-kb 150

# 2. Archive & compress a multi-thread project list (one URL per line) within a target KB budget
shakal -resurrect link.txt  # without compression
shakal -resurrect project.txt --shakal [--save] --budget-kb 150

# 3. Carry over a single heavy thread (from URL, file, or clipboard) into a fresh session,
#    copy the new thread URL to clipboard, and open it via xdg-open (or browser fallback)
shakal -resurrect [--port 8899]

# 4. Run the long-context capacity spectrometer (binary search for transport & cognitive horizon)
shakal -measure --min-kb 32 --max-kb 512 --step-kb 32
```

> **Automatic Proxy & Browser Handover:** `shakal -resurrect` automatically starts a local `ShieldProxy` instance on `127.0.0.1:8899` (customizable via `--port`) to cap oversized JSON payloads and prevent browser OOM crashes, then hands off the resurrected URL via `xclip`/`xsel`/`wl-copy` and `xdg-open`.

## Architecture & References

1. **Cascade 1 — Web Chrome Stripping (`bs4` / `lxml`):** Removes embedded HTML/CSS/JS blocks and navigation noise (*Selective Context*, DOI: `10.18653/v1/2023.emnlp-main.391`).
2. **Cascade 2 — Failure-Driven Pruning:** Collapses multi-line `Traceback` dumps and progress bars, keeping root causes and working commands (*ACON*, DOI: `10.48550/arXiv.2510.00615`).
3. **Cascade 3 — C++ Fuzzy Deduplication (`RapidFuzz`):** Merges repeated code snippets and duplicated pastes across episodes (*LongCodeZip*, DOI: `10.48550/arXiv.2510.00446`).
4. **Cascade 4 — Episodic Packing (`TF-IDF` + `numpy`):** Ranks blocks by information density and session recency (*Recursive Dialogue Memory*, DOI: `10.48550/arXiv.2308.15022`) within budget to avoid *Lost in the Middle* (`10.1162/tacl_a_00638`).
5. **OOM Guard (`resurrection.py`) & Spectrometer (`measurement.py`):** Auto-managed local TLS MITM proxy (`ShieldProxy`) and `/proc/<pid>/smaps_rollup` PSS watchdog (`MemoryGuard`), paired with horizon calibration (*RULER*, `10.48550/arXiv.2404.06654`; *NoLiMa*, `10.48550/arXiv.2502.05167`).

## License & Contact

Licensed under **Business Source License 1.1 (`BUSL-1.1`)**, changing to **Apache-2.0** on `2030-12-27` (see `LICENSE`).
Contributing, collaboration, or commercial licensing:

- **Telegram:** [@pigeondoves](https://t.me/pigeondoves)
- **Email:** [dimpablo@yandex.ru](mailto:dimpablo@yandex.ru)
