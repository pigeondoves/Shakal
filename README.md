<p align="center">
  <img src="logo.jpg" alt="Shakal — AI Mode Tools" width="320">
</p>

**English** | [Русский](README.ru.md)

**Official Mirrors:** [GitHub (`@pigeondoves`)](https://github.com/pigeondoves) · [Gitee (`@dimpablo`)](https://gitee.com/dimpablo) · [Hugging Face (`@dimpablo`)](https://huggingface.co/dimpablo)

# Shakal — AI Mode Tools

A lightweight, zero-GPU CLI toolkit (**< 60 MB RAM**) for managing long-running **Google AI Mode (`udm=50`)** sessions on modest hardware: memory-guarded thread archiving, 4-cascade scientific dialogue compression, and long-context capacity spectrometry.

## Why `Shakality`?

In Russian internet folklore, *"jackaling"* (`шакалить` — the local cousin of *"Needs More JPEG"*) means compressing an image into blocky artifacts. **Shakal** flips the meme into a deterministic engineering principle: **lossy on browser fluff, lossless on the "polymers"**.

Instead of loading a multi-gigabyte neural compressor into RAM just to clean text, `shakal` strips away HTML/JS page chrome, dead-end tracebacks, and repeated listings while keeping **100% of CLI commands, file paths, commit hashes, and DOIs** intact—preventing browser OOMs, AJAX stream timeouts, and *Lost in the Middle* degradation.

### Benchmark Metrics (`Shakality` Scale)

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
pip install -e .
```

## CLI Usage

```bash
# 0. Initialize local browser profile & proxy CA certificate (auto-runs on first use)
shakal -login

# 1. Compress a folder of raw chat logs (*.md / *.txt) into a single clean digest
shakal ../chat_stories --budget-kb 150

# 2. Archive & compress a multi-thread project list (one URL per line in project.txt)
shakal -resurrect --save project.txt

# 3. Carry over a single heavy thread (from URL, file, or clipboard) into a fresh session
shakal -resurrect

# 4. Run the long-context capacity spectrometer (binary search for transport & cognitive horizon)
shakal -measure --min-kb 32 --max-kb 512 --step-kb 32
```

## Architecture & References

1. **Cascade 1 — Web Chrome Stripping (`bs4` / `lxml`):** Removes embedded HTML/CSS/JS blocks and navigation noise (*Selective Context*, DOI: `10.18653/v1/2023.emnlp-main.391`).
2. **Cascade 2 — Failure-Driven Pruning:** Collapses multi-line `Traceback` dumps and progress bars, keeping root causes and working commands (*ACON*, DOI: `10.48550/arXiv.2510.00615`).
3. **Cascade 3 — C++ Fuzzy Deduplication (`RapidFuzz`):** Merges repeated code snippets and duplicated pastes across episodes (*LongCodeZip*, DOI: `10.48550/arXiv.2510.00446`).
4. **Cascade 4 — Episodic Packing (`TF-IDF` + `numpy`):** Ranks blocks by information density and session recency (*Recursive Dialogue Memory*, DOI: `10.48550/arXiv.2308.15022`) within budget to avoid *Lost in the Middle* (`10.1162/tacl_a_00638`).
5. **OOM Guard (`resurrection.py`) & Spectrometer (`measurement.py`):** Local TLS MITM proxy (`ShieldProxy`) and `/proc/<pid>/smaps_rollup` PSS watchdog (`MemoryGuard`), paired with horizon calibration (*RULER*, `10.48550/arXiv.2404.06654`; *NoLiMa*, `10.48550/arXiv.2502.05167`).
