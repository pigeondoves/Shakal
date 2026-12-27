<p align="center">
  <img src="logo.jpg" alt="Shakal — AI Mode Tools" width="320">
</p>

**English** | [Русский](README.ru.md)

**Author Mirrors:** [GitHub (`@pigeondoves`)](https://github.com/pigeondoves) · [Gitee (`@dimpablo`)](https://gitee.com/dimpablo) · [Hugging Face (`@dimpablo`)](https://huggingface.co/dimpablo)

# Shakal — AI Mode Tools

**Shakal** is a zero-GPU CLI toolkit for managing long-running **Google AI Mode (`udm=50`)** threads on low-RAM machines: thread resurrection via MITM memory-guarded browser automation, 4-cascade scientific dialogue compression (`bs4` + `ACON` + `RapidFuzz` + `TF-IDF`), and long-context capacity spectrometry (`RULER` + `NoLiMa` + `Ada-LEval`).

## Installation (`pip -e`)

```bash
git clone https://github.com/pigeondoves/Shakal.git
cd Shakal
pip install -e .
```

## CLI Usage

```bash
# 0. First-time setup: sign in to Google in a visible browser window (auto-triggered if profile is missing)
shakal -login

# 1. Compress a folder of raw chat logs (*.md / *.txt) into a single clean digest
shakal ../chat_stories --budget-kb 150

# 2. Download & compress a multi-thread project list (one URL per line in project.txt)
shakal -resurrect --save project.txt

# 3. Resurrect a single heavy thread (from URL, file, or clipboard) into a fresh session
shakal -resurrect

# 4. Run the long-context capacity spectrometer (binary search for transport & cognitive horizon)
shakal -measure --min-kb 32 --max-kb 512 --step-kb 32
```

## Tools Included

1. **`shakal.py` (4-Cascade Compressor & Unified Router):** Strips embedded HTML/JS web dumps (*Selective Context*), prunes dead-end tracebacks (*ACON*), deduplicates repeated code/prompts via C++ *RapidFuzz* (*LongCodeZip*), and packs the highest-information episodes via *TF-IDF* (*Recursive Dialogue Memory*).
2. **`resurrection.py` (`ShieldProxy` + `MemoryGuard` + `Camoufox`):** Local TLS MITM proxy and `/proc/<pid>/smaps_rollup` PSS watchdog that prevents browser OOM crashes when dumping or resurrecting heavy threads.
3. **`measurement.py` (Context Spectrometer):** Injects multi-depth probes (Multi-key NIAH, Variable Tracking, NoLiMa semantic rules, and EOF tail seals) to measure real transport and reasoning limits.
