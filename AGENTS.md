# agentsys — как вызывать, не читая репозиторий

Тяжёлую работу не делать в этом контексте. Один вход:

    python3 scripts/agentsys.py status
    python3 scripts/agentsys.py ask --role summarizer --text "короткий вопрос"
    python3 scripts/agentsys.py ask --print --role coder --text "..."

`status` — память, щит, сжатый журнал. `ask` открывает новый тред Google AI без истории, через `json_shield`, и печатает только выжимку. `--print` показывает команду и не запускает браузер.

Не открывать и не читать `links/убийца VRAM и ОЗУ`. Если свободно меньше 700 МБ, `ask` сам откажется. Роли: summarizer, coder, reviewer, orchestrator. Промпты лежат в `prompts/`.
