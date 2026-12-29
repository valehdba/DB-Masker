# Interface architecture

PySide6 with Qt Widgets, on top of the engine that the command line uses. The interface decides nothing about
safety: it shows the decisions of `dbmasker.engine`.

```mermaid
flowchart TB
    subgraph gui [dbmasker.gui]
        W[main_window: navigation, palette, status bar] --> P[pages: one widget per page]
        P --> C[components: grid, badges, charts, options]
        C --> D[design: tokens, icons, style sheet]
        P --> S[services/session: AppState]
        P --> J[services/jobs: ScanController, JobController]
        J --> S
        S --> T[services/tasks: Worker = QThread]
    end
    T --> E[engine: targets, approval, runner, verify]
    T --> F[detect: scanner, rules]
    E --> A[db: one adapter per engine]
    F --> A
    CLI[dbmasker.cli] --> E
    CLI --> F
```

| Part | Task |
|---|---|
| `AppState` | connection, scan, plan with undo, validation. Emits signals; pages never call each other |
| `ScanController`, `JobController` | one scan or job at a time; survive a change of page or language |
| `Worker` | runs a function in a thread; its last progress report is delivered at most a few times per second |
| `RecordModel`, `RecordProxy` | `QAbstractTableModel` over Python objects; search, column filters, several sort keys |
| `DataGrid` | the only table widget: frozen columns, column menu, copy, saved layout |
| `design/tokens.py` | every color and size. No page sets a color of its own |
| `i18n.tr` | texts; catalogs are Qt `.qm` files built from `tools/translations/*.json` |

## Rules

- **No database call in the interface thread.** Pages pass a function to `AppState.run`.
- **Stale results are dropped.** Each connection has a number; a result that belongs to an older one is ignored.
- **Closing is safe.** Running work is asked to stop after its batch, and the window waits for it.
- **`blockers()` and the engine agree.** The Execute button follows `components/options.blockers`, and
  `JobRunner` checks everything again. Enabling the button by force would not start a job.
- **No values.** Findings, reports, logs and history hold counts. Original values appear only in a preview the
  user asks for, and are neither saved nor logged.
- Preferences are in `QSettings`, connection profiles in `profiles.json` without passwords.

## Adding a page

Derive from `Page`, implement `shown()`, and register it in `navigation()` and `_build_pages()`. Then add its texts
to the three catalogs: `python tools/translations.py list` prints what is missing.

## Tests

`tests/test_gui.py` runs the real window without a screen or a database. `tests/test_gui_workflow.py` goes from the
connection to the release decision on PostgreSQL. `tools/screenshots.py` takes the pictures in `docs/screenshots`.

| 100,000 findings | Time |
|---|---:|
| load | 48 ms |
| sort, one / two keys | 84 / 137 ms |
| search, text / regular expression | 235 / 217 ms |
| freeze a column | 12 ms |
| scroll | 5 ms |

Measured on an Apple silicon laptop, headless.
