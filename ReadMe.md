# Password Strength Checker

A password strength evaluation tool with entropy analysis, scoring, and actionable feedback.

## Features

- **5-criteria scoring** — length, uppercase, lowercase, digits, symbols
- **Entropy calculation** — bits of entropy based on character pool size
- **Actionable feedback** — specific suggestions for weak/medium passwords
- **Three input modes** — direct argument, pipe, interactive loop
- **Zero runtime dependencies** — pure Python standard library

## Installation

```bash
pip install -e .
```

## Usage

### Direct argument
```bash
pwcheck "Hello123"
```

### Pipe
```bash
cat passwords.txt | pwcheck
```

### Interactive mode
```bash
pwcheck -i
```

### Verbose feedback
```bash
pwcheck "abc" -v
```

### Package entry point
```bash
python -m password_strength.cli "Hello123"
```

## Scoring

| Criteria | Points |
|---|---|
| Length >= 8 | +1 |
| Contains uppercase | +1 |
| Contains lowercase | +1 |
| Contains digit | +1 |
| Contains symbol | +1 |

| Total score | Strength |
|---|---|
| 0–2 | Weak |
| 3–4 | Medium |
| 5 | Strong |

## Project structure

```
├── pyproject.toml
├── requirements.txt
├── ReadMe.md
├── src/
│   └── password_strength/
│       ├── __init__.py
│       ├── checker.py    # core logic
│       └── cli.py        # entry points
└── tests/
    ├── __init__.py
    └── test_checker.py
```

## Tests

```bash
python -m pytest tests/
```
