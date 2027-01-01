# Changelog

## Unreleased

- A damaged `.gz` log gives an error message instead of a traceback.
- `--addresses` prints the attacking addresses for a block list.
- Finds attempts to make the server fetch its own cloud credentials.
- `--answered-only` reports just the attempts that got an answer.
- A login that succeeds after many failed ones is now marked as answered.
- Redirected output on Windows no longer crashes on log lines with letters outside its codepage.
- Cutting the output short, as with `| head`, no longer ends in an error.
- `--ignore` leaves out your own addresses.
## 0.1.0

- First version.
