# Language: ALERT tries to resolve `<...>` in a user-provided string and fails with error 56

**Component:** 4D language, `ALERT` (the error is raised inside `_MESSAGE_Controller._getLocalizeString`). Other dialog commands that show a message (`CONFIRM`, `Request`, ...): not tested.

## Environment

| | |
| --- | --- |
| 4D version | **to fill in**: `Application version($build; *)` = `<long version>`, build `<build>` (not captured in this session) |
| Mode | 4D standalone, to confirm (interpreted or compiled, GUI) |
| OS | macOS, version and build to fill in (`sw_vers -productVersion`, `sw_vers -buildVersion`) |
| Architecture | to fill in (`uname -m`) |

The reproduction has **not been run by the preparer**: no 4D is available in the session where this report was drafted. The observation below comes from the reporter's own run (screenshot of the error dialog, Japanese UI).

## Summary

`ALERT("<stdio> -> <stdio>: 720651 -> 450123 bytes (-37.5%)\\n")` does not display the string. 4D opens a syntax error dialog instead: *"_MESSAGE_Controller._getLocalizeString" ... line 33, error 56 "A field, a variable or a table is expected"*. The dialog's text box shows a mangled fragment of the string (`stdio>-><stdio> : 720651-`). `ALERT` appears to treat parts of the plain string as embedded references to be resolved, although it is a literal passed by the caller.

## Description

The string is plain text, for example the output line of a command-line tool (`<stdio> -> <stdio>: 720651 -> 450123 bytes (-37.5%)`). It contains `<` and `>` around a word, `->`, a `%` and a trailing `\\n` (backslash-backslash-n; in 4D source `\\` is one backslash, so the text ends with `\n` literally). The documentation for `ALERT` describes the message parameter as the text to display, with no mention that it is parsed for references. The text should therefore be shown as is.

Which of the characters triggers the evaluation is not yet isolated (see Not tested). `Repro` in the attached project shows six variants one after the other, each removing one property of the original string.

## Steps to reproduce

1. Open `AlertLocalise/Project/Repro.4DProject` with 4D and create a new data file.
2. Run the project method `Repro` from the GUI (`ALERT` needs a window). A marker dialog precedes each case; note what each case dialog shows.

Or run this single line in any method:

```4d
ALERT("<stdio> -> <stdio>: 720651 -> 450123 bytes (-37.5%)\\n")
```

## Expected result

A dialog showing the string exactly as passed: `<stdio> -> <stdio>: 720651 -> 450123 bytes (-37.5%)\n`.

## Actual result

| Case | Variant | Expected | Actual |
| --- | --- | --- | --- |
| 1 | original string | shown as is | error 56 in `_MESSAGE_Controller._getLocalizeString`, line 33 ✗ (observed by the reporter) |
| 2 | no `<` `>` | shown as is | not run |
| 3 | `<stdio> <stdio>` only | shown as is | not run |
| 4 | `stdio -> stdio` only | shown as is | not run |
| 5 | `720651 -> 450123 bytes (-37.5%)` only | shown as is | not run |
| 6 | original without the trailing `\\n` | shown as is | not run |

The dialog for case 1 reads: `"_MESSAGE_Controller._getLocalizeString"` を実行中にエラーが発生しました。行番号 33 / フィールドか変数かテーブルが必要です。 (error 56). Its text box shows `stdio>-><stdio> : 720651-`.

## Notes

- The failure happens inside the localisation step of the message controller, before anything is displayed.
- The text shown in the dialog is a mangled fragment of the original, not the original.
- Only case 1 has been observed. Cases 2-6 are controls to be run to find which character triggers it.

## Workaround

None verified. (Untested idea: pass the string through a different command, or replace `<` `>` before calling `ALERT`.)

## Not tested

- Cases 2-6 and any other character combination.
- Other 4D versions, platforms, compiled mode, `CONFIRM`, `Request`, `DISPLAY NOTIFICATION`, `Get localized string`.
- English UI (the observation was made with the Japanese UI).

## Attachment

`AlertLocalise.zip`: standalone reproduction project (no components, plugins or data).
