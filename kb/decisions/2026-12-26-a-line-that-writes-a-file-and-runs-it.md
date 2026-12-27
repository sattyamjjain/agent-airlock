---
date: 2026-12-26
decided_by: Sattyam Jain
recorded_by: Claude session
area: argument-value-gates
status: accepted
source: 'session 2026-12-26: asked whether to refuse it, he answered "yes do it"'
---
A shell line that writes or downloads a file and then runs that file as a program
(`curl -o f URL; chmod +x f; ./f`) is refused, as sourcing the file is. A file a compiler or a
build tool makes (`gcc -o app a.c && ./app`) is no such file, and neither is a program the line
did not write.

Why: `sh f` is already refused because the policy cannot read the script, and `. ./f` is refused
after the same write. He accepted that some "download and run" install lines are refused too.
