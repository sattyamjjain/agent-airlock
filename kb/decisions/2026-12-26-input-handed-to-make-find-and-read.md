---
date: 2026-12-26
decided_by: Sattyam Jain
recorded_by: Claude session
area: argument-value-gates
status: accepted
source: 'session 2026-12-26: four questions on input a shell line hands on'
---
1. Input `find`, `xargs` or `parallel` puts at any word of make's is refused, `ls | xargs make`
   included. So is such input in any variable of a line that runs make, whether it is a prefix
   assignment, a plain one exported later or `export` itself.
2. A `find -exec`, `-execdir`, `-ok` or `-okdir` whose program is `{}` is refused, also where
   `-name` or the paths narrow what it finds. `-exec sh {} \;` keeps its own rule.
3. A value the last `read` of a pipeline takes counts as one the rest of the line may use.

Why: make expands `$(shell ...)` in an argument and in a variable it is given, so a file name can
be a command. What `find` finds is not known when the line is judged. zsh runs the last part of
a pipeline in the current shell, so the value stays set there, though bash and dash drop it.
He accepted that lines allowed before are refused.
