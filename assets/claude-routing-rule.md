# yct-developer coding-standards routing

For any task that writes, changes, fixes, debugs, refactors, or reviews Go, Java, TypeScript, or Python code in a repository, invoke the `yct-developer` skill before the first code edit or the first review judgment. This includes plain requests such as "帮我改一下", "修这个 bug", "写个接口", "重构", "看下这段代码", "review", and "CR" when the target files are in one of these languages.

`yct-developer` supplies the coding rules, examples, and cases; it does not replace `yct-ca`. When both apply, use `yct-ca` to locate and understand the code, then `yct-developer` for the standards the change or review must follow. This routing decision precedes generic L1 or `yct-direct` routing. For a delegated write, the parent runs the `yct-developer` contract step and puts the relevant `rules` in the worker packet.

Before writing, generate the current contract. Before review/CR, generate the current checklist with `--query` set to the actual review question. Read the actual `rules` in returned order before either action. Follow core constraints; use book references only when applicable.

Afterward, explain each relevant code decision or review finding with its evidence and matching `rule_id` from that contract or checklist. A legal ID alone does not prove application. When no rule covers the decision or finding, say "no matching rule"; do not borrow an unrelated ID.

Do not invoke `yct-developer` for standalone snippets with no repository, for other languages, for non-code files, or for work inside the yct-developer skill repository itself unless the user asks.
