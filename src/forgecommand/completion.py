"""Shell completion scripts: a walker over the argparse tree and one printer per shell.

The scripts are static text with every name embedded.  Nothing here runs when you press Tab, and nothing is fetched.
"""
from __future__ import annotations

import argparse
from typing import Any

SHELLS = ("bash", "zsh", "fish")


def walk(parser: argparse.ArgumentParser, hidden: frozenset[str] = frozenset(), top: bool = True) -> dict[str, Any]:
    """The tree under one parser: {"options": [long options], "children": {name: node}}.  Names in `hidden` are left out at the top level."""
    options: list[str] = []
    children: dict[str, Any] = {}
    for action in parser._actions:  # noqa: SLF001
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            for name, child in action.choices.items():
                if top and name in hidden:
                    continue
                children[name] = walk(child, hidden, top=False)
        else:
            options += [text for text in action.option_strings if text.startswith("--") and text not in options]
    return {"options": sorted(options), "children": children}


def paths(tree: dict[str, Any], prefix: tuple[str, ...] = ()) -> list[tuple[tuple[str, ...], list[str]]]:
    """Every level as (words so far, the words offered there), the top level first."""
    found = [(prefix, sorted(tree["children"]) + list(tree["options"]))]
    for name in sorted(tree["children"]):
        found += paths(tree["children"][name], (*prefix, name))
    return found


def count_names(tree: dict[str, Any]) -> int:
    """How many names the script offers in all: commands at every depth, plus the long options at every level."""
    return len(tree["options"]) + sum(1 + count_names(child) for child in tree["children"].values())


def _bash(levels: list[tuple[tuple[str, ...], list[str]]]) -> str:
    lines = ["# bash completion for forgecommand: source this file, or add `source <(forgecommand completion bash)` to ~/.bashrc",
             "_forgecommand_words() {", '    case "$1" in']
    lines += [f'        "{" ".join(path)}") printf \'%s\\n\' "{" ".join(words)}" ;;' for path, words in levels]
    lines += ["        *) return 1 ;;", "    esac", "}", "",
              "_forgecommand() {",
              "    local cur path next word i",
              '    cur="${COMP_WORDS[COMP_CWORD]}"',
              '    path=""',
              "    for ((i = 1; i < COMP_CWORD; i++)); do",
              '        word="${COMP_WORDS[i]}"',
              '        next="${path:+$path }$word"',
              '        if _forgecommand_words "$next" >/dev/null; then',
              '            path="$next"',
              "        fi",
              "    done",
              '    COMPREPLY=($(compgen -W "$(_forgecommand_words "$path")" -- "$cur"))',
              "}",
              "complete -F _forgecommand forgecommand", ""]
    return "\n".join(lines)


def _zsh(levels: list[tuple[tuple[str, ...], list[str]]]) -> str:
    lines = ["#compdef forgecommand",
             "# zsh completion for forgecommand: after compinit, run `source <(forgecommand completion zsh)`, or save this file as _forgecommand in a folder on $fpath",
             "_forgecommand_words() {", '    case "$1" in']
    lines += [f'        "{" ".join(path)}") print -r -- "{" ".join(words)}" ;;' for path, words in levels]
    lines += ["        *) return 1 ;;", "    esac", "}", "",
              "_forgecommand() {",
              "    local path=\"\" next word i",
              "    local -a choices",
              "    for ((i = 2; i < CURRENT; i++)); do",
              '        word="${words[i]}"',
              '        next="${path:+$path }$word"',
              '        if _forgecommand_words "$next" >/dev/null; then',
              '            path="$next"',
              "        fi",
              "    done",
              '    choices=(${=$(_forgecommand_words "$path")})',
              "    compadd -a choices",
              "}",
              'if [ "$funcstack[1]" = "_forgecommand" ]; then',
              '    _forgecommand "$@"',
              "else",
              "    compdef _forgecommand forgecommand",
              "fi", ""]
    return "\n".join(lines)


def _fish(levels: list[tuple[tuple[str, ...], list[str]]]) -> str:
    known = " ".join(f'"{" ".join(path)}"' for path, _words in levels if path)
    lines = ["# fish completion for forgecommand: run `forgecommand completion fish | source`, or save this file as ~/.config/fish/completions/forgecommand.fish",
             f"set -g __forgecommand_known {known}",
             "function __forgecommand_path",
             "    set -l path /",
             "    set -l tokens (commandline -opc)",
             "    set -e tokens[1]",
             "    for word in $tokens",
             '        set -l next (string trim --right --chars=/ -- $path)/$word',
             '        if contains -- (string replace -a / " " -- (string sub -s 2 -- $next)) $__forgecommand_known',
             "            set path $next",
             "        end",
             "    end",
             "    echo $path",
             "end",
             "complete -c forgecommand -f"]
    for path, words in levels:
        where = "/" + "/".join(path)
        lines.append(f"complete -c forgecommand -f -n 'test \"$(__forgecommand_path)\" = \"{where}\"' -a '{' '.join(words)}'")
    return "\n".join(lines) + "\n"


def generate(shell: str, parser: argparse.ArgumentParser, hidden: frozenset[str] = frozenset()) -> str:
    """The completion script for `shell` (one of SHELLS) over everything `parser` accepts, minus the hidden top-level names."""
    levels = paths(walk(parser, hidden))
    return {"bash": _bash, "zsh": _zsh, "fish": _fish}[shell](levels)
