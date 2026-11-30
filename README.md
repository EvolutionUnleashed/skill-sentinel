# Skill Sentinel

**A skill runs with your AI's access to your files and accounts. Skill Sentinel reads one before you trust it.**

It reads every file in a skill or plugin, including the scripts, hooks and connector settings people skim past, and checks them against eight kinds of threat, from hidden instructions to code that sends your data somewhere.

You get the verdict in plain words first: safe to install, install after fixes, or don't install. Every finding quotes the exact text it found. It's the scanner that checked every skill on this site.

## Get it

**Claude app:** [download skill-sentinel.zip](https://github.com/EvolutionUnleashed/skill-sentinel/releases/latest/download/skill-sentinel.zip), then in Claude open **Customize**, then **Skills**, and choose **Upload a skill**.

**Claude Code and 40+ other agents:**

```
npx skills add EvolutionUnleashed/skill-sentinel
```

Or copy this folder into `~/.claude/skills/skill-sentinel/`.

## How it works

- **List everything.** Every file, hidden ones included, with sizes and types.
- **Search for tricks.** Invisible characters, encoded text, every link and every command.
- **Check eight threats.** Data leaks, prompt injection, remote code, credential access, hidden content, overreach, supply chain and deception.
- **Report.** A verdict an owner can act on, then each finding with its fix.

## What you get

- A clear install verdict for any skill or plugin
- Every finding quoted from the file, with the fix

## Say this to start

- “Scan this skill before I install it”
- “Is this plugin safe?”
- “Vet this skill”

## Security

Scanned by Skill Sentinel v2 on 30 Nov 2026: **Safe to install**, overall risk clean. More skills, each scanned the same way, at [agentguru.ai/skills/](https://agentguru.ai/skills/).

---

Made by Stu Jordan, Evolution Unleashed. Free for use in your own work; see LICENSE.
