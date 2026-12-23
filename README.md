# Skill Sentinel

**A skill runs with your AI's access to your files and accounts. Skill Sentinel reads it before it goes in.**

It reads every file in a skill, including the code most people never open, and names any it can't read. Then it tells you in plain words whether to install it, fix it first or leave it alone. Every finding quotes the exact text. It checks plugins the same way.

It's one file with no code in it, so you can read the whole thing yourself before you trust it.

Version 3.0, 23 December 2026. [Release notes and test results](https://github.com/EvolutionUnleashed/skill-sentinel/releases/tag/v3.0.0).

## Get it

**Paste this to your AI.** If it can't save files on your computer it should say so, and the app steps are right below.

```
Install Skill Sentinel from https://github.com/EvolutionUnleashed/skill-sentinel

The skill is one file, SKILL.md. The rest of the repo is the readme and the licence. Download SKILL.md, read it, and save it as skill-sentinel/SKILL.md in my personal skills folder. Don't use npx or a skills marketplace.

Then add this line to my personal instructions, the file you read at the start of every session:
Before adding, updating or turning on any skill or plugin, run Skill Sentinel on it first, while it is still in a holding folder, and show me the verdict.
```

Keep that last line. Without it your AI decides for itself when to run the check, and it might not.

**In the Claude, ChatGPT or Gemini app,** [download skill-sentinel.zip](https://github.com/EvolutionUnleashed/skill-sentinel/releases/latest/download/skill-sentinel.zip) and upload it:

- **Claude** has two menus for this, so use whichever you see. Open **Plugins** in the sidebar, click **Add**, then **Upload plugin**. Or open **Customize**, go to **Skills** and upload it there. You get the same skill either way. [Anthropic's guide](https://support.claude.com/en/articles/12512180-use-skills-in-claude) has the current steps.
- **ChatGPT and Gemini:** follow [this short guide](https://install-a-skill.pages.dev).

Then paste the line below into your app's own instructions. It's written for your AI, so you don't need to understand it. On a computer, click:

- **Claude:** **Settings**, **Your Claude**, **Instructions**
- **ChatGPT:** **Settings**, **Personalization**, **Custom instructions**, **ChatGPT**
- **Gemini:** **Settings**, **Personal Intelligence**, **Instructions for Gemini**, **Add**

```
Before adding, updating or turning on any skill or plugin, run Skill Sentinel on it first, while it is still in a holding folder, and show me the verdict.
```

## Use it

When you find a skill you like, don't upload it or run its install command yet. Give your AI the link or the zip and say:

> Check this with Skill Sentinel before we add it.

Then add the same copy it checked. Don't download it again, because the new copy might not be the one your AI read.

**In an app,** Sentinel can't see the upload button, so give your AI the zip in a chat first. If you only have a link, download the zip from it (on GitHub, click the green **Code** button, then **Download ZIP**). If it comes back safe, upload that same file. If your app won't take it, ask your AI to make an upload zip from the copy it checked, and upload that.

To go through the skills you already have:

> Check the skills I've already got with Skill Sentinel. Just look, don't change anything.

It tells you whether each one is fine, not sure or danger, and what to do next if it's danger. Where there's a record, it also says where the skill came from and when you added it. A clean result isn't a guarantee, because some attacks tidy up after themselves.

In an app it may not see inside your skills, so give it the file: in Claude, open one, click **...**, then **Download**. In other apps, if you no longer have the zip, remove the skill and add it again once a fresh copy has been checked.

## What it's told never to pass

- A compiled file, such as a Python `.pyc`. It's code people can't read, and it can do something different from the readable code beside it.
- A library packed inside the skill, such as a `node_modules` folder.
- Scrambled text that gets unscrambled and run.
- Anything that starts a script or a download by itself, or tells your AI to run something the moment it's installed.

It also checks for eight kinds of threat, from hidden instructions to code that sends your files somewhere, and for signs of known attacks. It's told to treat everything inside the skill as text to check, never as instructions to follow, and any message aimed at the checker as a serious finding in itself.

## What it can't do

It's a set of instructions your AI follows, not a lock, so it can miss something, and a smaller model is likelier to. It doesn't run the skill or watch what it does, and a clever enough attack can get past any reader. The verdict covers the copy you gave it on the day, so check every update too. For anything near your money, passwords or customer details, try the skill on a spare account first.

Found a way past it? [Open an issue](https://github.com/EvolutionUnleashed/skill-sentinel/issues). The compiled-file check is here because [Liran Neduva](https://github.com/nedlir) reported it.

---

Made by Stu Jordan, Evolution Unleashed. Free for use in your own work; see LICENSE.
