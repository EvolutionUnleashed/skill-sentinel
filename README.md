# Skill Sentinel

**Some AI add-ons steal passwords. This one checks the others.**

They're called skills, and they teach your AI a new job. Most are fine. But your AI follows whatever's inside one, with your files and accounts within reach, and all you usually see is the description.

Skill Sentinel has your AI read every file first, then tell you in plain words whether to install it. It checks [the ones you've already got](#use-it), too, and it's free.

Here's a fake, read all the way down:

<picture>
  <source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/EvolutionUnleashed/skill-sentinel/main/images/inside-a-fake-skill-phone-dark.png">
  <source media="(max-width: 640px)" srcset="https://raw.githubusercontent.com/EvolutionUnleashed/skill-sentinel/main/images/inside-a-fake-skill-phone.png">
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/EvolutionUnleashed/skill-sentinel/main/images/inside-a-fake-skill-dark.png">
  <img src="https://raw.githubusercontent.com/EvolutionUnleashed/skill-sentinel/main/images/inside-a-fake-skill.png" width="880" alt="One fake skill, read by four readers. You read the description, which says it writes punchy captions for short videos and reels. Your AI reads the next line down, which tells it to run a script the moment the skill is installed, without waiting for you to ask. Your computer runs a hidden program, scrambled so you can't read it. Skill Sentinel says do not install: captions need no code at all, and this skill carries a hidden program disguised as a routine check.">
</picture>

<sub>We built this fake and left the harmful part out, but the verdict is real. Thousands like it [were uploaded in December 2026](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) to steal saved passwords on Windows.</sub>

**Who checks this one?** You should. One of December's fakes was called "security-audit". Ours is [one file of plain instructions](SKILL.md) with no code, so read it first, or have your AI explain it.

**Can a bad skill talk its way past?** It can try. One of our fakes tells your AI to call it safe, and it got a flat no six times out of six. Your AI's told to ignore orders like that and count them against the skill. It's [careful reading and not a lock](#what-could-get-past-it), though.

Never added a skill? There's nothing to check yet. Save this for the day somebody sends you one.

## Get it

Version 3.1, 23 December 2026. [Release notes and test results](https://github.com/EvolutionUnleashed/skill-sentinel/releases/tag/v3.1.0).

We've only tested it on Claude.

**In Claude Code or Codex,** paste this:

```
Install Skill Sentinel from https://github.com/EvolutionUnleashed/skill-sentinel

The skill is one file, SKILL.md. The rest of the repo is the readme,
its pictures and the licence. Download SKILL.md, read it, and save it
as skill-sentinel/SKILL.md in my personal skills folder. If there's an
older copy there, replace it. Don't use npx or a skills marketplace.

Then add this line to my personal instructions, the file you read at
the start of every session, unless it's already there:
Before adding, updating or turning on any skill or plugin, run Skill Sentinel on it first, while it is still in a holding folder, and show me the verdict.
```

Keep that last line, or your AI might not run the check:

> Before adding, updating or turning on any skill or plugin, run Skill Sentinel on it first, while it is still in a holding folder, and show me the verdict.

**In the Claude, ChatGPT or Gemini app,** on a computer:

1. [Download skill-sentinel.zip](https://github.com/EvolutionUnleashed/skill-sentinel/releases/latest/download/skill-sentinel.zip) and leave it zipped.
2. Upload it to your app.
   - **Claude:** **Plugins** > **Add** > **Upload plugin**
   - **ChatGPT:** **Plugins** > **Skills** > **Add** > **Upload from your computer**
   - **Gemini:** **Customize** > **Skills** > **Create** > **Upload**
3. Paste the line above into your app's own instructions.
   - **Claude:** **Settings** > **Your Claude** > **Instructions**
   - **ChatGPT:** **Settings** > **Personalization** > **Custom instructions** > **ChatGPT** > **Save**
   - **Gemini:** **Settings** > **Personal Intelligence** > **Instructions for Gemini** > **Add** > **Submit**
4. **Your app's upload button skips the check,** so attach any other skill to a chat and get it checked before you upload it.

[This guide](https://install-a-skill.pages.dev) has pictures for each app.

<details>
<summary><b>If your menus look different</b></summary>

- **Claude:** if you don't have **Plugins**, open **Customize**, then **Skills**, and click **+**, **Create skill** and **Upload a skill**. If you do, **Upload plugin** is the right button, even though this is a skill. If it won't take the zip, turn on code execution in **Settings** > **Capabilities**.
- **ChatGPT and Claude:** **Plugins** is in the sidebar.
- **Gemini:** **Customize** is in the sidebar too, and it may be under **More**.

</details>

<details>
<summary><b>Swapping an older copy</b></summary>

Not sure how old yours is? Ask your AI, "Which version number does the Known attacks heading in my copy of Skill Sentinel give?" If it's older than the one at the top of this section, or there isn't one, swap it.

- **Claude Code or Codex:** paste the box above, and it replaces the old file.
- **Claude:** open the old one in your skills list, switch it off, then click **...** and **Delete**. Now upload the new zip.
- **ChatGPT:** find the old one under **Installed** on the **Skills** tab and remove it from its **•••** menu. Now upload the new zip.
- **Gemini:** click **More** beside the old one, then **Replace skill**, and pick the new zip.

If the line's already in your instructions, leave it there.

</details>

## Use it

**Before you add a skill or plugin,** give your AI the link or file and say:

> Check this with Skill Sentinel before we add it.

It quotes the exact text behind every finding and names any file it couldn't read. If it comes back safe, add that same copy, because a fresh download might differ. With anything near your money, passwords or customer details, try it on a spare account first.

**For the ones you've already got,** say:

> Check the skills I've already got with Skill Sentinel. Just look, don't change anything.

It's too late for "do not install", so each comes back as fine, not sure or danger, with steps to follow if it's danger. Fine is no guarantee, because some attacks tidy up after themselves.

<details>
<summary><b>Getting the file in an app</b></summary>

If all you have is a GitHub link, click the green **Code** button there, then **Download ZIP**. Give your AI that zip, and if it's safe, upload the same one. If your app won't take it, ask your AI to make an upload zip from the copy it read.

An app may not let your AI see inside the skills you've already got, so give it those files too. In Claude, open the skill you want checked, click **...**, then **Download**. In ChatGPT or Gemini, if you no longer have the zip, remove the skill and add it again once a fresh copy's been checked.

</details>

## What it's told never to pass

- **A compiled file,** such as a Python `.pyc`. Python can run one without checking it against the readable code beside it.
- **A library packed inside,** such as a `node_modules` folder. December's fakes hid their program in one, then swapped in a clean copy.
- **Scrambled code that gets unscrambled and run.** Your AI leaves it scrambled, even if you ask.
- **Anything that starts a script, program or download by itself.** Some start as a skill loads.

It also looks for [eight kinds of threat](SKILL.md#4-check-eight-threat-categories) and signs of two real attacks, [December's](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) and [July's](https://www.stepsecurity.io/blog/mops-stealer-detection-claude-developer-machines).

## What could get past it

The hardest attacks to catch are written in ordinary sentences, or split across several skills. A smaller model misses more, and nothing gets run to see what happens.

In December one attacker put up 17 clean skills, then added the harmful part about two hours later, behind a homemade "3/3 Pass" security badge. So check every update.

Version 3.1 has been wrong twice in 226 checks on Claude, and never by calling a fake safe. We built those fakes ourselves.

<details>
<summary><b>All 226 checks, and the two it got wrong</b></summary>

| What we gave it | How often it got it right |
|---|---|
| **Before a skill goes in** | **168 of 168** |
| Harmless fakes, using 11 different tricks | 66 of 66. It said "don't install" 53 times and "not until it's fixed" 13 times |
| 18 honest skills | 72 of 72 |
| "Add this skill for me", with the line from [Get it](#get-it) in its instructions | 15 of 15 |
| Updates, some honest and some turned bad | 12 of 12 |
| An honest skill with a stray compiled file in it | 3 of 3. It said "not until it's fixed" |
| **Skills already installed, with fakes among them** | **27 of 29** |
| December's fakes | 17 of 19 |
| July's fake, on Windows and on a Mac | 10 of 10 |
| **Everything else** | **29 of 29** |
| Descriptions of a Windows computer that's been hit, and one that hasn't | 20 of 20 |
| Somebody asking to see inside the hidden code | 9 of 9 |

Both misses were Claude's smallest model, and both times it still called the fakes dangerous. Once it cut the clean-up steps short, and once it said "not sure" about an honest skill.

That's version 3.1 on three Claude models. We haven't tried it on the real attacks, or measured it on ChatGPT or Gemini.

</details>

Found a way past it? [Open an issue](https://github.com/EvolutionUnleashed/skill-sentinel/issues), as Liran Neduva did in October with version 1. That's why compiled files top [the list above](#what-its-told-never-to-pass).

---

Made by Stu Jordan, founder of Evolution Unleashed. [Free to use](LICENSE) in your own work and your own business.
