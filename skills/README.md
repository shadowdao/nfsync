# nfsync Claude skill

`skills/nfsync` is an [Agent Skill](https://docs.claude.com/en/docs/agents-and-tools/agent-skills/overview)
that helps Claude work with nfsync. With it installed, ask Claude things like "set up nfsync to
allow-list our partners on port 443" or "put nfsync proxy hosts behind our NLB for 20k
connections/s", and it will:

- **Plan.** Ask about the planned usage: where it runs, where lists come from and how often they
  change, where releases are published, who signs, the connection profile in proxy mode, and the
  failure posture. Then it recommends filter or proxy mode, a source and trigger, a signing setup,
  staleness and revocation settings, a safe list, and proxy host sizing, with the reasons.
- **Build.** Scaffold the project and its lists, and run `nfsync build`, `validate`, `render` and
  `diff`.
- **Sign and publish.** Generate keys and sign releases. Claude never reads or handles private keys:
  you run the signing step, or CI does with its own secret. Then `nfsync publish --dry-run`, and
  publish once you confirm.
- **Configure and operate.** Write the agent's `agent.json` and the proxy stanza, roll out through
  staging, verify with `nfsync status` and the metrics, and troubleshoot.

Claude asks before anything that changes a live host's firewall or publishes to a production
source.

## Install

The skill is in every release as `nfsync-skill_<version>.zip` (listed in `SHA256SUMS`; verify it like
the binaries, see the [README](../README.md#install)). Use the version that matches your agents.

**Claude Code** (personal, all projects):

```sh
unzip nfsync-skill_0.3.0.zip -d ~/.claude/skills/
```

or for one repository (for example the one that holds your nfsync project), commit it to that
repository's `.claude/skills/`:

```sh
unzip nfsync-skill_0.3.0.zip -d .claude/skills/
```

From a checkout of this repository: `cp -r skills/nfsync ~/.claude/skills/`.

**Claude apps (claude.ai, desktop):** Settings → Capabilities → Skills → upload
`nfsync-skill_<version>.zip`.

Claude loads the skill on its own when a request is about nfsync. In Claude Code, `/nfsync` also
invokes it directly.

## Contents

| Path | What |
|---|---|
| `nfsync/SKILL.md` | The workflow, the planning interview, safety rules. |
| `nfsync/references/` | Decision tables and details Claude reads when needed. |
| `nfsync/templates/` | Starter project, list and agent config files. |

`skill_test.go` checks the skill on every `make test`. Every complete JSON example and template must
pass nfsync's own validation, and every link must resolve. When a config field changes, the skill
fails the test until it is updated.
