---
name: post-work-update
description: Gather the commits, merged PRs and linked Linear cards (RON-###) for a merge into development and post or preview the #boyd-work-updates summary; also how to read the channel to see who is working on what. Use when the automatic post is missing or wrong, when asked "what did X ship", or before starting work to avoid duplicating someone.
---

# Post a Boyd work update

`#boyd-work-updates` is `C0CCWHHFCF4` (private) in the ronintech.ai Slack. Normally you do nothing: `.github/workflows/boyd-work-updates.yml` (boyd, boyd-data) runs on every push to `development` and the boyd ci bot posts the summary. Use this skill to check what others are doing, to preview a summary, or to backfill a missed one.

## 1. See who is working on what (read-only, always OK)

- Slack: `user-Slack--ronin` → `slack_read_channel` with `channel_id: C0CCWHHFCF4`, then `slack_read_thread` on related posts. Never the `user-Slack` (Yovily) connector.
- Linear: issues in team Ronintech that are In Progress / In Review, with assignee.
- GitHub: `gh pr list -R ronintech-ai/<repo> --state open` for boyd, boyd-data, boyd-infra, boyd-pipelines.
- Summarize by person (Nick, Seth, Josh, Dan): card, PR, status. Flag overlap with the task at hand.

## 2. Gather one merge's work

For a push range `BEFORE..AFTER` on `development` (from the Actions run, or `git log --first-parent origin/development`):

1. Commits: `gh api repos/ronintech-ai/<repo>/compare/BEFORE...AFTER --jq '.commits[]|[.sha[:7],.author.login,(.commit.message|split("\n")[0])]|@tsv'`. Skip `github-actions[bot]` (the "Deploy … to dev" pin commits).
2. PRs: for each sha, `gh api repos/ronintech-ai/<repo>/commits/<sha>/pulls`. Keep PRs that are merged, have base `development`, and whose `merge_commit_sha` is in the range. Attribute each PR to its author (`user.login`).
3. Linear keys: `RON-\d+` (case-insensitive) in commit messages, PR titles, PR bodies and head branch names (`feat/ron-529-…`).
4. Card details: Linear connector, or GraphQL `issue(id:"RON-529"){identifier title url state{name} assignee{name}}` at `https://api.linear.app/graphql` with header `Authorization: <LINEAR_API_KEY>` (no `Bearer`). Without a key, link `https://linear.app/ronintech/issue/ron-529`.
5. People: `danbustillos-rt` → Dan, `npredey` → Nick, `seth@ronintech.ai` → Seth, `josh@ronintech.ai` → Josh. Others keep their GitHub name.

Shortcut: the same logic as a script, dry run prints the Slack payload and posts nothing:

```bash
cd ~/work/ronintech/boyd-pipelines && \
GITHUB_TOKEN=$(gh auth token --user danbustillos-rt) GITHUB_REPOSITORY=ronintech-ai/boyd \
BEFORE_SHA=<before> AFTER_SHA=<after> REF_NAME=development DRY_RUN=true \
python3 .github/actions/boyd-work-updates/work_updates.py
```

## 3. Message shape

- First line: `🧵 *<repo>* → \`development\`: N commits, M PRs from Nick, Dan` plus a compare link.
- One section per person: `• <PR link|repo#N> PR title`, then `Linear: RON-### title (state · assignee)`. People with no PR list their commits (max 8).
- Context line: pusher and head sha.

## 4. Posting

- Preferred: re-run the failed `Boyd work updates` workflow run in GitHub Actions (`gh run rerun <id>`), which posts as boyd ci.
- Manual post as Dan only with Dan's yes: show the exact text first, then post from the Mac Studio with `set -a; source ~/.config/cursor-global/secrets.env; set +a` and `$RONINTECH_SLACK_USER_TOKEN` via `chat.postMessage`. Never DraftExternalMessage, never the MCP send tool, never print the token.
- `not_in_channel` from the bot means boyd ci has to be invited to `#boyd-work-updates` (`/invite @boyd ci`).

## Secrets and variables

- `BOYD_SLACK_BOT_TOKEN` (org secret, boyd ci bot): required to post. Missing → the workflow logs a skip and stays green.
- `LINEAR_API_KEY` (org or repo secret): optional, adds card titles/state.
- `BOYD_SLACK_CHANNEL_WORK_UPDATES` (org variable): optional override of `C0CCWHHFCF4`.
