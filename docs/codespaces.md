# Checking a repo in a GitHub Codespace

For machines without Docker or Podman. git-bouncer can run its pat-down in a throwaway [GitHub Codespace](https://docs.github.com/en/codespaces) instead.

## Setup

1. Install the GitHub CLI (`gh`) and sign in: `gh auth login`.
2. Give it the Codespaces permission: `gh auth refresh -h github.com -s codespace`. (The permission stays on your `gh` login until you remove it: `gh auth refresh -h github.com -r codespace`.)
3. Check: `bouncer doctor` lists `codespace` as ready.

Then run git-bouncer as usual. With no local engine it asks *"No Docker or Podman here, but you're signed in to GitHub. Check the repo in a throwaway GitHub Codespace instead?"*; the default answer is no. To skip the question, pass `--runtime codespace`.

## What it costs

A Codespace uses your account's [Codespaces allowance](https://docs.github.com/en/billing/managing-billing-for-your-products/managing-billing-for-github-codespaces/about-billing-for-github-codespaces). Personal accounts get a free monthly amount, which a check (a few minutes on the smallest machine) uses a little of. Past that, it costs money if you've set a spending limit above zero.

## What happens

1. A Codespace is created from **git-bouncer's own repository**, `ylove/git-bouncer`, with its pinned `.devcontainer/sandbox/devcontainer.json`: a digest-pinned image (Node 24, git, curl) with one digest-pinned feature, the SSH server `gh codespace ssh` needs, and no other features, mounts or lifecycle commands. It is never created from the repo being checked, whose own `devcontainer.json` could run commands at creation. Before creating it, git-bouncer fetches that file from GitHub and checks it is byte for byte the one your installed version was released with; if it isn't (the repo changed, or your git-bouncer is old), no Codespace is created.
2. osv-scanner is downloaded inside the Codespace and checked against the same SHA-256 the sandbox image pins.
3. The Codespace's own credentials are locked away from the scanner, and `sudo` is taken away (see below). git-bouncer checks that this worked; if not, nothing is scanned and the Codespace is deleted.
4. The scanner (from your installed git-bouncer, not from GitHub) is copied in over ssh, as a small shell script that writes each file from base64.
5. The scan runs with `gh codespace ssh`, started with an empty environment (`env -i`: PATH, HOME and a locale), and the nonce that frames its report goes in on stdin. Every ssh session turns off agent, X11 and port forwarding (`-a -x -o ClearAllForwardings=yes`), even if your `~/.ssh/config` turns them on, so your SSH keys are never reachable from the Codespace. Afterwards git-bouncer checks again that the credentials are still locked away, and again before every file it reads back (for Snyk, or the lockfile it hands to your machine). If they aren't, the result is incomplete and nothing more is read.
6. The Codespace is deleted. Each run gives its Codespace a unique name (`git-bouncer sandbox` plus a run ID), so an interrupt deletes it on the way out even during the minute `gh codespace create` takes. If git-bouncer crashes, the next run deletes git-bouncer Codespaces that have stopped; a running one (another scan, or one you kept with `--keep`) is never touched. Each one also stops after ten idle minutes and is removed an hour after that. If a delete fails, git-bouncer prints the `gh codespace delete` command to run yourself.

`--keep` keeps a Codespace only after a scan that ended normally with its credentials still locked away, and keeps it that way (no `sudo`). A Codespace whose setup or scan didn't end normally, or whose lockdown no longer held, is deleted at once, before Snyk or any question, even with `--keep`.

## How this sandbox differs from Docker or Podman

The scanner runs directly in the Codespace VM instead of inside the hardened container. Nothing from the scanned repo is executed in either case, so this only matters if the scanner itself were exploited.

**What the VM holds.** Every Codespace gets a GitHub token for the repo it was created from (here `ylove/git-bouncer`). Codespaces writes it, together with any [Codespaces secrets](https://docs.github.com/en/codespaces/managing-your-codespaces/managing-your-account-specific-secrets-for-github-codespaces) you've granted to that repo, into files the Codespace's user can read, and gives that user passwordless `sudo`. The token is not read-only, even if you can't push to `ylove/git-bouncer`: GitHub [can use it to create a fork](https://docs.github.com/en/codespaces/developing-in-a-codespace/using-source-control-in-your-codespace#about-automatic-forking) of the repo under your account (or link your existing fork), and then gives it write access to that fork.

**How git-bouncer keeps it from the scanner.** Before the scanner runs, git-bouncer empties those files, and any other file under `/workspaces/.codespaces` that holds a GitHub token; gives `/workspaces` (the Codespace's own settings, including the dev container files a rebuild would read) to root, read-only; closes `/workspaces/.codespaces` to everyone else, the Codespaces agent's socket included; and takes `sudo` away from everyone in the VM. Then it checks all of it, as described above.

**What remains.**
- The token stays valid on GitHub's side until the Codespace is deleted (or the token expires). It is only out of the scanner's reach.
- A process in the VM can still ask Codespaces to rebuild the container, and the rebuilt container has the token and `sudo` again. A rebuild ends the scan, git-bouncer deletes a Codespace whose scan didn't end normally right away, nothing the scanner started survives a rebuild, and the folders a rebuild reads are root's, so it can't add its own commands to the rebuilt container.
- The VM uses the host's network: local services of the Codespaces machine are reachable from it, and the outgoing-connection allowlist planned for the container runtimes ([#21](https://github.com/ylove/git-bouncer/issues/21)) doesn't apply here.
- Codespaces applies your own account settings to every Codespace: if you've set up a [dotfiles repository](https://docs.github.com/en/codespaces/setting-your-user-preferences/personalizing-github-codespaces-for-your-account#dotfiles), it is installed into the VM (its install script runs there) before git-bouncer's setup. Don't grant `ylove/git-bouncer` any Codespaces secrets either.

See [THREAT_MODEL.md](../THREAT_MODEL.md) (T9). When you have Docker or Podman, that is the better sandbox.

## For maintainers

`BOUNCER_CODESPACE_BRANCH=<branch>` creates the Codespace from another branch of `ylove/git-bouncer` (to test a change to the sandbox devcontainer). It takes a plain branch name only (no `refs/...` path or commit ID, so not a pull request's head from a fork), and the config on that branch must still match the one your checkout has. It can't point at another repository.

People who can push to `ylove/git-bouncer` are not offered this runtime: a Codespace created from the repo holds a token that can change it. The lockdown keeps that token from the scanner, but it stays valid while the Codespace exists, so the guard stays too. To test the runtime anyway (on repos you trust), set `BOUNCER_CODESPACE_ALLOW_MAINTAINER=1`.
