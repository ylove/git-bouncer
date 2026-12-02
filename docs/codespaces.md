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

1. A Codespace is created from **git-bouncer's own repository**, `ylove/git-bouncer`, with its pinned `.devcontainer/sandbox/devcontainer.json`: a digest-pinned image (Node 24, git, curl) with two digest-pinned features from the devcontainers project, the SSH server `gh codespace ssh` needs and Docker (docker-in-docker, without Compose), and no lifecycle commands or mounts of its own. It is never created from the repo being checked, whose own `devcontainer.json` could run commands at creation. Before creating it, git-bouncer fetches that file from GitHub and checks it is byte for byte the one your installed version was released with; if it isn't (the repo changed, or your git-bouncer is old), no Codespace is created.
2. git-bouncer's sandbox folder (the Dockerfile, the scanner and its osv-scanner config, from your installed git-bouncer, not from GitHub) is copied in over ssh, as a small shell script that writes each file from base64.
3. The sandbox image is built inside the Codespace from those files, exactly as a local Docker builds it (pinned base image, osv-scanner checked against its pinned SHA-256). A new Codespace has no image cache, so this happens on every run: about 80 seconds on the smallest (2-core) machine.
4. Once Codespaces has finished setting the Codespace up, the Codespace's own credentials are locked away from its user and `sudo` is taken away (see below). git-bouncer checks that this worked; if not, nothing is scanned and the Codespace is deleted.
5. The sandbox container is started from that image, by its ID, with exactly the flags a local one gets, on its own isolated network whose only way out is git-bouncer's egress proxy (HTTPS to an allowlist of hosts), as with a local engine. If the Codespace's Docker can't make that network isolated, nothing is scanned and the Codespace is deleted. The scanner runs in it with the nonce that frames its report on stdin. Every command goes through `gh codespace ssh` with agent, X11 and port forwarding turned off (`-a -x -o ClearAllForwardings=yes`), even if your `~/.ssh/config` turns them on, so your SSH keys are never reachable from the Codespace. Afterwards git-bouncer checks again that the credentials are still locked away, and again before every file it reads back from the sandbox container (for Snyk, or the lockfile it hands to your machine). If they aren't, the result is incomplete and nothing more is read.
6. The Codespace is deleted, with the sandbox container in it. Each run gives its Codespace a unique name (`git-bouncer sandbox` plus a run ID), so an interrupt deletes it on the way out even during the minute `gh codespace create` takes. If git-bouncer crashes, the next run deletes git-bouncer Codespaces that have stopped; a running one (another scan, or one you kept with `--keep`) is never touched. Each one also stops after ten idle minutes and is removed an hour after that. If a delete fails, git-bouncer prints the `gh codespace delete` command to run yourself.

`--keep` keeps a Codespace only after a scan that ended normally with its credentials still locked away, and keeps it that way (no `sudo`); git-bouncer prints the sandbox container's name to look around in. A Codespace whose setup or scan didn't end normally, or whose lockdown no longer held, is deleted at once, before Snyk or any question, even with `--keep`.

## How this compares with Docker or Podman

The scanner runs in **the same hardened sandbox container** as with a local Docker or Podman: not root, no Linux capabilities, `no-new-privileges`, a read-only root, `noexec` work areas, limits on processes, memory and CPU, no container log, no mounts and no environment passed in, a scanner process nothing else in the container can read or write to, and its own isolated network with the egress proxy as its only way out (see [THREAT_MODEL.md](../THREAT_MODEL.md), T9 to T11). What differs is what is around that container.

**What the Codespace holds.** Every Codespace gets a GitHub token for the repo it was created from (here `ylove/git-bouncer`). Codespaces writes it, together with any [Codespaces secrets](https://docs.github.com/en/codespaces/managing-your-codespaces/managing-your-account-specific-secrets-for-github-codespaces) you've granted to that repo, into files the Codespace's user can read, and gives that user passwordless `sudo`. The token is not read-only, even if you can't push to `ylove/git-bouncer`: GitHub [can use it to create a fork](https://docs.github.com/en/codespaces/developing-in-a-codespace/using-source-control-in-your-codespace#about-automatic-forking) of the repo under your account (or link your existing fork), and then gives it write access to that fork. None of this is inside the sandbox container: it has its own filesystem, processes and network, and nothing is mounted or passed into it.

**Docker in the Codespace.** To run Docker, the Codespace's own container is privileged, and its user is in the `docker` group, which is as good as root in the Codespace. That is acceptable only because nothing from the scanned repo runs as that user: it runs in the sandbox container.

**Defence in depth.** Before the sandbox container starts, git-bouncer also empties the files that hold the token and secrets (and any other file under `/workspaces/.codespaces` that holds a GitHub token); gives `/workspaces` (the Codespace's own settings, including the dev container files a rebuild would read) to root, read-only; closes `/workspaces/.codespaces` to everyone else, the Codespaces agent's socket included; and takes `sudo` away. Then it checks all of it, as described above.

**What remains.**
- A way out of the sandbox container (a container escape) would land in the privileged Codespace container, where the token is in reach, through Docker's privileges even with the lockdown.
- The token stays valid on GitHub's side until the Codespace is deleted (or the token expires).
- The network is the same as locally: the sandbox container gets its own isolated network, and its only way out is git-bouncer's egress proxy, which allows HTTPS to the repo's git host, npm, OSV and nuget.org only (see [THREAT_MODEL.md](../THREAT_MODEL.md), T11). Checked in a Codespace: from the sandbox, the cloud provider's metadata address, the Codespaces machine's own services (the Codespaces agent's included) and the internet are unreachable, and it has no DNS; through the proxy, `github.com` works, and the metadata address, other hosts and ports, local names and plain HTTP are refused. The proxy itself sits on Docker's default network inside the Codespace, which is the Codespaces machine's network: a flaw in the proxy, not just in the sandbox, would be needed to reach the metadata address or those services.
- Codespaces applies your own account settings to every Codespace: if you've set up a [dotfiles repository](https://docs.github.com/en/codespaces/setting-your-user-preferences/personalizing-github-codespaces-for-your-account#dotfiles), it is installed into the Codespace (its install script runs there, outside the sandbox container) before git-bouncer's setup. Don't grant `ylove/git-bouncer` any Codespaces secrets either.

So the two runtimes run the same sandbox; they differ in where a container escape would land: on your own machine, or in a throwaway Codespace that holds a token for `ylove/git-bouncer`. See [THREAT_MODEL.md](../THREAT_MODEL.md) (T9).

## For maintainers

`BOUNCER_CODESPACE_BRANCH=<branch>` creates the Codespace from another branch of `ylove/git-bouncer` (to test a change to the sandbox devcontainer). It takes a plain branch name only (no `refs/...` path or commit ID, so not a pull request's head from a fork), and the config on that branch must still match the one your checkout has. It can't point at another repository.

People who can push to `ylove/git-bouncer` are not offered this runtime: a Codespace created from the repo holds a token that can change it. The sandbox container and the lockdown keep that token from the scanner, but a container escape would reach it and it stays valid while the Codespace exists, so the guard stays too. To test the runtime anyway (on repos you trust), set `BOUNCER_CODESPACE_ALLOW_MAINTAINER=1`.
