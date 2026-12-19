# Changelog

## 1.2.0

Upgrade with `npm install -g git-bouncer@1.2.0`. The sandbox image rebuilds automatically. Agent hooks are opt-in.

### Added

- Scan Hugging Face model repositories, GGUF metadata, Ollama Modelfiles and tokenizer templates. Report incomplete model coverage and check known campaigns offline through December 16, 2026.
- Add `bouncer guard` for pre-install PyPI and npm dependency checks, including transitive OSV advisories, and `bouncer hook-init` for opt-in Claude Code, Gemini CLI and Cursor integration.

### Before enabling the guard

The guard sends package names and versions to public registries and OSV. Use `--offline` for cached and local checks only. Incomplete dependency checks warn by default and block with `--policy strict`. See [guard setup and limitations](docs/checks.md#pre-install-dependency-guard).

## 1.1.2

A security release. Upgrade with `npm install -g git-bouncer@1.1.2`; the sandbox image is rebuilt automatically. If you used the GitHub Codespaces runtime with 1.1.1, upgrade: from this release on, 1.1.1 refuses to create a Codespace and says so, because the Codespace configuration it checks for has changed.

### Security

- Detect AI Hulud-style startup commands, shared agent targets, hidden GitHub scripts and coding-agent credential collection. Refresh the campaign indicators through December 14, 2026.
- Warn on exposed Vite bindings and fail affected development servers under CVE-2026-140097. Flag suspicious replacements of Node HTTP server event handlers.
- Sandbox image builds upgrade Debian packages, stop on package index errors, verify the scanner download for the target architecture and remove unused tools.
- The release gate checks jobs triggered by a push to `main` for the tagged commit. The GitHub release stays in draft until the maintainer publishes it after npm approval.
- **Egress allowlist for the sandbox** (#21). With Docker or Podman, and in a GitHub Codespace, the sandbox now runs on its own internal network with no route out, and its only way online is an egress proxy in a second locked-down container. The proxy tunnels HTTPS only, to the repo's git host, `registry.npmjs.org`, `tuf-repo-cdn.sigstore.dev`, `api.osv.dev` and nuget.org, and refuses any name that resolves to a private, loopback, link-local or otherwise local address. Before, the sandbox could reach services on your machine (including ones bound to 127.0.0.1, on Docker Desktop), other containers, your local network and a cloud metadata server. The sandbox gets no DNS. See THREAT_MODEL.md, T11.
- **Codespaces: the scan runs in git-bouncer's hardened sandbox container, inside the Codespace.** Before, the scanner ran directly in the Codespace VM, where the Codespace's own GitHub token was readable. Every Codespace holds such a token for the repo it was created from, and it is not read-only, as the docs said before: even for people who can't push to `ylove/git-bouncer`, GitHub can use it to create a fork under their account (or link their existing fork) and write to it. The Codespace now gets Docker (the docker-in-docker feature, pinned by digest), git-bouncer builds its sandbox image there from the files in the package, and the scanner runs in the same container, with the same flags, as with a local Docker or Podman. Nothing is mounted or passed into it. Building the image adds about 80 seconds per run on a 2-core Codespace. Installed versions before 1.1.2 check the sandbox config on GitHub against their own copy, so once this is released they refuse to use a Codespace ("Update git-bouncer, or use Docker or Podman"). See THREAT_MODEL T9 and [docs/codespaces.md](docs/codespaces.md).
- **Codespaces: the Codespace's own credentials and `sudo` are also locked away from its user**, as defence in depth. Once Codespaces has finished configuring the Codespace, git-bouncer empties the files that hold the token and any Codespaces secrets (and any other file under `/workspaces/.codespaces` holding a GitHub token), gives the Codespace's settings folders to root read-only, closes the Codespaces agent's folder and removes `sudo`. It checks this before the sandbox container starts, after the scan and before every file it reads back. If a check fails, the Codespace is deleted and the result is incomplete. The token stays valid on GitHub's side until the Codespace is deleted.
- **Codespaces: `--keep` keeps a Codespace only after a clean run.** A Codespace whose setup or scan didn't end normally, or whose lockdown no longer held, is deleted at once (before Snyk or any question), even with `--keep`. A kept Codespace stays locked down: no `sudo`, and the Codespace's own credential files closed.

### Changed behavior

- **Podman run as root is not used.** Under rootful Podman the sandbox could reach services on this machine through its network's gateway, so git-bouncer only uses rootless Podman (the default) or Docker, and says why when it skips Podman.
- A scan stops with an error (exit 2) when the engine can't make an isolated network or start the proxy; it never falls back to the default network. On Docker this needs Docker 28, or an older Docker that supports `inhibit_ipv4`. `bouncer doctor` shows whether it works, and says when Podman runs as root (then services on the machine itself stay reachable from the sandbox).
- The CLI prints what the proxy refused. A dependency that a registry package pulls from another server is refused, so the sandbox install fails and the result is incomplete.
- A kept sandbox (`--keep`) has no network: the proxy is removed when the scanner finishes. Remove a kept sandbox with `docker rm -f <name>`, then `docker network rm <name>-net` (git-bouncer prints both).
- The stale-sandbox sweep also removes leftover proxies and networks.
- The Codespaces runtime gets the same isolated network and egress proxy, inside the Codespace, made and checked the same way (a Codespace's Docker can make the isolated network); if it can't, nothing is scanned and the Codespace is deleted. The cloud runtimes are unchanged: they have no egress allowlist (docs/cloud.md).

## 1.1.1

A security release. Upgrade with `npm install -g git-bouncer@1.1.1`; the sandbox image is rebuilt automatically. 1.1.0 was tagged but never published to npm: a full audit of the repository, started after reports from [@ChiefGyk3D](https://github.com/ChiefGyk3D) (#36, #37, #38, #39), found problems that had to be fixed first. Everything listed under 1.1.0 below is in this release. Several of these fixes also apply to 1.0.1, so 1.0.1 users should upgrade.

### Security

- **Your machine gets exactly the bytes the sandbox checked.** A repo's `.gitattributes` could make git write a different file on macOS than the one the Linux sandbox looked at. Both sides now check out the stored bytes whatever `.gitattributes` says, and the handoff compares every file on disk with the commit, byte for byte. A symlink's own text, which is what lands on your disk, is now checked as the file it becomes.
- **The host install can't leave the lockfile.** A lockfile entry for a package that brings its own lockfile is refused, host npm is told to refuse git dependencies, and the sandbox no longer runs npm for a repo that declares a git or URL dependency (the result is incomplete instead).
- **Build systems git-bouncer doesn't model are never "let in"** (#36). A repo with Rust, Gradle, Maven, sbt, Bazel, Python packaging, CMake, Meson, Bundler, Composer, Swift or Xcode, Dart, Elixir, Haskell, R, Zig, Unity/Godot/Unreal, Clojure, Nim, OCaml, Perl, Julia, LuaRocks or latexmk build files gets a `BUILD-UNVERIFIED-<ECOSYSTEM>` finding: `? BUILD IT IN A SANDBOX`, exit code 2. These tools run a project's own code when an IDE opens the folder or dependencies are installed, and git-bouncer can't see what they run. A few of their config files (`.cargo/config.toml`, composer scripts, Gradle and Maven wrapper URLs, `.mvn/`) are now also checked directly.
- **Nothing in the sandbox can forge the report.** The scanner's memory and output are closed to every other process in the sandbox. A report from a run that timed out or ended with an error is incomplete (#37). The sandbox keeps no container log, has no setuid programs, and removes itself within an hour even if git-bouncer is killed.
- **Auto-run files are read the way editors read them, in every folder.** VS Code tasks, settings and workspace files, dev containers (including compose files, privileged mode and credential mounts), Claude Code settings and MCP configs are found at any depth and parsed with the editors' own tolerance, and a difference between a strict and a tolerant reading is itself a finding. Settings git-bouncer doesn't know to be harmless are warnings. Config folders for editors and agents it doesn't model make the result incomplete.
- **No file is exempt from the content checks.** A NUL byte, a first line that looks like a Git LFS pointer, image or font magic bytes, or a size over the read limit no longer skips a file silently: what wasn't read is a coverage gap. Bidirectional-text tricks are a failure in every kind of source file.
- **Dependency checks fail closed.** Package manifests git-bouncer can't read the way their package manager does, pnpm hook files under any name, pnpm 9 lockfile entries from a URL or git, Python index overrides in every spelling, unpinned or unreadable requirements, and lockfile entries whose tarball isn't the package they name are all reported. Install scripts on the "ordinary build step" list are only treated as ordinary when they really are. Hijacked packages recorded as embedded malware are a failure even when the advisory has no `MAL-` ID.
- **.NET:** every `.csx` and `.fsx` script, Unity projects, `omnisharp.json`, Cake scripts, .NET notebooks and `packages.<project>.config` are covered; hostile inputs that made the scanner slow, crash or run out of memory are bounded, and a phase that crashes no longer cancels the phases after it.
- **Host hardening:** a timeout now stops everything the command started (#38); the shell wrapper can't be bypassed with git options before `clone`; the clone folder never defaults to a name other tools load code from; text from the repo can't draw a fake verdict line or forge the publisher line; `--json` escapes control and bidirectional characters.
- **Release pipeline:** the release workflow waits for every required check on the tagged commit (#39).

Thanks to [@ChiefGyk3D](https://github.com/ChiefGyk3D), whose reports and pull requests (#40, #41, #42, #43) started this audit. The Windows process-tree kill and the `CI green` job come from those pull requests.

### Changed behavior

- **Fewer repos are "let in".** Exit code 0 now means: no known red flags, and nothing recognised that runs the repo's code when you open the folder or install npm dependencies. Repos with one of the build systems above exit 2. So do repos with a git or URL npm dependency. Unknown package-manager settings and dependency patches are warnings (exit 3).
- **The "let in" line** reads `✔ LET IN  No known red flags. Running the project still runs its code.`
- `bouncer` with no arguments, or a help flag in the middle of a scan command, is a usage error (exit 2) instead of exit 0.
- `--json` prints exactly one JSON object on every path, including errors and `--dry-run` (the plan is in its `plan` field).
- That object now also carries `schema`, `outcome` (`error` when nothing usable was checked, `incomplete` when the scan ran), `sandbox_only` (`true` for `? BUILD IT IN A SANDBOX`), `reason_codes`, `tree` and `scanner_version`. Exit codes are unchanged; see [docs/json-output.md](docs/json-output.md). From [@ChiefGyk3D](https://github.com/ChiefGyk3D)'s pull request #45, which closes #44.
- The suggested pnpm command adds `--ignore-pnpmfile`. git-bouncer doesn't install automatically with an npm older than 11.10.
- A kept sandbox (`--keep`) lasts at most an hour. The sandbox image is rebuilt when it is more than 14 days old, and `bouncer doctor` shows its tag, ID and build date.
- After cloning a repo that has a `.gitattributes` file, line-ending and encoding conversion and filters stay off (in `.git/info/attributes`) until you turn them back on; git-bouncer tells you how.

### Known limits

- The sandbox can still reach services on your machine and local network (#21 tracks an allowlist for outgoing connections).
- The Codespaces runtime doesn't have the container's protections for the scanner process; prefer Docker or Podman.
- Releases are still staged with an npm token held by the release environment; see [RELEASING.md](RELEASING.md).

## 1.1.0

.NET support, and a Codespaces sandbox for machines without Docker or Podman. (Never published to npm; released as part of 1.1.1.)

### .NET projects and NuGet packages

From July to November 2026, a campaign aimed at .NET developers (fake freelance gigs and take-home tests) hid malware in 13 NuGet packages. The payload was in the packages' own MSBuild `.targets` files, which run on `dotnet build` and as soon as Visual Studio, Rider or C# Dev Kit opens the project. git-bouncer now checks .NET repositories, and every NuGet package they would restore, for that kind of hook, without running MSBuild.

- **A .NET build is never called safe.** MSBuild is a programming language, so a static check can find known attack shapes but can't prove a build harmless. Every .NET repo gets `DOTNET-BUILD-UNVERIFIED`. The best result is `? BUILD IT IN A SANDBOX  No red flags found, but git-bouncer never calls a .NET build safe.`: exit code 2, `"verdict": "incomplete"` in `--json`. Build and open the project only in a throwaway VM, container or Codespace.
- **The repo's own build logic.** Project files of every kind (`*.csproj`, `*.vcxproj`, any `*.*proj`, `.projitems`, `.csproj.user`), solutions, `Directory.Build.*`, `.rsp` files and every file a project imports are read as XML, decoded the way MSBuild decodes them. Flagged:
  - commands, and pre/post-build events (including C++ projects, the shape of the 2021 fake research projects);
  - inline and custom tasks, and analyzers;
  - downloads, and compiler or tool replacement;
  - writes into places later builds or tools run: `Directory.Build.*` where projects pick it up, MSBuild's ImportAfter folders, the NuGet package cache, the .NET SDK, `~/.ssh`, `~/.gitconfig`.
- **.NET 10 file-based apps.** A lone `app.cs` with `#!` or `#:package`/`#:sdk`/`#:property`/`#:project` directives is checked like a project. These are what `dotnet run app.cs` builds, and VS Code's C# extension restores them when the file is opened. The same goes for `.csx`/`.fsx` scripts with `#r "nuget: …"`.
- **Where packages come from.** `nuget.config` files and the `RestoreSources`, `RestoreConfigFile` and `RestorePackagesPath` properties. Feeds other than nuget.org, `http://` feeds, and `%TOKEN%` credentials sent to another feed are flagged.
- **The packages themselves.** Every referenced NuGet package and its dependencies are downloaded from nuget.org inside the sandbox, following NuGet's own version rules (floating versions, ranges, central package management, MSBuild SDKs, global.json). Each package is opened in memory, and its build files are followed through every import, including imports into other packages.
  - **What FAILs:** a package that downloads and runs code, or that runs a program it ships.
  - **The exception:** a well-established package (a verified owner on nuget.org, or over a million downloads) running its own program is a warning instead. Its analyzers are only noted.
- **Known malware and vulnerabilities.** Pinned references go through OSV, so known-malicious package names are a FAIL, including the 2026 campaign's packages and repos. `packages.lock.json` hashes are checked against the packages nuget.org serves.
- **Nothing is skipped silently.** A version from a property function, a package from another feed, a package nuget.org doesn't have, or XML git-bouncer can't read is a coverage gap. The new gap IDs are `DEP-NUGET-UNRESOLVED`, `DEP-NUGET-MISSING` and `DEP-NUGET-INCOMPLETE`.
- **After cloning,** git-bouncer never restores or builds a .NET project for you. It says to build and open it only in a throwaway environment.

If you know MSBuild or NuGet well, [CONTRIBUTING.md](CONTRIBUTING.md) has a section on improving .NET coverage. Pull requests are welcome.

### GitHub Codespaces sandbox

With no Docker or Podman, git-bouncer can run its pat-down in a throwaway GitHub Codespace on your account (it asks first, default no; or `--runtime codespace`). See [docs/codespaces.md](docs/codespaces.md).

- **Never from the suspect repo.** The Codespace is created from git-bouncer's own repository and pinned config, and only if that config matches the hash your installed version carries.
- **No credentials.** The scanner starts with an empty environment, and SSH agent and X11 forwarding are off whatever your `~/.ssh/config` says.
- **Always cleaned up.** The Codespace is deleted afterwards, even when you interrupt the run.
- **Maintainer guard.** People who can push to `ylove/git-bouncer` are refused this runtime unless they opt in, because their Codespace token could change git-bouncer itself.
- **Weaker than Docker or Podman:** the scanner runs directly in the throwaway VM, not in the hardened container (THREAT_MODEL T9). Use a local engine when you have one.

### Changed behavior

- **.NET repos no longer exit 0.** A .NET repo that 1.0.1 let in now ends as BUILD IT IN A SANDBOX (exit 2), or as a FAIL when git-bouncer recognizes an attack. Scripts that treat exit 2 as an error will see this for every .NET repo.
- **A sandbox that can't start** (for example, a Codespace that never comes up) is reported as "The sandbox could not run: …" with exit code 2, and `"verdict": "incomplete", "stage": "sandbox"` in `--json`.

### Fixed

- **A byte-order mark could hide Unicode findings** (since 1.0.0). A UTF-16 or UTF-32 byte-order mark in front of a UTF-8 `CLAUDE.md`, `AGENTS.md` or shell script made git-bouncer read the file in the wrong encoding and miss Unicode smuggling and bidi characters. Shells and most tools ignore that mark and read the UTF-8 text. Both readings are now checked, and the worse result counts.


## 1.0.1

A security release. Please upgrade: `npm install -g git-bouncer@1.0.1`. The sandbox image is rebuilt automatically, because its tag includes a hash of the scanner.

### Security

- **[GHSA-mqx2-c936-684c](https://github.com/ylove/git-bouncer/security/advisories/GHSA-mqx2-c936-684c) (high): the auto-run checks stopped looking without saying so.** They stopped at 50,000 files or five folders deep, kept only the first 10 workspace files, 20 dev containers, 200 instruction files and 50 husky hooks, and skipped large hooks and unreadable files. A repo padded with files could hide a folder-open VS Code task, a dev container's host command or AI-agent hooks and still be let in. Now:
  - The repo root and the folders editors and agents read are always listed in full, and every matching file is checked.
  - Anything that still can't be checked is a coverage gap (`AUTORUN-SCAN-INCOMPLETE`, `SCAN-UNREADABLE`), so the result is INCOMPLETE, never a pass.
  - A config or hook that runs commands but is too large to check is a FAIL.
- **[GHSA-mvgm-mpx9-xcpm](https://github.com/ylove/git-bouncer/security/advisories/GHSA-mvgm-mpx9-xcpm) (medium): fail-open paths in the handoff and the dependency checks.**
  - `bouncer clone` no longer runs `git clone` against the remote before verifying anything. It fetches only the scanned commit, by its ID.
  - If the project `.npmrc` can't be moved out of the way, npm doesn't run in the sandbox.
  - Lockfiles and projects are found at any depth.
  - Install scripts are read from every package npm installed, and the registry is asked about the ones the Linux sandbox skipped, so a lockfile can't hide them.
  - Host git and npm start from an allowlisted environment.
  - A requested Snyk run that can't finish makes the result incomplete.
  - Incomplete `npm audit signatures` answers count as unchecked.
- **Found while fixing those (pre-existing):**
  - `.npmrc` was read differently from how npm reads it, so `node-options` or a registry plus a token could go unflagged. It is now parsed with npm's rules, including `userconfig=`/`globalconfig=`, which load another config file from the repo.
  - `.yarnrc` and `.yarnrc.yml` settings (yarnPath, registries, TLS, plugins) are read the way yarn reads them.
  - Spoofed "bundled" lockfile entries, old v1 lockfiles, registry URLs with dot segments, and URL dependencies in workspaces, `file:` dependencies or `overrides` could steer npm.
  - Host npm could start a `node` the repo ships, through a relative PATH entry.
  - The download-and-run check missed shapes such as a long URL before `&& chmod +x`, a carriage return before `| sh`, `sh -c "$(curl ...)"`, and exec-form PowerShell. It now catches everything 1.0.0 caught (checked against 1.0.0's own pattern) and more, in linear time.
  - Dev containers mounting `/` or `/Users`, configs stored in Git LFS, and padded `.pth` or `AGENTS.md` files are flagged.
  - Some checks could be made to take hours.
  - A folder with ~140,000 subfolders, and files named like `x.constructor`, crashed the scan.
  - A flood of findings could hide a coverage gap.

Thanks to **ChiefGyk3D** for both reports, with precise reproductions.

### Changed behavior

- **One-commit clone.** `bouncer clone` gives you a copy of exactly the scanned commit. The default branch is checked out tracking `origin`; anything asked for with `--ref` is a detached HEAD. `git pull` or `git fetch --unshallow` would bring in commits git-bouncer hasn't checked.
- **More INCOMPLETE results.** Results are INCOMPLETE more often when something genuinely wasn't checked. New coverage-gap findings: `AUTORUN-SCAN-INCOMPLETE`, `SCAN-UNREADABLE`, `DEP-SCRIPTS-UNCHECKED`. `SNYK-UNAVAILABLE` is now medium when you asked for Snyk.
- **Fewer automatic installs.** Dependencies are installed automatically only from a lockfile where every package comes from the npm registry, and never from an old (npm 6, v1) lockfile.

## 1.0.0

The first release. git-bouncer is a door check for repositories you didn't write:

- **ID check** (on your machine, before anything downloads): look-alike owners and repos (`micr0s0ft`), impersonated famous projects, accounts that changed hands, brand-new accounts and repos, and repos named in public malware reporting. If GitHub can't be asked, the result is INCOMPLETE, never a pass.
- **Pat-down** in a throwaway, locked-down Docker or Podman container (non-root, no capabilities, read-only root, noexec work area, no mounts, no credentials, no host environment):
  - hardened one-commit clone (https only, no hooks, no symlinks, object verification, no submodules)
  - auto-run on open: VS Code `folderOpen` tasks, dev container `initializeCommand` and credential mounts, AI-agent hooks and MCP servers
  - install-time execution: every script npm would run (`hasInstallScript`, `binding.gyp`, workspaces, the `dependencies` hook), plus `.npmrc`/`.yarnrc`/`.pnpmfile.cjs` tricks that work even with `--ignore-scripts`
  - poisoned dependencies: known-malicious packages (OSV), lockfile checksum mismatches (`npm ci --ignore-scripts`), invalid registry signatures, non-registry sources, typosquats
  - hidden code: off-screen payloads, decode-then-execute, fake fonts, blockchain C2, invisible Unicode, Trojan Source
- **Verdict and handoff:** let in / warning / turned away / incomplete. A clean repo is cloned to your machine at the exact scanned commit, with isolated git (no hooks, filters, LFS or your global config) and symlinks written as plain files, and `git status` must confirm the files on disk match the commit. npm projects the sandbox installed are installed lockfile-exact with `npm ci --ignore-scripts`: **git-bouncer never runs install scripts for you.**
- **No Docker?** Podman, an install offer (Podman recommended), or GCP Cloud Build / AWS CodeBuild in your own account (`--runtime gcp|aws`, `--dry-run`; not live-tested by the maintainer). A GitHub Codespaces runtime is planned.
- **Opt-in shell integration:** `git clone <url> --bouncer`.
- Optional **Snyk** on copies of the manifests, with your token kept on the host.

Built in public: every change went through a pull request with an adversarial review, and every finding from those reviews is a regression test.

Known limitations are in [THREAT_MODEL.md](THREAT_MODEL.md#known-limitations-read-these).
