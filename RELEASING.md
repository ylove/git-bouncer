# Releasing git-bouncer

Releases are published to npm **from GitHub Actions only**, with provenance, from a `v*.*.*` tag that matches `package.json`. The publish job waits for approval in the `release` environment.

## Before every release (the release gate)

1. CI is green on `main`, including the Docker and Podman sandbox jobs. CodeQL, Scorecard and zizmor have no unaddressed high/critical findings.
2. A fresh adversarial review of the whole repository found nothing critical or high that is still open.
3. `snyk code test` has been run once on the release candidate, and any findings have been fixed. (The maintainer's Snyk free tier is rationed, so this is never run in CI.)
4. `docs/`, the README and the threat model match the released behavior.
5. A version-bump PR updates `package.json` and the changelog. Merge it, then tag: `git tag -a vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z`.

## How a release goes public: staged publishing

The workflow runs `npm stage publish`. That uploads the version to npm's **staging area**: it is **not public** until the maintainer approves it with 2FA, on npmjs.com (Staged Packages tab → Approve) or with `npm stage approve <stage-id>`. Even a compromised workflow or a leaked token can only *stage* a version, never publish one.

## One-time npm setup (maintainer)

npm trusted publishers are configured on a package that already exists, so the very first version is staged with a token:

1. **First version (v1.0.0):**
   - Use a granular access token that can stage publishes. A token that still requires 2FA is fine: staging never asks for a one-time code.
   - Store it as the secret `NPM_TOKEN` on the repo's `release` **environment** (not a repo-wide secret).
   - Tag `v1.0.0`, approve the workflow's `publish` job in the Actions tab, then **approve the staged version on npmjs.com with 2FA**.
   - Staging a brand-new name immediately publishes a placeholder version `0.0.0-stage`, which claims the name. The real version appears when you approve it.
2. **Switch to trusted publishing:** on npmjs.com, open the package settings and add a trusted publisher of type GitHub Actions: organization/user `ylove`, repository `git-bouncer`, workflow `release.yml`, environment `release`. The first trusted (staged) publish must happen within 2 days of adding it.
3. **Remove the token:** delete the `NPM_TOKEN` environment secret and revoke the token on npmjs.com. Then, under Settings → Publishing access, choose "Require two-factor authentication and disallow tokens".

After that, a release is: version-bump PR → tag → approve the workflow → approve the staged version with 2FA. No token exists anywhere.

**Status:** steps 2 and 3 have not been done yet. Releases through 1.1.1 were staged with the `NPM_TOKEN` environment secret. Until they are done, treat that token as a credential that could stage (and, depending on its settings on npmjs.com, publish) a version.

## Before you approve a staged version (every release)

The approval with 2FA is the one step an attacker with a stolen GitHub credential cannot do, so make it count:

1. Only approve a stage you started yourself, minutes ago, from a tag you pushed.
2. In a clean clone at the tag, run `npm pack --ignore-scripts` and compare its integrity (`npm pack --json` prints it) with the staged version's. They must be identical: the build is reproducible.
3. Then approve, and publish the draft GitHub release.

The release workflow also waits for every required check (`CI green`, both CodeQL jobs, zizmor and the rest) to pass on the tagged commit, and refuses to build otherwise. Like the "tag must be on main" check, that lives in the tagged commit's own workflow file, so it guards against releasing by mistake, not against someone who can push a tag with a different workflow.

The release workflow also refuses a tag that points at a commit not on `main`, and a ruleset protects `v*` tags from being moved or deleted.

## Verifying a release

```sh
npm install -g git-bouncer@X.Y.Z
npm audit signatures --global   # shows git-bouncer with a verified provenance attestation
```

The workflow creates the GitHub release as a **draft**, with the exact `.tgz` that was staged plus its CycloneDX SBOM. Publish the draft (Releases → Edit → Publish) after you have approved the staged version on npm, so the two always match.
