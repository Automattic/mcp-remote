# Releasing `@automattic/mcp-remote`

This fork is released by hand, from a maintainer's machine. Nothing in CI publishes it: upstream's
release job in `.github/workflows/main.yaml` is skipped outside upstream's own repository.

## Versions

The fork has its own semantic version, independent of upstream's:

- **patch** for a fix to the fork's own changes, on the same upstream release
- **minor** for a sync to a newer upstream release, or a new feature of the fork's own
- **major** when a sync or a change removes or alters something people using the fork rely on

Each release is tagged `a8c-vX.Y.Z` - prefixed, because upstream's own `vX.Y.Z` tags are fetched
into the same repository.

| Version | Built on upstream | Notes                                                                 |
| ------- | ----------------- | --------------------------------------------------------------------- |
| 1.0.0   | v0.18.3           | Rebuilt on upstream. `--socks-proxy` is gone: use `--enable-proxy`.   |
| 0.1.50  | 0.1.38            | Last release of the fork's original line, which had diverged from it. |

## Syncing with upstream

`main` carries upstream's history, so a sync is a merge of an upstream release tag.

```bash
git remote add upstream https://github.com/punkpeye/mcp-remote.git   # once
git config rerere.enabled true                                       # once
git fetch upstream --tags
git checkout -b sync-vX.Y.Z main
git merge vX.Y.Z
pnpm install --frozen-lockfile
pnpm lint && pnpm knip && pnpm test
```

Raise `version` in `package.json` and add a row to the table above in the same branch. Upstream
never changes that line - its own version is set at release time - so it does not conflict.

Open a pull request and merge it with **Create a merge commit**. A squash or rebase merge drops
upstream's commits from `main`, and the next sync then conflicts with everything.

To see what the fork carries on top of upstream: `git diff vX.Y.Z main`.

## Publishing

```bash
git checkout main && git pull
pnpm install --frozen-lockfile
pnpm lint && pnpm knip && pnpm test
npm publish --registry=https://registry.npmjs.org/
git tag -a a8c-vX.Y.Z -m "@automattic/mcp-remote X.Y.Z, built on upstream mcp-remote vA.B.C"
git push origin a8c-vX.Y.Z
```

`npm publish` builds first, through `prepack`, and moves the `latest` dist-tag to the new version.
Add `--dry-run` to see what would be uploaded.

Name the registry explicitly. A machine whose default registry is a proxy or a mirror would
otherwise try to publish there. If the publish asks you to log in, use
`npm login --registry=https://registry.npmjs.org/`.

npmjs can take a few minutes to show a version it has accepted. Create the GitHub release for the
tag once `npm view @automattic/mcp-remote dist-tags --registry=https://registry.npmjs.org/` shows
it.

## Releases that change what `mcp-data` relies on

`Automattic/mcp-data` installs `@latest`, so a release reaches a machine the next time `setup.sh`
runs there, with whatever wrapper scripts that checkout has. The wrappers pass `--enable-proxy`,
`--no-oauth`, `--header` with `${VAR}` values and `--instructions-file`.

A release that changes or removes any of those must not go straight to `latest`:

```bash
npm publish --tag next --registry=https://registry.npmjs.org/
```

Get the matching wrapper change ready in mcp-data, test it against the `next` build, then merge it
and move the tag together:

```bash
npm dist-tag add @automattic/mcp-remote@X.Y.Z latest --registry=https://registry.npmjs.org/
```
