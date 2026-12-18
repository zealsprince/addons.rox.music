# Maintaining

Running the listing: reviewing, the rox pin and hosting a copy. [CONTRIBUTING.md](CONTRIBUTING.md) is for people adding a package.

## Reviewing a pull request

The check comments with a pin and a review.

The pin is the list of files and hashes this repository downloaded itself, and those are what gets published. The review under it lists each new version's asks, consent card, builds, shaders, previews and description. If the pull request changes anything outside `entries/`, `pending/` and `removed.json`, then its own code wrote the review, so check that code first.

Things to look at:

- Everything under "Needs a careful look". That's where a package leaves the sandbox, asks for something it didn't before, moves repositories or changed after it was published.
- The consent card. It's what a user sees before switching the package on.
- Whether the package does what its description says.
- Shaders in a workspace. They run on the GPU.

"Notes" has smaller things, like a version that doesn't match its tag or a need that isn't listed.

## A version that didn't publish

On a merge, each file is downloaded again and has to match the hash in the pin. One that doesn't is held, along with any newer version of the same package. The site still deploys, the run fails, and a comment on the pull request says what was held. To list it, review and merge another pull request that touches the entry.

## Where things are stored

Packages stay on their authors' releases. The index links each one there with its size and hash, and rox refuses a download that doesn't match. If an author deletes a release, remove the entry or list a newer version.

The `published` branch has the lock, rox's reports, the previews and `counts.json`. Those stay there when a package is removed.

Entries in `pending/` are waiting on a release, and the build ignores them. When the release is out, `git mv` the entry into `entries/<kind>/`.

## Download counts and stars

The Counts workflow reads them from GitHub every Monday. Downloads are GitHub's number for the file, so they include updates, downloads made outside rox and the few made by the checks here.

## Adding a forge

Add a block under `forges` in `addons.json`. Its key is what an entry's `source` starts with.

| Field | |
|---|---|
| `release_asset` | The address of a file on a release |
| `repository` | The address of a repository |
| `hosts` | Every host a download can come from, redirects included |
| `api` | GitHub's API only. With it, releases have to be immutable, and counts are read |

rox doesn't need to know about the forge.

## The rox pin

Packages are checked with the rox build pinned in `addons.json`:

```json
"rox": {
  "version": "X.Y.Z",
  "url": "https://github.com/zealsprince/rox/releases/download/vX.Y.Z/rox-X.Y.Z-linux-x86_64.tar.gz",
  "sha256": "<the tarball's sha256>",
  "binary": "rox-X.Y.Z-linux-x86_64/rox"
}
```

The release tag starts with `v`. The file names don't.

When rox cuts a release:

`VERSION` below is the tag without its `v`, a prerelease suffix like `-rc.1` included.

1. Its release page on `github.com/zealsprince/rox` has `rox-VERSION-linux-x86_64.tar.gz`
   and `SHA256SUMS.txt`. The hash is the tarball's line in `SHA256SUMS.txt`.
2. Download the tarball and check that `sha256sum` gives that hash.
3. Set `version` to `VERSION`, `url` to the tarball's download link, `sha256` to the hash
   and `binary` to `rox-VERSION-linux-x86_64/rox`.
4. If it's the first release that reads `.roxr` files, raise `policy.min_rox` to its version
   too, without the prerelease suffix. An older rox can't open a renderer.
5. Run `python3 -m addons rox` and open a pull request with the change. Its check runs
   on the new pin.

## Hosting your own

In a fork:

1. In `addons.json`, set `origin` to your https address with no path, and `repository` to your fork. The publish workflow refuses a site whose `repository` isn't the one it runs in.
2. Set `title`, `forges`, `policy` and `rox` to suit. With `policy.unconfined` set to `"refuse"`, nothing that runs outside the sandbox is listed.
3. Empty `entries/` and `removed.json`, or keep what you want.
4. Delete the `published` and `reviews` branches, or keep `published` to list the same packages.
5. Turn on Pages for the repository, served from Actions.
