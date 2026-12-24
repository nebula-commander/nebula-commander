# OPNsense package repository

`pkgs.nebulacommander.com/opnsense/` serves the `os-nebula-commander` plugin to OPNsense
firewalls as a signed FreeBSD pkg repository:

```
opnsense/NebulaCommander.conf             the repository file firewalls install
opnsense/nebulacommander-opnsense.pub     its public signing key
opnsense/FreeBSD:15:amd64/                the repository (OPNsense 26.x): meta.conf,
                                          data.pkg, packagesite.pkg, All/*.pkg
```

The publish workflow (`.github/workflows/publish-package-repo.yml`, job `opnsense`) rebuilds
it on every run from the newest published releases of `nebula-commander-opnsense`. It checks
each release's `SHA256SUMS.txt`, then runs `build_opnsense_repo.sh` in a FreeBSD VM. That
script signs the catalogue and checks the result as a firewall would. A plugin release
triggers the workflow with a `repository_dispatch` event (`opnsense-release`).

## Signing key

The repository's own RSA key. pkg can't use the apt/rpm GPG key. The private key is the
`OPNSENSE_PKG_SIGNING_KEY` secret (PEM) plus the maintainer's offline backup, and nowhere else.
The public half is committed here as `nebulacommander-opnsense.pub`. The workflow refuses a
secret that doesn't match it, because a firewall that trusts one key rejects every catalogue
signed with another.

Generate it once, offline:

```sh
openssl genrsa -out nebulacommander-opnsense.key 4096
openssl rsa -in nebulacommander-opnsense.key -pubout -out nebulacommander-opnsense.pub
sha256sum nebulacommander-opnsense.pub     # published in the docs, for checking by hand
```

Commit the `.pub` file here, and in the server repo's `packaging/opnsense/` while that repo
still runs the publish workflow. Store the `.key` file as the `OPNSENSE_PKG_SIGNING_KEY`
secret. Changing the key later means every firewall has to install the new public key.

Until both exist, the site is published without the OPNsense repository, and the workflow
logs a warning.

## Releasing the plugin

1. Set `PLUGIN_VERSION` in `net/nebula-commander/Makefile`, and the service tag in
   `build/ncclient.ref`. That tag must exist.
2. Tag `vX.Y.Z`. The plugin's Build workflow attaches the package to a **draft** release.
3. Write the release notes and publish the release. The plugin's `publish.yml` then asks this
   workflow to rebuild the site. That needs the plugin repo secret `PKGS_DISPATCH_TOKEN`;
   without it, run "Publish Package Repository" by hand.
