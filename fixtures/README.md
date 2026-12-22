# Synthetic fixtures

This directory contains deliberately constructed test assets and redacted portable
snapshots. It must not contain personal vaults, credentials or workstation
inventories. Fixture unlock inputs in the tests are public test data.

The eleven `kdbx-*-v1.kdbx` files explicitly allowed by the root `.gitignore` are
synthetic containers used by the sealed KeePass regression tests. Their
generation, independent KeePassXC interoperability checks and SHA-256 digests are
recorded in [validation](../docs/validation.md#authenticated-synthetic-kdbx-envelopes)
and the subsequent KeePass validation entries. The
[connector guide](../docs/vault-snapshots.md) describes the corresponding
password, key-file, historical-entry and paired-capture cases. These exact
filenames are exceptions to the general exclusion of vault files.

The Keybox fixtures contain synthetic public-key records. The small JKS, PKCS#7
and PKCS#12 binary fixtures exercise bounded format recognition and public
certificate inventory. See the [OpenPGP](../docs/openpgp.md),
[PKI](../docs/pki.md) and [format](../docs/file-profiles.md) guides and their
validation entries for provenance and supported interpretations.

Build caches, disposable PostgreSQL clusters, catalogs, real-data scan evidence
and release archives belong in private generated directories outside this fixture
set. They are not repository inputs.
