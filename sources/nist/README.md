# NIST Status Catalogue Snapshot

Snapshot of the machine-readable catalogue behind the NIST Cryptographic Algorithm Transitions page
(<https://csrc.nist.gov/projects/crypto-transitions>). NIST states that the statuses and dates of that page supersede
the transition guidelines in SP 800-131A and NIST IR 8547.

| File | Content | Upstream |
|:---|:---|:---|
| `crypto-status.json` | Catalogue: one record per algorithm with status per use, parameter scope and dated phase | <https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.json> |
| `crypto-status.schema.json` | JSON Schema of the catalogue | <https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.schema.json> |

| Property | Value |
|:---|:---|
| Dataset version | 0.1.0 |
| Schema version | 0.3.0 |
| Page last updated | 2026-12-30 |
| Retrieved | 2027-01-01 |

The files are unmodified copies. They are the reference for the `nist:` postures of the registry
(`registries.nist.record` names the catalogue record an entry or parameter value corresponds to) and for the source
register `sources.yaml` in the registry folder. The revision they triggered is planned in
[management/nist-transition-revision-2026-12-30.md](../../management/nist-transition-revision-2026-12-30.md).

When NIST publishes a new dataset version, replace both files, update the table above and re-run
`scripts/check.sh`.
