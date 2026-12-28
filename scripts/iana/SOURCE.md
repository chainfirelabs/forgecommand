# Pinned IANA special-purpose address registries

These two files are the raw registries that `scripts/gen_iana_special.py` turns into `src/forgecommand/iana_special.py`. They are kept here (not in the package) so a test can check the generated table against them.

- Retrieved: 2026-11-20
- `iana-ipv4-special-registry-1.csv`: https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv
  SHA-256 `cbc4b7653c8bc640ba1e8e5d4ebbf11e7c7a1d867e7f1593aad001d3f8632aac`
- `iana-ipv6-special-registry-1.csv`: https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv
  SHA-256 `bf56772aef97fbf9b4a27c98b8511f2bb1ba96da4b9ccc12ab203a2496faba66`

To refresh (do this before a release when the snapshot is more than a year old): download both files over HTTPS into this folder under the same names, change the `Retrieved:` date above, and run `python3 scripts/gen_iana_special.py`. It rewrites the module with the new date and SHA-256 values; review the diff and run `tests.test_iana_special`.
