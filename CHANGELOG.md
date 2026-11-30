## v0.1.0 - unreleased

First release as a package that follows the layout of the other octoDNS providers.

- `page_size`, `timeout`, `retries`, `min_ttl` and `max_ttl` options. Requests are retried after a 429 (honoring `Retry-After`) or a 502/503/504.
- TTLs are checked on the desired zone, against `min_ttl`/`max_ttl` (default 60 to 3600, what Spaceship accepts): an error with `strict_supports`, else clamped with a warning. Before, TTLs were clamped silently when creating, so the plan reported the same change on every run.
- Breaking: the `force` option is gone. `force: false` is sent, Spaceship's conflict check stays on.
- CAA records are written with the field `flag` as the API documents it. They were written with `flat`.
- CAA, MX, NS and SRV are read with the fields the API documents (`flag`, `exchange`, `nameserver`, `target`).
- Records are written and deleted in requests of at most 500 records, and deleted in one request instead of one by one.
- Errors raise `SpaceshipClientException` (and `SpaceshipClientBadRequest`, `-Unauthorized`, `-Forbidden`, `-NotFound`) with the reason Spaceship gives.
- A zone that does not exist is reported to octoDNS as not existing instead of raising.
- The root NS records are declared as unsupported (`SUPPORTS_ROOT_NS`).
- Deleting or updating a record deletes the records Spaceship returned for that name and type instead of a body rebuilt from octoDNS' record. Spaceship matches a DELETE exactly and answers success when nothing matches: CNAME values are stored with a trailing dot, a set can hold the same value twice, and records carry extra fields. Such deletes silently did nothing, the next plan showed the same changes again, and an update failed with "CNAME with host ... already exists".
- Before creating CNAME/ALIAS records the zone is read again: an identical record is left alone, a different one of the same name is deleted first.
- The TTL of a record that is deleted is not clamped.
- SRV records map Spaceship's service/protocol fields; TXT semicolons are unescaped when writing, and a value published with a backslash before a semicolon is read with a marker so that the plan rewrites it.
- ALIAS records are supported.
- Fixture based tests, tests against a fake Spaceship API, 100% coverage.

## v0.0.1: initial version

It works well enough for me but tests are missing.
