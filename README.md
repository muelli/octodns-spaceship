## Spaceship provider for octoDNS

An [octoDNS](https://github.com/octodns/octodns/) provider that targets the DNS records API of [Spaceship](https://www.spaceship.com/), documented at https://docs.spaceship.dev/.

### Installation

#### Command line

```
pip install octodns-spaceship
```

#### requirements.txt/setup.py

Pinning specific versions or SHAs is recommended to avoid unplanned upgrades.

##### Versions

```
# Start with the latest versions and don't just copy what's here
octodns==1.22.0
octodns-spaceship==0.1.0
```

##### SHAs

```
# Start with the latest/specific versions and don't just copy what's here
-e git+https://git@github.com/octodns/octodns.git@<sha>#egg=octodns
-e git+https://git@github.com/muelli/octodns-spaceship.git@<sha>#egg=octodns_spaceship
```

### Configuration

```yaml
providers:
  spaceship:
    class: octodns_spaceship.SpaceshipProvider
    # The API key and secret, see below. Use the env/ prefix to keep them out
    # of the configuration file.
    api_key: env/SPACESHIP_API_KEY
    api_secret: env/SPACESHIP_API_SECRET

    # All of the following are optional, the defaults are shown

    # Records per request when reading, 1 to 500
    #page_size: 100
    # Seconds to wait for an answer
    #timeout: 30
    # How often a request is retried after an HTTP 429 (rate limit) or a
    # 502/503/504 answer, waiting as long as Retry-After says. 0 disables it.
    #retries: 3
    # The TTL range Spaceship accepts, see "TTLs" below
    #min_ttl: 60
    #max_ttl: 3600
```

### Spaceship API key

Mint an API key and secret in the [API Manager](https://www.spaceship.com/application/api-manager/) of your Spaceship account.

The key needs the `dnsrecords:read` and `dnsrecords:write` scopes. To let octoDNS find your zones for dynamic zone configs (`list_zones`, e.g. `'*':` zone globs) it also needs `domains:read`.

### Support Information

#### Records

`SpaceshipProvider` supports `A`, `AAAA`, `ALIAS`, `CAA`, `CNAME`, `MX`, `NS`, `SRV` and `TXT` records.

Records of other types that exist in a zone (`HTTPS`, `SVCB`, `TLSA` and `PTR`) are skipped with a warning when reading and left alone when writing.

`NS` records at the root of a zone are not supported: in the zones this provider was tested against Spaceship does not list them with the DNS records, the name servers belong to the domain. Root `NS` records in the desired zone are handled by octoDNS as for any provider that does not support them (see `root_ns_warnings`), or use the `IgnoreRootNsFilter` processor.

#### Dynamic

`SpaceshipProvider` does not support dynamic records or geo.

#### TTLs

Spaceship accepts TTLs from 60 to 3600 seconds. `min_ttl` and `max_ttl` default to these limits. A desired record outside that range

- fails the plan while `strict_supports` is on (octoDNS' default), or
- is clamped into the range, with a warning, if the provider has `strict_supports: false`.

In both cases the clamped value is what octoDNS compares with what Spaceship holds, so a plan does not report the same change again and again. You can also keep your records in range with a processor in front of the provider.

#### Quirks and limits

These are properties of the Spaceship API that the provider works around.

- **Updating is deleting and creating.** The records of a name and type that change are removed and written again, there is no partial update. Spaceship matches a `DELETE` against what is stored *exactly* and answers success when nothing matches. CNAME values are stored with a trailing dot or without, records carry fields such as `group`, and the same value can be stored twice. A body rebuilt from octoDNS' view would silently delete nothing, so the provider reads the zone and deletes the very records Spaceship returned (all of them, duplicates included).
- **A CNAME or ALIAS is one record per name.** Creating a second one fails with `CNAME with host ... already exists` instead of replacing the first. Before it creates a CNAME or ALIAS the provider reads the zone again, leaves an identical record in place, and deletes a different one first.
- **Trailing dots.** Spaceship returns names with or without the trailing dot and does not like them when writing. They are added on reading and removed on writing.
- **`SRV` records** keep the service and the protocol in fields of their own, the record name is only the host. `_sip._tcp.pbx` is the service `_sip`, the protocol `_tcp` and the name `pbx`.
- **`TXT` semicolons.** octoDNS wants every `;` of a TXT value escaped as `\;`, but the value is published with a bare `;`, so the escape is removed when writing. If Spaceship returns a value with a literal backslash before a semicolon (an earlier sync, or another tool, pushed the escape as it was), the record is unparseable for a DMARC, DKIM or MTA-STS reader. octoDNS can not express that (it rejects `\\\;` as double escaped), so the value is read with the suffix ` [published with a backslash before a semicolon]`. It then differs from the desired value, the plan shows an update, and applying it rewrites the record clean.
- **`CAA`** records use the field `flag` (not `flags`) in the API.
- **Rate limits.** Spaceship allows 300 requests per 300 seconds per domain. `PUT` and `DELETE` take up to 500 records, the provider sends bigger changes in several requests. A `429` is retried after `Retry-After`.
- **Conflict checks stay on.** The provider always sends `force: false`, Spaceship's own check for conflicting records stays active.
- **Records of Spaceship products.** The API marks records with a `group` (`custom`, `product`, `personalNs`, `mxe`). The provider does not tell them apart. Records of Spaceship's own products may refuse to be changed (this has not been tried).

### Development

See the [/script/](/script/) directory for some tools to help with the development process. They generally follow the [Script to rule them all](https://github.com/github/scripts-to-rule-them-all) pattern. Most useful is `./script/bootstrap` which will create a venv and install both the runtime and development related requirements. It will also hook up a pre-commit hook that covers most of what's run by CI.

The tests do not need network access or a Spaceship account: the provider is tested against recorded-style JSON in `tests/fixtures` and against a fake of the API in `tests/test_spaceship_apply.py`. Run them with `./script/test`, with the 100% coverage CI demands via `./script/coverage`.
