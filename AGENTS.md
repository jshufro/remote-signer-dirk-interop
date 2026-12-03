# AGENTS.md

Guidance for coding agents working in this repository.

## What this project is

`remote-signer-dirk-interop` is an HTTP server that implements the
[Ethereum remote-signing API](https://github.com/ethereum/remote-signing-api)
(the "web3signer API" used by validator clients) and forwards every signing
request to a [Dirk](https://github.com/attestantio/dirk) signer or Dirk
distributed-signing cluster over Dirk's gRPC API.

```
Validator client ──HTTP (remote-signing API)──▶ remote-signer-dirk-interop ──gRPC + mTLS──▶ Dirk (1..n)
```

The service does not hold keys and does no slashing protection itself. Dirk
holds the keys and enforces slashing protection (for proposals and
attestations, which are sent through Dirk's dedicated endpoints). The service
parses the request, computes the hash tree root and signing domain, and asks
Dirk to sign.

## Repository layout

| Path | Purpose |
|---|---|
| `main.go` | Entry point: loads config, starts tracing, opens the Dirk signer, serves HTTP and metrics. |
| `config/` | Viper-based config loading and validation (`config.Load`). See `config.example.yaml`. |
| `pkg/service/` | Generic HTTP handlers (`PUBLICKEYLIST`, `SIGN`) implementing `api.ServerInterface`. Signer-agnostic. |
| `pkg/signer/` | `RemoteSigner[AccountType]` interface that a backend must implement. |
| `pkg/dirksigner/` | The Dirk backend: one method per signing type; computes roots and domains and calls Dirk. |
| `pkg/dirksigner/dirk/` | Thin wrapper over `go-eth2-wallet-dirk` (wallet/account access, zerolog to slog level mapping). |
| `pkg/domains/` | Domain type constants and `ComputeDomain` (spec `compute_domain`). |
| `pkg/fork/` | `ForkInfo` JSON parsing and fork-version selection by epoch. |
| `pkg/typeconv/` | Hex/BLS/Gwei decoding helpers, the `HashRoot` interface, deposit-message conversion. |
| `pkg/tls/` | Client-certificate provider for mTLS to Dirk; reloads the cert from disk near expiry. |
| `pkg/errors/` | `SignerError` values that carry the HTTP status code to return. |
| `generate.go` | `go:generate` directives (see "Code generation"). |
| `signablegen/` | Custom generator that produces the per-type dispatch code from the API spec. |
| `oapi-codegen/` | oapi-codegen configs for server/models and the test client. |
| `generated/` | **Generated code. Never hand-edit.** |
| `remote-signing-api/` | Git submodule: the upstream OpenAPI spec. Source of truth for request shapes. |
| `test/` | End-to-end tests against in-process Dirk daemons, plus web3signer parity tests. |
| `grafana/` | Example dashboard for the exported Prometheus metrics. |

## Request flow

1. `main.go` builds a `dirksigner.DirkSigner`, calls `Open` (connects to Dirk
   and caches the wallet's accounts by public key), then wraps it in
   `service.NewService`. HTTP routing comes from the oapi-codegen'd
   `api.HandlerWithOptions`. `/healthcheck` always returns `UP`. `/metrics` is
   served on the main port or on a separate listener (`metrics.*` config).
2. **Account cache.** `DirkSigner` keeps a pubkey→account cache (`sync.Map`).
   - `Open` primes it, then starts a goroutine that refreshes it every
     `dirk.account_refresh_interval` (default 10m), with each refresh bounded
     by `dirk.timeout`.
   - `GET /api/v1/eth2/publicKeys` (`Service.PUBLICKEYLIST` →
     `DirkSigner.GetPublicKeys`) refreshes immediately, returns the fresh
     list, and restarts the interval.
   - The cache is add-only. `Dirk.GetAccounts` swallows errors, so a failed
     refresh returns fewer accounts; evicting on that would turn a Dirk blip
     into 404s. Accounts removed from Dirk stay cached until restart; signing
     with them fails at Dirk.
   - `DirkSigner.Close` stops the refresher. `main` defers it, and e2e tests
     register it with `t.Cleanup`.
3. `POST /api/v1/eth2/sign/{identifier}` → `Service.SIGN`:
   - Decodes the identifier as a 48-byte BLS pubkey and looks up the account
     in the cache (404 if absent).
   - Decodes the body once into `GenericBody` (`type` and `fork_info`) to pick
     the concrete type through `generated.StringToSignableType`, then decodes
     it again into that concrete type.
   - Calls `generated.Sign`, which rejects a missing `fork_info` when the type
     needs one, and dispatches to the matching `DirkSigner.<Type>Signing` method.
   - Responds with JSON `{"signature": "0x…"}`, or with a bare string if
     `Accept: text/plain`.
   - Each request has a timeout (`dirk.timeout`), an OpenTelemetry span, and
     Prometheus counters and a duration histogram labelled by signing type.
4. Each `DirkSigner` method:
   - Unwraps versioned requests with the generated `Discriminator()` and
     `As<Schema>()` accessors and switches on the `version` string (`PHASE0`
     … `FULU`, `GLOAS`). Unknown versions return 400.
   - Computes the epoch with `d.epochAtSlot(slot)`, using
     `DirkSigner.SlotsPerEpoch` (config `slots_per_epoch`, default 32; zero
     falls back to `DefaultSlotsPerEpoch`). Never divide by a literal 32.
     The epoch only selects `fork_info.previous_version` vs `current_version`.
   - Builds the domain with `forkInfo.WithDomainType(domainType).Domain(epoch)`,
     or with a genesis-fork-version-based domain for fork-agnostic types.
   - Signs through one of three Dirk paths:
     - `SignBeaconProposal`: blocks (`BLOCK_V2`). Dirk applies proposal
       slashing protection.
     - `SignBeaconAttestation`: `ATTESTATION`. Dirk applies attestation
       slashing protection.
     - `SignGeneric(root, domain)`: everything else, through `sign` /
       `signHashRoot`. Dirk refuses generic signing with the proposer or
       attester domains.

Errors: return `errors.BadRequest(...)` for malformed input and
`errors.PublicKeyNotFound(...)` for unknown keys. Use `d.returnUnexpectedFailure`
(which logs and returns an opaque 500) for internal or Dirk failures. Dirk
refusals, including slashing-protection denials, surface as 500.
`errors.SlashingProtectionTriggered` (412) exists but is deliberately unused,
because the cause of a Dirk denial can't be determined:
- Dirk returns the same `DENIED` state for slashing-protection rule failures,
  locked accounts, access-control failures, and malformed requests. The reason
  appears only in Dirk's own log.
- `go-eth2-wallet-dirk` reduces that state to a fixed error string ("request
  to obtain signature denied", or "not enough signatures: … denied" for
  distributed wallets).

Mapping "denied" to 412 would misreport misconfiguration as slashing protection.

**`signingRoot` verification.** Every request type may carry an optional
`signingRoot`. The signer always signs the root it computes itself, but
`checkSigningRoot` compares the supplied value against
`compute_signing_root(object_root, domain)` before contacting Dirk:
- Generic signing runs the check in `sign` / `signHashRoot`; proposals and
  attestations check explicitly before `SignBeaconProposal` /
  `SignBeaconAttestation`. Any new signing path must pass `obj.SigningRoot`
  through.
- A mismatch or an unparseable value is always logged as a warning. With
  `strict_signing_root: true` (default false) it is also rejected with a 400
  (`errors.BadRequest`) and Dirk is never called.
- It is a 400 rather than a new status so the service stays compliant with the
  upstream spec, which only defines 200/400/404/412/500.
- An absent or empty `signingRoot` is not checked.

`pkg/dirksigner/signing-root_test.go` runs every request example in the
upstream `sign.yaml` through the signer in strict mode. This checks the
computed roots against the spec's own `signingRoot` values. The signer uses
genesis fork version `0x00000001` (`specGenesisForkVersion`), which is what the
examples assume. Two upstream examples are wrong and are listed, with reasons,
in `knownBadSpecExamples`. The
test fails if one of them starts matching, so remove it from the list when the
spec is fixed.

## Signing types and domains

| `type` | Root signed | Domain | Fork info |
|---|---|---|---|
| `BLOCK_V2` | `BeaconBlockHeader` (phase0/altair: the header is built from the full block) | `DOMAIN_BEACON_PROPOSER` | yes |
| `ATTESTATION` | via Dirk attestation endpoint | `DOMAIN_BEACON_ATTESTER` | yes |
| `AGGREGATION_SLOT` | slot as uint64 root | `DOMAIN_SELECTION_PROOF` | yes |
| `AGGREGATE_AND_PROOF_V2` | phase0, electra, or **gloas** `AggregateAndProof` | `DOMAIN_AGGREGATE_AND_PROOF` | yes |
| `RANDAO_REVEAL` | epoch as uint64 root | `DOMAIN_RANDAO` | yes |
| `VOLUNTARY_EXIT` | `VoluntaryExit` | `DOMAIN_VOLUNTARY_EXIT` | yes |
| `SYNC_COMMITTEE_MESSAGE` | beacon block root | `DOMAIN_SYNC_COMMITTEE` | yes |
| `SYNC_COMMITTEE_SELECTION_PROOF` | `SyncAggregatorSelectionData` | `DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF` | yes |
| `SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF` | `ContributionAndProof` | `DOMAIN_CONTRIBUTION_AND_PROOF` | yes |
| `DEPOSIT` | `DepositMessage` | `DOMAIN_DEPOSIT` from the request's `genesis_fork_version` | no |
| `VALIDATOR_REGISTRATION` | `ValidatorRegistration` | `DOMAIN_APPLICATION_BUILDER` from the configured genesis fork version | no |
| `EXECUTION_PAYLOAD_BID` (Gloas) | `gloas.ExecutionPayloadBid` | `DOMAIN_BEACON_BUILDER` `0x0B000000` | yes |
| `EXECUTION_PAYLOAD_ENVELOPE` (Gloas) | `gloas.ExecutionPayloadEnvelope` (epoch from `payload.slot_number`) | `DOMAIN_BEACON_BUILDER` | yes |
| `PAYLOAD_ATTESTATION_MESSAGE` (Gloas) | `gloas.PayloadAttestationData` | `DOMAIN_PTC_ATTESTER` `0x0C000000` | yes |
| `PROPOSER_PREFERENCES` (Gloas) | `gloas.ProposerPreferences` (epoch from `proposal_slot`) | `DOMAIN_PROPOSER_PREFERENCES` `0x0D000000` | yes |
| `BUILDER_REQUEST_AUTH` (Gloas, builder-specs) | `gloas.BuilderRequestAuth` | `DOMAIN_BUILDER_REQUEST_AUTH` `0x0B000001` from the configured genesis fork version | no |

The deprecated `BLOCK` and `AGGREGATE_AND_PROOF` types are deliberately not
generated (`deprecated-types` in `signablegen/mappings.yaml`).

Gloas gotcha: the API reuses the Electra JSON schema for `GLOAS` aggregates,
but Gloas attestations are progressive SSZ containers (EIP-7916/7495), so the
hash tree root differs. `AggregateAndProofSigningV2` copies the Electra-shaped
data into `gloas.AggregateAndProof` before hashing. When a new fork reuses an
older JSON schema, check whether its SSZ type also changed.

The configured network (`network:` in config: `mainnet`, `holesky`, `hoodi`,
`sepolia`, or a 0x-hex genesis fork version) only determines the genesis fork
version. It is used for `VALIDATOR_REGISTRATION` and `BUILDER_REQUEST_AUTH`.
Everything else gets its fork version from the request's `fork_info`.

## Code generation

Run `make generate` (equivalently `go generate ./...`). There are three steps,
from `generate.go`:

1. **oapi-codegen models** (`oapi-codegen/oapi-schemas.yaml` →
   `generated/api/schemas.gen.go`) from `remote-signing-api/signing/schemas.yaml`.
2. **oapi-codegen server** (`oapi-codegen/oapi-codegen.yaml` →
   `generated/api/remote_signing.gen.go`).
3. **signablegen** (`go run ./signablegen …`) reads the `oneOf` and
   discriminator mapping in `remote-signing-api/signing/paths/sign.yaml` and emits:
   - `generated/sign.gen.go`: the `Signer[AccountType]` interface (one method
     per signing type), `StringToSignableType`, `ForkInfoRequired`, and the
     `Sign` dispatcher.
   - `generated/api/signables-replacements.gen.go`: type aliases that replace
     spec schemas with go-eth2-client types, so they bring their own JSON
     decoding and `HashTreeRoot`.

`test/generate.go` separately generates the test HTTP client in `test/client/`.

**Type replacement** is configured in two places that must stay in sync:
- `signablegen/mappings.yaml` → `types:` maps a schema name to a Go type
  (plus `imports:`).
- `oapi-codegen/oapi-schemas.yaml` → `exclude-schemas:` must list the same
  schema (and any schemas used only inside it), or oapi-codegen emits a
  duplicate type.

Other `mappings.yaml` keys:
- `fork-info-ignored-types`: types without `fork_info`. Their `Signer` method
  has no `*fork.ForkInfo` parameter.
- `deprecated-types`: types skipped entirely.

Only replace a schema with a go-eth2-client type if that type's JSON
(un)marshalling matches the spec's string-encoded format. Go's default decoder
silently drops fields whose names don't match, rather than erroring (see
"Dependencies").

CI (`generate` job) fails if `make generate` produces a diff, so always commit
regenerated files.

## Adding a new signing type or fork

1. Bump the `remote-signing-api` submodule.
2. Add go-eth2-client type mappings and the matching `exclude-schemas`
   entries; add new domain constants to `pkg/domains`.
3. `make generate`. The build breaks until `DirkSigner` (and the
   `fakeSigner` in `pkg/service/service_test.go`) implement the new
   `Signer` methods.
4. For a new fork version on existing versioned types, add the `case
   "<FORK>"` to the switches in `pkg/dirksigner/dirk-signer.go`
   (`BeaconBlockSigning`, `AggregateAndProofSigningV2`, and so on).
5. Add test cases (see below), with expected signatures taken from web3signer.

## Testing

| Command | What it does |
|---|---|
| `make test` | Builds the `dependencies` Docker stage and runs `go test ./...` in it, with `--add-host signer-test0{1..5}`. The e2e tests need those hostnames. `TestParitySigning` is skipped. |
| `make coverage` | Same, with a coverage profile (generated and test code stripped). |
| `go test ./pkg/... ./config/...` | Unit tests; run on the host without Docker. |
| `cd test/web3signer-parity && make ci` | Starts `consensys/web3signer:develop` and runs the parity test. |

End-to-end tests (`test/end-to-end_test.go`):
- Start real Dirk daemons in-process (`test/dirkdaemon`, ports and IDs fixed)
  with test mTLS certs from `pkg/tls/test`.
- Run the service with `httptest`.
- Send every case in `test/expected-values.go` through the generated client.
- Two suites:
  - `InteropSigningTestCases` (wallet "Wallet 1", one Dirk, interop key
    `Wallet1PublicKeys[14]`).
  - `DistributedSigningTestCases` (wallet "Wallet 3", five-Dirk threshold
    wallet; see `test/dirkdaemon/proc/distributedwallet`).
- Request bodies are either Go structs (`SignableMsg`) or raw JSON from
  `test/testdata/*.json` (`RawBody`). Prefer raw JSON for anything whose wire
  format matters: struct-based cases encode and decode with the same Go type,
  so they can't catch spec-format bugs.

Web3signer parity (`test/web3signer-parity/`):
- Sends `InteropSigningTestCases` to web3signer, loaded with the same interop
  key, and checks the signatures match. This is the independent source of
  truth for the interop expected signatures.
- `network.yaml` is Teku's mainnet config with `GLOAS_FORK_EPOCH: 500000`.
  Web3signer refuses fork-versioned requests for forks the network hasn't
  scheduled, and the Gloas testdata uses fork epoch 500000. Update this file
  (and the testdata) when adding a future fork.
- CI has its **own** `docker run` command in
  `.github/workflows/generate-check.yml` (`test-parity` job). Keep its volume
  mounts in sync with `test/web3signer-parity/Makefile`.

Distributed expected signatures can't come from web3signer. They are recorded
from this service's own output once the interop case for the same payload
passes parity.

## Dependencies

- `github.com/attestantio/go-eth2-client` is `replace`d with
  `github.com/jshufro/go-eth2-client` (branch `jms/syncaggselectiondatajson`)
  until upstream PR #282 lands. Upstream `altair.SyncAggregatorSelectionData`
  has no JSON/YAML methods. Decoding a spec request then silently zeroes
  `subcommittee_index`, which gives wrong selection proofs. If the replace is
  dropped, stop aliasing that schema instead.
- go-eth2-client ≥ v0.30 uses dynamic-ssz codegen, not fastssz. Code here
  depends only on `typeconv.HashRoot` (`HashTreeRoot() ([32]byte, error)`).
  Don't reintroduce `fastssz.HashRoot`.
- Dirk access goes through `wealdtech/go-eth2-wallet-dirk`. The Dirk daemon
  used in tests is `github.com/attestantio/dirk`.

## Conventions

- Lint: `golangci-lint run ./...` (config in `.golangci.yml`; also run in CI).
- Go version is pinned to 1.25.8 (`go.mod`, `Dockerfile`, workflows); keep them in sync.
- Log with `log/slog` (`d.Log()`, `s.log`). Never log key material. Request
  bodies are logged only at debug level.
- Releases: bump `version.txt`, then `make release` tags and pushes. The
  `publish-ghcr` workflow builds `ghcr.io/jshufro/remote-signer-dirk-interop`.
- The TLS config (`ssl.*`) secures only the connection to Dirk. The HTTP API is
  unauthenticated and plaintext, and must be exposed only to the validator client.
