package dirksigner

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"strings"
	"testing"

	e2t "github.com/wealdtech/go-eth2-types/v2"
	e2wt "github.com/wealdtech/go-eth2-wallet-types/v2"
	"gopkg.in/yaml.v3"

	"github.com/jshufro/remote-signer-dirk-interop/generated"
	"github.com/jshufro/remote-signer-dirk-interop/pkg/domains"
	"github.com/jshufro/remote-signer-dirk-interop/pkg/errors"
	"github.com/jshufro/remote-signer-dirk-interop/pkg/fork"
)

// signingAccount is a fake Dirk account that signs with a real key, recording what it was asked to sign.
type signingAccount struct {
	key   *e2t.BLSPrivateKey
	calls int
}

func (s *signingAccount) PublicKey() e2t.PublicKey { return s.key.PublicKey() }

func (s *signingAccount) SignBeaconAttestation(ctx context.Context, slot uint64, committeeIndex uint64, blockRoot []byte, sourceEpoch uint64, sourceRoot []byte, targetEpoch uint64, targetRoot []byte, domain []byte) (e2t.Signature, error) {
	s.calls++
	return s.sign(blockRoot), nil
}

func (s *signingAccount) SignBeaconProposal(ctx context.Context, slot uint64, proposerIndex uint64, parentRoot []byte, stateRoot []byte, bodyRoot []byte, domain []byte) (e2t.Signature, error) {
	s.calls++
	return s.sign(bodyRoot), nil
}

func (s *signingAccount) SignGeneric(ctx context.Context, message []byte, domain []byte) (e2t.Signature, error) {
	s.calls++
	return s.sign(message), nil
}

// sign copies the message first: cgo rejects slices of arrays embedded in Go structs.
func (s *signingAccount) sign(message []byte) e2t.Signature {
	return s.key.Sign(bytes.Clone(message))
}

func newSigningAccount(t *testing.T) *signingAccount {
	t.Helper()
	key, err := e2t.GenerateBLSPrivateKey()
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	return &signingAccount{key: key}
}

type specExample struct {
	name string
	body []byte
}

// loadSpecExamples returns every request example from the remote-signing-api sign endpoint.
func loadSpecExamples(t *testing.T) []specExample {
	t.Helper()
	raw, err := os.ReadFile("../../remote-signing-api/signing/paths/sign.yaml")
	if err != nil {
		t.Fatalf("failed to read sign.yaml (is the submodule checked out?): %v", err)
	}
	var doc struct {
		Post struct {
			RequestBody struct {
				Content map[string]struct {
					Examples map[string]struct {
						Value map[string]any `yaml:"value"`
					} `yaml:"examples"`
				} `yaml:"content"`
			} `yaml:"requestBody"`
		} `yaml:"post"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("failed to parse sign.yaml: %v", err)
	}
	var out []specExample
	for name, example := range doc.Post.RequestBody.Content["application/json"].Examples {
		body, err := json.Marshal(example.Value)
		if err != nil {
			t.Fatalf("%s: failed to marshal example: %v", name, err)
		}
		out = append(out, specExample{name: name, body: body})
	}
	if len(out) == 0 {
		t.Fatalf("no examples found in sign.yaml")
	}
	return out
}

// signRaw decodes a raw request body the same way the service does, then signs it.
func signRaw(t *testing.T, d *DirkSigner, account *signingAccount, body []byte) ([96]byte, error, bool) {
	t.Helper()
	var typeOnly struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(body, &typeOnly); err != nil {
		t.Fatalf("failed to decode type: %v", err)
	}
	signable, err := generated.StringToSignableType(typeOnly.Type)
	if err != nil {
		return [96]byte{}, nil, false // deprecated or unsupported type
	}
	var generic struct {
		Type     string         `json:"type"`
		ForkInfo *fork.ForkInfo `json:"fork_info,omitempty"`
	}
	if err := json.Unmarshal(body, &generic); err != nil {
		t.Fatalf("failed to decode generic body: %v", err)
	}
	if err := json.Unmarshal(body, signable); err != nil {
		t.Fatalf("failed to decode %s body: %v", generic.Type, err)
	}
	sig, err := generated.Sign[e2wt.AccountProtectingSigner](t.Context(), d, account, signable, generic.ForkInfo)
	return sig, err, true
}

// knownBadSpecExamples are remote-signing-api examples whose signingRoot cannot match,
// because the example itself is wrong. If one of these starts passing, the spec was
// fixed: remove it from this list.
var knownBadSpecExamples = map[string]string{
	// fork_info uses camelCase keys (previousVersion/currentVersion), so it doesn't decode.
	"AGGREGATION_SLOT": "malformed fork_info",
	// sync_committee_bits is 4 bytes (minimal preset); mainnet is 64 bytes, so the body root differs.
	// web3signer (mainnet preset) can't parse it either.
	"BLOCK_V2 (ALTAIR)": "minimal-preset sync aggregate",
}

// specGenesisForkVersion is the genesis fork version the spec examples assume. It is
// the fork version used in every example's fork_info, and it determines the domain
// of examples without fork_info (VALIDATOR_REGISTRATION, BUILDER_REQUEST_AUTH).
var specGenesisForkVersion = domains.ForkVersion{0x00, 0x00, 0x00, 0x01}

func TestSigningRootMatchesSpecExamples(t *testing.T) {
	checked := 0
	for _, example := range loadSpecExamples(t) {
		if !bytes.Contains(example.body, []byte(`"signingRoot"`)) {
			continue
		}
		if reason, ok := knownBadSpecExamples[example.name]; ok {
			t.Run(example.name, func(t *testing.T) {
				if !specExampleMatches(t, example.body) {
					t.Skipf("known-bad spec example: %s", reason)
				}
				t.Fatalf("known-bad spec example now matches; remove it from knownBadSpecExamples")
			})
			continue
		}
		t.Run(example.name, func(t *testing.T) {
			logBuf := &bytes.Buffer{}
			d := &DirkSigner{
				GenesisForkVersion: specGenesisForkVersion,
				StrictSigningRoot:  true,
				logger:             slog.New(slog.NewTextHandler(logBuf, nil)),
			}
			account := newSigningAccount(t)
			_, err, supported := signRaw(t, d, account, example.body)
			if !supported {
				t.Skip("deprecated request type")
			}
			if err != nil {
				t.Fatalf("expected spec example signingRoot to match, got %v\nlogs: %s", err, logBuf.String())
			}
			if account.calls != 1 {
				t.Fatalf("expected one signing call, got %d", account.calls)
			}
			checked++
		})
	}
	if checked == 0 {
		t.Fatalf("no spec examples with a signingRoot were checked")
	}
}

// forkInfoDecodes reports whether a request body's fork_info (if any) is well-formed.
func forkInfoDecodes(body []byte) bool {
	var withForkInfo struct {
		ForkInfo json.RawMessage `json:"fork_info"`
	}
	if err := json.Unmarshal(body, &withForkInfo); err != nil {
		return false
	}
	if len(withForkInfo.ForkInfo) == 0 {
		return true
	}
	return json.Unmarshal(withForkInfo.ForkInfo, &fork.ForkInfo{}) == nil
}

// specExampleMatches reports whether a spec example decodes and signs in strict mode.
func specExampleMatches(t *testing.T, body []byte) (matches bool) {
	t.Helper()
	if !forkInfoDecodes(body) {
		return false
	}
	d := &DirkSigner{
		GenesisForkVersion: specGenesisForkVersion,
		StrictSigningRoot:  true,
		logger:             slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
	}
	_, err, supported := signRaw(t, d, newSigningAccount(t), body)
	return supported && err == nil
}

func TestSigningRootMismatch(t *testing.T) {
	const wrongRoot = "0x1111111111111111111111111111111111111111111111111111111111111111"
	for _, example := range loadSpecExamples(t) {
		if !forkInfoDecodes(example.body) {
			continue // malformed spec example, see knownBadSpecExamples
		}
		var body map[string]any
		if err := json.Unmarshal(example.body, &body); err != nil {
			t.Fatalf("%s: %v", example.name, err)
		}

		for _, tc := range []struct {
			name        string
			root        string
			errContains string
		}{
			{name: "mismatch", root: wrongRoot, errContains: "signingRoot mismatch"},
			{name: "invalid", root: "0xnothex", errContains: "invalid signingRoot"},
		} {
			body["signingRoot"] = tc.root
			mangled, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("%s: %v", example.name, err)
			}

			t.Run(example.name+"/"+tc.name, func(t *testing.T) {
				for _, strict := range []bool{false, true} {
					logBuf := &bytes.Buffer{}
					d := &DirkSigner{
						GenesisForkVersion: specGenesisForkVersion,
						StrictSigningRoot:  strict,
						logger:             slog.New(slog.NewTextHandler(logBuf, nil)),
					}
					account := newSigningAccount(t)
					_, err, supported := signRaw(t, d, account, mangled)
					if !supported {
						t.Skip("deprecated request type")
					}
					if !strings.Contains(logBuf.String(), "level=WARN") || !strings.Contains(logBuf.String(), "signingRoot") {
						t.Fatalf("strict=%v: expected a signingRoot warning, got logs: %s", strict, logBuf.String())
					}
					if !strict {
						if err != nil || account.calls != 1 {
							t.Fatalf("non-strict: expected signing to proceed, got err=%v calls=%d", err, account.calls)
						}
						continue
					}
					signerErr, ok := err.(errors.SignerError)
					if !ok || signerErr.HttpCode != 400 || !strings.Contains(err.Error(), tc.errContains) {
						t.Fatalf("strict: expected 400 containing %q, got %v", tc.errContains, err)
					}
					if account.calls != 0 {
						t.Fatalf("strict: expected Dirk not to be asked to sign, got %d calls", account.calls)
					}
				}
			})
		}
	}
}

func TestSigningRootAbsentIsNotChecked(t *testing.T) {
	logBuf := &bytes.Buffer{}
	d := &DirkSigner{StrictSigningRoot: true, logger: slog.New(slog.NewTextHandler(logBuf, nil))}
	if err := d.checkSigningRoot("", [32]byte{1}, domains.Domain{}); err != nil {
		t.Fatalf("expected no error for absent signingRoot, got %v", err)
	}
	if logBuf.Len() != 0 {
		t.Fatalf("expected no logs for absent signingRoot, got %s", logBuf.String())
	}
}
