package dirksigner

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jshufro/remote-signer-dirk-interop/generated/api"
	"github.com/jshufro/remote-signer-dirk-interop/pkg/dirksigner/dirk"
	"github.com/jshufro/remote-signer-dirk-interop/pkg/domains"
	"github.com/jshufro/remote-signer-dirk-interop/pkg/errors"
	"github.com/jshufro/remote-signer-dirk-interop/pkg/fork"
	"github.com/jshufro/remote-signer-dirk-interop/pkg/signer"
	tlsprovider "github.com/jshufro/remote-signer-dirk-interop/pkg/tls"
	"github.com/jshufro/remote-signer-dirk-interop/pkg/typeconv"

	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/herumi/bls-eth-go-binary/bls"
	e2t "github.com/wealdtech/go-eth2-types/v2"
	e2wd "github.com/wealdtech/go-eth2-wallet-dirk"
	e2wt "github.com/wealdtech/go-eth2-wallet-types/v2"
)

type DirkSigner struct {
	EnableDirkMetrics  bool                // If true, Dirk registers metrics with the Prometheus registry
	GenesisForkVersion domains.ForkVersion // Genesis fork version must be configured for validator_registration and builder_request_auth
	SlotsPerEpoch      uint64              // Used to compute the epoch for fork version selection. Defaults to DefaultSlotsPerEpoch if zero.
	// StrictSigningRoot rejects (400) requests whose optional signingRoot doesn't match the
	// computed signing root. When false, mismatches are only logged.
	StrictSigningRoot bool
	RootCA            *x509.CertPool

	// AccountRefreshInterval is how often the pubkey→account cache is refreshed from Dirk.
	// Defaults to DefaultAccountRefreshInterval if zero.
	AccountRefreshInterval time.Duration
	// AccountRefreshTimeout bounds each periodic refresh. Defaults to DefaultAccountRefreshTimeout if zero.
	AccountRefreshTimeout time.Duration

	dirk dirk.DirkSigner

	accounts sync.Map
	started  atomic.Bool
	logger   *slog.Logger

	refreshReset chan struct{}
	stopRefresh  context.CancelFunc
	refreshDone  chan struct{}
}

const (
	DefaultAccountRefreshInterval = 10 * time.Minute
	DefaultAccountRefreshTimeout  = 30 * time.Second
)

func init() {
	// Initialize the BLS library
	if err := bls.Init(bls.BLS12_381); err != nil {
		panic(err)
	}
}

// static assertion that DirkSigner implements the RemoteSigner interface
var _ signer.RemoteSigner[e2wt.AccountProtectingSigner] = (*DirkSigner)(nil)

type dirkMetricsMonitor struct{}

func (d *dirkMetricsMonitor) Presenter() string {
	return "prometheus"
}

func (d *DirkSigner) SetLogger(logger *slog.Logger) {
	d.logger = logger
}

func (d *DirkSigner) Log() *slog.Logger {
	if d.logger == nil {
		return slog.Default()
	}
	return d.logger
}

func (d *DirkSigner) Open(
	ctx context.Context,
	walletName string,
	endpoints []*e2wd.Endpoint,
	tlsProvider tlsprovider.TLSProvider,
	logLevel slog.Level,
) error {
	var err error

	if d.started.Swap(true) {
		return fmt.Errorf("dirk signer already started")
	}

	extraE2WDParameters := []e2wd.Parameter{}
	if d.EnableDirkMetrics {
		extraE2WDParameters = append(extraE2WDParameters, e2wd.WithMonitor(&dirkMetricsMonitor{}))
	}
	d.dirk, err = dirk.NewDirk(ctx, walletName, endpoints, tlsProvider, d.RootCA, logLevel, extraE2WDParameters...)
	if err != nil {
		return fmt.Errorf("failed to create dirk: %w", err)
	}

	// Prime the account pubkey map
	_ = d.refreshAccounts(ctx)
	d.startAccountRefresher()

	return nil
}

// Close stops the periodic account refresh. It is safe to call more than once,
// and on a signer that was never opened.
func (d *DirkSigner) Close() {
	if d.stopRefresh == nil {
		return
	}
	d.stopRefresh()
	<-d.refreshDone
}

// startAccountRefresher refreshes the account cache every AccountRefreshInterval
// until Close is called. GetPublicKeys refreshes immediately and restarts the interval.
func (d *DirkSigner) startAccountRefresher() {
	interval := d.AccountRefreshInterval
	if interval <= 0 {
		interval = DefaultAccountRefreshInterval
	}
	timeout := d.AccountRefreshTimeout
	if timeout <= 0 {
		timeout = DefaultAccountRefreshTimeout
	}

	ctx, cancel := context.WithCancel(context.Background())
	d.stopRefresh = cancel
	d.refreshReset = make(chan struct{}, 1)
	d.refreshDone = make(chan struct{})

	go func() {
		defer close(d.refreshDone)
		timer := time.NewTimer(interval)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-d.refreshReset:
				timer.Reset(interval)
			case <-timer.C:
				refreshCtx, refreshCancel := context.WithTimeout(ctx, timeout)
				keys := d.refreshAccounts(refreshCtx)
				refreshCancel()
				d.Log().Debug("refreshed dirk accounts", "count", len(keys))
				timer.Reset(interval)
			}
		}
	}()
}

// resetAccountRefreshTimer restarts the refresh interval. It never blocks.
func (d *DirkSigner) resetAccountRefreshTimer() {
	if d.refreshReset == nil {
		return
	}
	select {
	case d.refreshReset <- struct{}{}:
	default:
		// A reset is already pending.
	}
}

// refreshAccounts fetches the wallet's accounts from Dirk and adds them to the cache.
// Accounts are never removed: Dirk errors yield a partial (or empty) list, and
// dropping accounts on a transient failure would make signing requests 404.
func (d *DirkSigner) refreshAccounts(ctx context.Context) [][48]byte {
	accounts := d.dirk.GetAccounts(ctx)
	out := make([][48]byte, 0)
	for _, account := range accounts {
		pubkey := account.PublicKey()
		pubkeyBytes := ([48]byte)(pubkey.Marshal())
		out = append(out, pubkeyBytes)
		d.accounts.Store(pubkeyBytes, account)
	}

	return out
}

func (d *DirkSigner) GetPublicKeys(ctx context.Context) ([][48]byte, error) {
	keys := d.refreshAccounts(ctx)
	d.resetAccountRefreshTimer()
	return keys, nil
}

func (d *DirkSigner) GetAccountForPubkey(ctx context.Context, pubkey [48]byte) (e2wt.AccountProtectingSigner, error) {
	account, ok := d.accounts.Load(pubkey)
	if ok {
		aps, ok := account.(e2wt.AccountProtectingSigner)
		if !ok {
			d.Log().Error("account is not a protecting signer", "pubkey", hex.EncodeToString(pubkey[:]))
			return nil, errors.InternalServerError()
		}
		return aps, nil
	}

	return nil, errors.PublicKeyNotFound("account not found for pubkey: %s", hex.EncodeToString(pubkey[:]))
}

// DefaultSlotsPerEpoch is SLOTS_PER_EPOCH for the mainnet preset.
const DefaultSlotsPerEpoch = 32

func (d *DirkSigner) epochAtSlot(slot uint64) uint64 {
	slotsPerEpoch := d.SlotsPerEpoch
	if slotsPerEpoch == 0 {
		slotsPerEpoch = DefaultSlotsPerEpoch
	}
	return slot / slotsPerEpoch
}

func (d *DirkSigner) signature(signature e2t.Signature) ([96]byte, error) {
	b, err := typeconv.SignatureToBytes(signature)
	if err != nil {
		return d.returnUnexpectedFailure("produced invalid signature", err)
	}

	return b, nil
}

func (d *DirkSigner) sign(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	htr [32]byte,
	domain domains.Domain,
	requestSigningRoot string,
) ([96]byte, error) {
	if err := d.checkSigningRoot(requestSigningRoot, htr, domain); err != nil {
		return [96]byte{}, err
	}

	signature, err := account.SignGeneric(ctx, htr[:], domain[:])
	if err != nil {
		return d.returnUnexpectedFailure("failed to sign generic", err)
	}

	return d.signature(signature)
}

func (d *DirkSigner) signHashRoot(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	htr typeconv.HashRoot,
	domain domains.Domain,
	requestSigningRoot string,
) ([96]byte, error) {
	htrResult, err := htr.HashTreeRoot()
	if err != nil {
		return d.returnUnexpectedFailure("failed to compute hash tree root", err)
	}

	return d.sign(ctx, account, htrResult, domain, requestSigningRoot)
}

// checkSigningRoot compares the optional signingRoot supplied in a request with the
// signing root computed from the request's data. A mismatch (or an unparseable
// signingRoot) is logged as a warning, and is rejected with a 400 if StrictSigningRoot is set.
// An empty signingRoot is not checked.
func (d *DirkSigner) checkSigningRoot(requestSigningRoot string, objectRoot [32]byte, domain domains.Domain) error {
	if requestSigningRoot == "" {
		return nil
	}

	computed, err := (&phase0.SigningData{ObjectRoot: objectRoot, Domain: phase0.Domain(domain)}).HashTreeRoot()
	if err != nil {
		d.Log().Warn("failed to compute signing root", "error", err)
		return errors.InternalServerError()
	}
	computedStr := typeconv.EncodeHex(computed[:])

	provided, err := typeconv.DecodeHexWithLength(requestSigningRoot, 32)
	if err != nil {
		d.Log().Warn("request signingRoot is not a valid 32-byte hex string",
			"request_signing_root", requestSigningRoot,
			"computed_signing_root", computedStr,
			"strict", d.StrictSigningRoot,
			"error", err)
		if d.StrictSigningRoot {
			return errors.BadRequest("invalid signingRoot: %w", err)
		}
		return nil
	}

	if [32]byte(provided) == computed {
		return nil
	}

	d.Log().Warn("request signingRoot does not match computed signing root",
		"request_signing_root", requestSigningRoot,
		"computed_signing_root", computedStr,
		"strict", d.StrictSigningRoot)
	if d.StrictSigningRoot {
		return errors.BadRequest("signingRoot mismatch: request has %s, computed %s", requestSigningRoot, computedStr)
	}
	return nil
}

func (d *DirkSigner) returnUnexpectedFailure(msg string, err error) ([96]byte, error) {
	d.Log().Warn(msg, "error", err)
	return [96]byte{}, errors.InternalServerError()
}

func (d *DirkSigner) AggregationSlotSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.AggregationSlotSigning,
	forkInfo *fork.ForkInfo,
) ([96]byte, error) {

	slotStr := obj.AggregationSlot.Slot
	slot, err := strconv.ParseUint(slotStr, 10, 64)
	if err != nil {
		return [96]byte{}, errors.BadRequest("failed to parse slot: %w", err)
	}
	// Simply right-pad the slot to 32 bytes
	hashTreeRoot := typeconv.Uint64ToHashTreeRoot(slot)

	epoch := d.epochAtSlot(slot)

	domain := forkInfo.WithDomainType(domains.DomainSelectionProof).Domain(epoch)

	return d.sign(ctx, account, hashTreeRoot, domain, obj.SigningRoot)
}

func (d *DirkSigner) AggregateAndProofSigningV2(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.AggregateAndProofSigningV2,
	forkInfo *fork.ForkInfo,
) ([96]byte, error) {
	aggregateAndProof := obj.AggregateAndProof
	discriminator, err := aggregateAndProof.Discriminator()
	if err != nil {
		d.Log().Warn("failed to get discriminator", "error", err)
		return [96]byte{}, errors.BadRequest("failed to get discriminator: %w", err)
	}

	var htr typeconv.HashRoot
	var epoch uint64
	switch discriminator {
	case "PHASE0", "ALTAIR", "BELLATRIX", "CAPELLA", "DENEB":
		phase0AggregateAndProof, err := aggregateAndProof.AsAggregateAndProofRequestPhase0()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get phase0 aggregate and proof: %w", err)
		}
		epoch = d.epochAtSlot(uint64(phase0AggregateAndProof.Data.Aggregate.Data.Slot))
		htr = &phase0AggregateAndProof.Data
	case "GLOAS":
		gloasAggregateAndProof, err := aggregateAndProof.AsAggregateAndProofRequestGloas()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get gloas aggregate and proof: %w", err)
		}
		if gloasAggregateAndProof.Data.Aggregate == nil || gloasAggregateAndProof.Data.Aggregate.Data == nil {
			return [96]byte{}, errors.BadRequest("gloas aggregate and proof is missing aggregate data")
		}
		// The JSON schema is shared with Electra, but Gloas attestations are
		// progressive SSZ containers, so the hash tree root differs.
		electraAggregate := gloasAggregateAndProof.Data.Aggregate
		epoch = d.epochAtSlot(uint64(electraAggregate.Data.Slot))
		htr = &gloas.AggregateAndProof{
			AggregatorIndex: gloasAggregateAndProof.Data.AggregatorIndex,
			Aggregate: &gloas.Attestation{
				AggregationBits: electraAggregate.AggregationBits,
				Data:            electraAggregate.Data,
				Signature:       electraAggregate.Signature,
				CommitteeBits:   electraAggregate.CommitteeBits,
			},
			SelectionProof: gloasAggregateAndProof.Data.SelectionProof,
		}
	case "ELECTRA", "FULU":
		electraAggregateAndProof, err := aggregateAndProof.AsAggregateAndProofRequestElectra()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get electra aggregate and proof: %w", err)
		}
		epoch = d.epochAtSlot(uint64(electraAggregateAndProof.Data.Aggregate.Data.Slot))
		htr = &electraAggregateAndProof.Data
	default:
		d.Log().Warn("unknown aggregate and proof type", "discriminator", discriminator)
		return [96]byte{}, errors.BadRequest("unknown aggregate and proof type: %s", discriminator)
	}

	domain := forkInfo.WithDomainType(domains.DomainAggregateAndProof).Domain(epoch)

	return d.signHashRoot(ctx, account, htr, domain, obj.SigningRoot)
}

func (d *DirkSigner) AttestationSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.AttestationSigning,
	forkInfo *fork.ForkInfo,
) ([96]byte, error) {
	attestation := obj.Attestation
	epoch := d.epochAtSlot(uint64(attestation.Slot))
	domain := forkInfo.WithDomainType(domains.DomainBeaconAttester).Domain(epoch)

	attestationRoot, err := attestation.HashTreeRoot()
	if err != nil {
		return d.returnUnexpectedFailure("failed to compute attestation data root", err)
	}
	if err := d.checkSigningRoot(obj.SigningRoot, attestationRoot, domain); err != nil {
		return [96]byte{}, err
	}

	signature, err := account.SignBeaconAttestation(
		ctx,
		uint64(attestation.Slot),
		uint64(attestation.Index),
		attestation.BeaconBlockRoot[:],
		uint64(attestation.Source.Epoch),
		attestation.Source.Root[:],
		uint64(attestation.Target.Epoch),
		attestation.Target.Root[:],
		domain[:],
	)
	if err != nil {
		return d.returnUnexpectedFailure("failed to sign beacon attestation", err)
	}

	return d.signature(signature)
}

func (d *DirkSigner) BeaconBlockSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.BeaconBlockSigning,
	forkInfo *fork.ForkInfo,
) ([96]byte, error) {
	block := obj.BeaconBlock
	discriminator, err := block.Discriminator()
	if err != nil {
		return [96]byte{}, errors.BadRequest("failed to get discriminator: %w", err)
	}

	var header api.BeaconBlockHeader

	switch discriminator {
	case "PHASE0":
		phase0Block, err := block.AsBlockRequestPhase0()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get phase0 block: %w", err)
		}
		bodyRoot, err := phase0Block.Block.Body.HashTreeRoot()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get body root: %w", err)
		}

		header = api.BeaconBlockHeader{
			Slot:          phase0Block.Block.Slot,
			ProposerIndex: phase0Block.Block.ProposerIndex,
			ParentRoot:    phase0Block.Block.ParentRoot,
			StateRoot:     phase0Block.Block.StateRoot,
			BodyRoot:      bodyRoot,
		}
	case "ALTAIR":
		altairBlock, err := block.AsBlockRequestAltair()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get altair block: %w", err)
		}
		bodyRoot, err := altairBlock.Block.Body.HashTreeRoot()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get body root: %w", err)
		}

		header = api.BeaconBlockHeader{
			Slot:          altairBlock.Block.Slot,
			ProposerIndex: altairBlock.Block.ProposerIndex,
			ParentRoot:    altairBlock.Block.ParentRoot,
			StateRoot:     altairBlock.Block.StateRoot,
			BodyRoot:      bodyRoot,
		}
	case "BELLATRIX":
		bellatrixBlock, err := block.AsBlockRequestBellatrix()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get bellatrix block: %w", err)
		}
		header = bellatrixBlock.BlockHeader

	case "CAPELLA":
		capellaBlock, err := block.AsBlockRequestCapella()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get capella block: %w", err)
		}
		header = capellaBlock.BlockHeader
	case "DENEB":
		denebBlock, err := block.AsBlockRequestDeneb()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get deneb block: %w", err)
		}
		header = denebBlock.BlockHeader
	case "ELECTRA":
		electraBlock, err := block.AsBlockRequestElectra()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get electra block: %w", err)
		}
		header = electraBlock.BlockHeader
	case "FULU":
		fuluBlock, err := block.AsBlockRequestFulu()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get fulu block: %w", err)
		}
		header = fuluBlock.BlockHeader
	case "GLOAS":
		gloasBlock, err := block.AsBlockRequestGloas()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get gloas block: %w", err)
		}
		header = gloasBlock.BlockHeader
	default:
		d.Log().Warn("unknown block type", "discriminator", discriminator)
		return [96]byte{}, errors.BadRequest("unknown block type: %s", discriminator)
	}

	epoch := d.epochAtSlot(uint64(header.Slot))
	domain := forkInfo.WithDomainType(domains.DomainBeaconProposer).Domain(epoch)

	headerRoot, err := header.HashTreeRoot()
	if err != nil {
		return d.returnUnexpectedFailure("failed to compute block header root", err)
	}
	if err := d.checkSigningRoot(obj.SigningRoot, headerRoot, domain); err != nil {
		return [96]byte{}, err
	}

	signature, err := account.SignBeaconProposal(
		ctx,
		uint64(header.Slot),
		uint64(header.ProposerIndex),
		header.ParentRoot[:],
		header.StateRoot[:],
		header.BodyRoot[:],
		domain[:],
	)
	if err != nil {
		return d.returnUnexpectedFailure("failed to sign beacon proposal", err)
	}

	return d.signature(signature)
}

func (d *DirkSigner) DepositSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.DepositSigning,
) ([96]byte, error) {
	// Grab the genesis fork version string first
	genesisForkVersion, err := typeconv.DecodeForkVersion(obj.Deposit.GenesisForkVersion)
	if err != nil {
		return [96]byte{}, errors.BadRequest("failed to decode genesis fork version: %w", err)
	}
	deposit, err := typeconv.DepositSigningToHashRoot(obj)
	if err != nil {
		return [96]byte{}, errors.BadRequest("failed to convert deposit to hash root: %w", err)
	}

	domain := domains.DepositDomain(genesisForkVersion)

	return d.signHashRoot(ctx, account, deposit, domain, obj.SigningRoot)
}

func (d *DirkSigner) RandaoRevealSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.RandaoRevealSigning,
	forkInfo *fork.ForkInfo,
) ([96]byte, error) {

	randaoReveal := obj.RandaoReveal.Epoch
	epoch, err := strconv.ParseUint(randaoReveal, 10, 64)
	if err != nil {
		return [96]byte{}, errors.BadRequest("failed to parse epoch: %w", err)
	}

	hashTreeRoot := typeconv.Uint64ToHashTreeRoot(epoch)
	domain := forkInfo.WithDomainType(domains.DomainRandao).Domain(epoch)

	return d.sign(ctx, account, hashTreeRoot, domain, obj.SigningRoot)
}

func (d *DirkSigner) VoluntaryExitSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.VoluntaryExitSigning,
	forkInfo *fork.ForkInfo,
) ([96]byte, error) {
	epoch := uint64(obj.VoluntaryExit.Epoch)
	domain := forkInfo.WithDomainType(domains.DomainVoluntaryExit).Domain(epoch)

	return d.signHashRoot(ctx, account, &obj.VoluntaryExit, domain, obj.SigningRoot)
}

func (d *DirkSigner) SyncCommitteeMessageSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.SyncCommitteeMessageSigning,
	forkInfo *fork.ForkInfo,
) ([96]byte, error) {
	slot, err := strconv.ParseUint(obj.SyncCommitteeMessage.Slot, 10, 64)
	if err != nil {
		return [96]byte{}, errors.BadRequest("failed to parse slot: %w", err)
	}
	beaconBlockRoot, err := typeconv.DecodeHex(obj.SyncCommitteeMessage.BeaconBlockRoot)
	if err != nil {
		return [96]byte{}, errors.BadRequest("failed to decode beacon block root: %w", err)
	}

	if len(beaconBlockRoot) != 32 {
		return [96]byte{}, errors.BadRequest("beacon block root is not 32 bytes")
	}

	htr := [32]byte{}
	copy(htr[:], beaconBlockRoot)

	epoch := d.epochAtSlot(slot)

	domain := forkInfo.WithDomainType(domains.DomainSyncCommittee).Domain(epoch)

	return d.sign(ctx, account, htr, domain, obj.SigningRoot)
}

func (d *DirkSigner) SyncCommitteeSelectionProofSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.SyncCommitteeSelectionProofSigning,
	forkInfo *fork.ForkInfo,
) ([96]byte, error) {
	epoch := d.epochAtSlot(uint64(obj.SyncAggregatorSelectionData.Slot))
	domain := forkInfo.WithDomainType(domains.DomainSyncCommiteeSelectionProof).Domain(epoch)

	return d.signHashRoot(ctx, account, &obj.SyncAggregatorSelectionData, domain, obj.SigningRoot)
}

func (d *DirkSigner) SyncCommitteeContributionAndProofSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.SyncCommitteeContributionAndProofSigning,
	forkInfo *fork.ForkInfo,
) ([96]byte, error) {
	epoch := d.epochAtSlot(uint64(obj.ContributionAndProof.Contribution.Slot))
	domain := forkInfo.WithDomainType(domains.DomainSyncContributionAndProof).Domain(epoch)

	return d.signHashRoot(ctx, account, &obj.ContributionAndProof, domain, obj.SigningRoot)
}

func (d *DirkSigner) ValidatorRegistrationSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.ValidatorRegistrationSigning,
) ([96]byte, error) {
	domain := domains.ValidatorRegistrationDomain(d.GenesisForkVersion)

	return d.signHashRoot(ctx, account, &obj.ValidatorRegistration, domain, obj.SigningRoot)
}

func (d *DirkSigner) ExecutionPayloadBidSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.ExecutionPayloadBidSigning,
	forkInfo *fork.ForkInfo,
) ([96]byte, error) {
	discriminator, err := obj.ExecutionPayloadBid.Discriminator()
	if err != nil {
		return [96]byte{}, errors.BadRequest("failed to get discriminator: %w", err)
	}

	switch discriminator {
	case "GLOAS":
		req, err := obj.ExecutionPayloadBid.AsExecutionPayloadBidRequestGloas()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get gloas execution payload bid: %w", err)
		}
		epoch := d.epochAtSlot(uint64(req.Data.Slot))
		domain := forkInfo.WithDomainType(domains.DomainBeaconBuilder).Domain(epoch)
		return d.signHashRoot(ctx, account, &req.Data, domain, obj.SigningRoot)
	default:
		d.Log().Warn("unknown execution payload bid type", "discriminator", discriminator)
		return [96]byte{}, errors.BadRequest("unknown execution payload bid type: %s", discriminator)
	}
}

func (d *DirkSigner) ExecutionPayloadEnvelopeSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.ExecutionPayloadEnvelopeSigning,
	forkInfo *fork.ForkInfo,
) ([96]byte, error) {
	discriminator, err := obj.ExecutionPayloadEnvelope.Discriminator()
	if err != nil {
		return [96]byte{}, errors.BadRequest("failed to get discriminator: %w", err)
	}

	switch discriminator {
	case "GLOAS":
		req, err := obj.ExecutionPayloadEnvelope.AsExecutionPayloadEnvelopeRequestGloas()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get gloas execution payload envelope: %w", err)
		}
		if req.Data.Payload == nil {
			return [96]byte{}, errors.BadRequest("execution payload envelope is missing payload")
		}
		if req.Data.ExecutionRequests == nil {
			return [96]byte{}, errors.BadRequest("execution payload envelope is missing execution requests")
		}
		epoch := d.epochAtSlot(req.Data.Payload.SlotNumber)
		domain := forkInfo.WithDomainType(domains.DomainBeaconBuilder).Domain(epoch)
		return d.signHashRoot(ctx, account, &req.Data, domain, obj.SigningRoot)
	default:
		d.Log().Warn("unknown execution payload envelope type", "discriminator", discriminator)
		return [96]byte{}, errors.BadRequest("unknown execution payload envelope type: %s", discriminator)
	}
}

func (d *DirkSigner) PayloadAttestationMessageSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.PayloadAttestationMessageSigning,
	forkInfo *fork.ForkInfo,
) ([96]byte, error) {
	discriminator, err := obj.PayloadAttestationMessage.Discriminator()
	if err != nil {
		return [96]byte{}, errors.BadRequest("failed to get discriminator: %w", err)
	}

	switch discriminator {
	case "GLOAS":
		req, err := obj.PayloadAttestationMessage.AsPayloadAttestationMessageRequestGloas()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get gloas payload attestation message: %w", err)
		}
		epoch := d.epochAtSlot(uint64(req.Data.Slot))
		domain := forkInfo.WithDomainType(domains.DomainPTCAttester).Domain(epoch)
		return d.signHashRoot(ctx, account, &req.Data, domain, obj.SigningRoot)
	default:
		d.Log().Warn("unknown payload attestation message type", "discriminator", discriminator)
		return [96]byte{}, errors.BadRequest("unknown payload attestation message type: %s", discriminator)
	}
}

func (d *DirkSigner) ProposerPreferencesSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.ProposerPreferencesSigning,
	forkInfo *fork.ForkInfo,
) ([96]byte, error) {
	discriminator, err := obj.ProposerPreferences.Discriminator()
	if err != nil {
		return [96]byte{}, errors.BadRequest("failed to get discriminator: %w", err)
	}

	switch discriminator {
	case "GLOAS":
		req, err := obj.ProposerPreferences.AsProposerPreferencesRequestGloas()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get gloas proposer preferences: %w", err)
		}
		epoch := d.epochAtSlot(uint64(req.Data.ProposalSlot))
		domain := forkInfo.WithDomainType(domains.DomainProposerPreferences).Domain(epoch)
		return d.signHashRoot(ctx, account, &req.Data, domain, obj.SigningRoot)
	default:
		d.Log().Warn("unknown proposer preferences type", "discriminator", discriminator)
		return [96]byte{}, errors.BadRequest("unknown proposer preferences type: %s", discriminator)
	}
}

func (d *DirkSigner) BuilderRequestAuthSigning(
	ctx context.Context,
	account e2wt.AccountProtectingSigner,
	obj *api.BuilderRequestAuthSigning,
) ([96]byte, error) {
	discriminator, err := obj.BuilderRequestAuth.Discriminator()
	if err != nil {
		return [96]byte{}, errors.BadRequest("failed to get discriminator: %w", err)
	}

	switch discriminator {
	case "GLOAS":
		req, err := obj.BuilderRequestAuth.AsBuilderRequestAuthRequestGloas()
		if err != nil {
			return [96]byte{}, errors.BadRequest("failed to get gloas builder request auth: %w", err)
		}
		if len(req.Data.Data) == 0 {
			return [96]byte{}, errors.BadRequest("builder request auth data must not be empty")
		}
		domain := domains.BuilderRequestAuthDomain(d.GenesisForkVersion)
		return d.signHashRoot(ctx, account, &req.Data, domain, obj.SigningRoot)
	default:
		d.Log().Warn("unknown builder request auth type", "discriminator", discriminator)
		return [96]byte{}, errors.BadRequest("unknown builder request auth type: %s", discriminator)
	}
}
