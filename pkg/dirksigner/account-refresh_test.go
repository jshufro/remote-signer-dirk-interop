package dirksigner

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	e2t "github.com/wealdtech/go-eth2-types/v2"

	"github.com/jshufro/remote-signer-dirk-interop/pkg/dirksigner/dirk"
)

// countingDirk is a fake Dirk whose account list can change, and which counts GetAccounts calls.
type countingDirk struct {
	mu       sync.Mutex
	accounts []*fakeDirkAccount
	calls    atomic.Int64
}

func (c *countingDirk) GetAccounts(ctx context.Context) []dirk.DirkAccount {
	c.calls.Add(1)
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]dirk.DirkAccount, len(c.accounts))
	for i, account := range c.accounts {
		out[i] = account
	}
	return out
}

func (c *countingDirk) setAccounts(accounts ...*fakeDirkAccount) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.accounts = accounts
}

func newFakeAccount(t *testing.T) *fakeDirkAccount {
	t.Helper()
	key, err := e2t.GenerateBLSPrivateKey()
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	return &fakeDirkAccount{publicKey: key.PublicKey()}
}

func pubkeyOf(a *fakeDirkAccount) [48]byte {
	return [48]byte(a.publicKey.Marshal())
}

// newRefreshingSigner mimics Open (prime, then start the refresher) without a real Dirk.
func newRefreshingSigner(t *testing.T, fake *countingDirk, interval time.Duration) *DirkSigner {
	t.Helper()
	d := &DirkSigner{AccountRefreshInterval: interval}
	d.dirk = fake
	_ = d.refreshAccounts(t.Context())
	d.startAccountRefresher()
	t.Cleanup(d.Close)
	return d
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("condition not met within %s", timeout)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAccountCachePrimedAndPeriodicallyRefreshed(t *testing.T) {
	first := newFakeAccount(t)
	fake := &countingDirk{}
	fake.setAccounts(first)
	d := newRefreshingSigner(t, fake, 20*time.Millisecond)

	if _, err := d.GetAccountForPubkey(t.Context(), pubkeyOf(first)); err != nil {
		t.Fatalf("expected primed account, got %v", err)
	}

	// An account added in Dirk shows up without any publicKeys call.
	second := newFakeAccount(t)
	fake.setAccounts(first, second)
	waitFor(t, 2*time.Second, func() bool {
		_, err := d.GetAccountForPubkey(t.Context(), pubkeyOf(second))
		return err == nil
	})
}

func TestAccountCacheKeepsAccountsOnEmptyRefresh(t *testing.T) {
	account := newFakeAccount(t)
	fake := &countingDirk{}
	fake.setAccounts(account)
	d := newRefreshingSigner(t, fake, 10*time.Millisecond)

	// Simulate Dirk being unreachable: refreshes return nothing.
	fake.setAccounts()
	start := fake.calls.Load()
	waitFor(t, 2*time.Second, func() bool { return fake.calls.Load() >= start+3 })

	if _, err := d.GetAccountForPubkey(t.Context(), pubkeyOf(account)); err != nil {
		t.Fatalf("expected account to survive an empty refresh, got %v", err)
	}
}

func TestGetPublicKeysRefreshesAndResetsTimer(t *testing.T) {
	const interval = 400 * time.Millisecond
	fake := &countingDirk{}
	fake.setAccounts(newFakeAccount(t))
	d := newRefreshingSigner(t, fake, interval)
	primed := fake.calls.Load()

	// Partway through the interval, a publicKeys call refreshes immediately...
	time.Sleep(interval * 5 / 8)
	added := newFakeAccount(t)
	fake.setAccounts(added)
	keys, err := d.GetPublicKeys(t.Context())
	if err != nil {
		t.Fatalf("GetPublicKeys error = %v", err)
	}
	if len(keys) != 1 || keys[0] != pubkeyOf(added) {
		t.Fatalf("expected GetPublicKeys to return the fresh account list, got %d keys", len(keys))
	}
	afterCall := fake.calls.Load()
	if afterCall != primed+1 {
		t.Fatalf("expected exactly one refresh from GetPublicKeys, got %d", afterCall-primed)
	}

	// ...and restarts the interval: the originally scheduled refresh must not fire.
	time.Sleep(interval * 5 / 8) // now past the original deadline, before the reset one
	if got := fake.calls.Load(); got != afterCall {
		t.Fatalf("expected timer to be reset, but %d periodic refresh(es) fired", got-afterCall)
	}

	// The reset timer still fires.
	waitFor(t, 2*interval, func() bool { return fake.calls.Load() > afterCall })
}

func TestCloseStopsRefresh(t *testing.T) {
	fake := &countingDirk{}
	d := newRefreshingSigner(t, fake, 10*time.Millisecond)
	start := fake.calls.Load()
	waitFor(t, 2*time.Second, func() bool { return fake.calls.Load() > start })

	d.Close()
	stopped := fake.calls.Load()
	time.Sleep(50 * time.Millisecond)
	if got := fake.calls.Load(); got != stopped {
		t.Fatalf("expected no refreshes after Close, got %d", got-stopped)
	}

	// Close is idempotent, and safe on a signer that was never opened.
	d.Close()
	(&DirkSigner{}).Close()
}

func TestGetPublicKeysWithoutRefresher(t *testing.T) {
	// GetPublicKeys must not block or panic if the refresher was never started.
	fake := &countingDirk{}
	fake.setAccounts(newFakeAccount(t))
	d := &DirkSigner{}
	d.dirk = fake
	keys, err := d.GetPublicKeys(t.Context())
	if err != nil || len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d (err %v)", len(keys), err)
	}
}
