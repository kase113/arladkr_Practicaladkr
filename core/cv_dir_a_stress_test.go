package core

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func buildSignedTestCompLocks(
	t *testing.T, dealers []int, ctxDigest []byte, cfg Config, rt *cvEpochRuntimeScalar, svcs []*cvAPDBNetworkServiceScalar,
	realLeafDealers map[int]bool,
) []cvDirACompLockScalar {
	t.Helper()
	locks := make([]cvDirACompLockScalar, 0, len(dealers))
	quorum := rt.apdbSigner.Threshold()
	for _, id := range dealers {
		inst, _ := cvComponentInstanceDigestScalar(ctxDigest, id)
		var payload []byte
		if realLeafDealers[id] {
			leaf, err := cvBuildReferenceAllACKLeafScalar(id, rt.context, rt.receivers, rt.validators)
			if err != nil {
				t.Fatal(err)
			}
			payload, err = cvLeafScalarCanonicalBytesAfterValidation(leaf, rt.receivers, rt.validators)
			if err != nil {
				t.Fatal(err)
			}
		} else {
			payload = []byte(fmt.Sprintf("dummy-payload-dealer-%d", id))
		}
		encoded, err := cvAPDBEncodeSizedScalar(inst, payload, svcs[0].cfg.DataShards, svcs[0].cfg.TotalShards, svcs[0].cfg.ShardBytes, svcs[0].cfg.MaximumPayload)
		if err != nil {
			t.Fatal(err)
		}
		sh := make(map[int][]byte, quorum)
		for m := 0; m < quorum; m++ {
			sh[m], err = svcs[m].holderStore.StoreAndSignOnce(cfg.SID, uint64(cfg.Epoch), m, cfg.OldCommittee, &encoded.stores[m],
				svcs[m].cfg.TotalShards, svcs[m].cfg.ShardBytes, rt.apdbSigner)
			if err != nil {
				t.Fatal(err)
			}
		}
		stmt, _ := cvAPDBStoredStatementScalar(inst, encoded.root)
		cert, err := rt.apdbSigner.Recover(cvAPDBStoredDomain, stmt, sh)
		if err != nil {
			t.Fatal(err)
		}
		locks = append(locks, cvDirACompLockScalar{
			ContextDigest: ctxDigest, DealerID: id,
			Lock: cvAPDBLockScalar{InstanceDigest: inst, Root: encoded.root, Certificate: cert},
		})
	}
	return locks
}

func TestCVDirAConcurrentFreezeAtomicityRace(t *testing.T) {
	cfg, rt, ctxDigest := cvDirATestRuntimeFixture(t, 4, 1, 2, "smoke")
	transport := newCVRouterTestTransport(append(append([]int(nil), cfg.OldCommittee...), cfg.NewCommittee...), 4096)
	t.Cleanup(func() { _ = transport.Close() })

	_, dirA := newDirATestService(t, 0, cfg, rt, transport)

	var locks []cvDirACompLockScalar
	for _, id := range cfg.OldCommittee {
		inst, _ := cvComponentInstanceDigestScalar(ctxDigest, id)
		root := hashBytes([]byte("race-freeze-root"), []byte{byte(id)})
		stmt, _ := cvAPDBStoredStatementScalar(inst, root)
		sh := make(map[int][]byte, 3)
		for m := 0; m < 3; m++ {
			sh[m], _ = rt.apdbSigner.SignShare(m, cvAPDBStoredDomain, stmt)
		}
		cert, _ := rt.apdbSigner.Recover(cvAPDBStoredDomain, stmt, sh)
		locks = append(locks, cvDirACompLockScalar{
			ContextDigest: ctxDigest, DealerID: id,
			Lock: cvAPDBLockScalar{InstanceDigest: inst, Root: root, Certificate: cert},
		})
	}
	dirA.ingestCompLocks(locks)

	bmpA, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{0, 1, 2})
	bmpB, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{1, 2, 3})
	reqA, _ := cvDirAPoolLockReqCanonicalBytes(&cvDirAPoolLockReqScalar{ContextDigest: ctxDigest, ProposerID: 1, Bitmap: bmpA})
	reqB, _ := cvDirAPoolLockReqCanonicalBytes(&cvDirAPoolLockReqScalar{ContextDigest: ctxDigest, ProposerID: 1, Bitmap: bmpB})

	makePoolLockAndCert := func(proposer int, bmp []byte) ([]byte, []byte) {
		pd := cvDirAPoolDigestScalar(ctxDigest, proposer, bmp)
		ls := cvDirAPoolLockStatementScalar(ctxDigest, proposer, pd)
		shL := make(map[int][]byte, 3)
		for m := 0; m < 3; m++ {
			shL[m], _ = rt.controlSigner.SignShare(m, cvDirAPoolLockDomain, ls)
		}
		pl, _ := rt.controlSigner.Recover(cvDirAPoolLockDomain, ls, shL)
		cs := cvDirAPoolCertStatementScalar(ctxDigest, proposer, pd, pl)
		shC := make(map[int][]byte, 3)
		for m := 0; m < 3; m++ {
			shC[m], _ = rt.controlSigner.SignShare(m, cvDirAPoolCertDomain, cs)
		}
		pc, _ := rt.controlSigner.Recover(cvDirAPoolCertDomain, cs, shC)
		return pl, pc
	}
	pl1, _ := makePoolLockAndCert(1, bmpA)
	pl2, pc2 := makePoolLockAndCert(2, bmpB)
	pd1 := cvDirAPoolDigestScalar(ctxDigest, 1, bmpA)
	certReq1, _ := cvDirAPoolCertReqCanonicalBytes(&cvDirAPoolCertReqScalar{
		ContextDigest: ctxDigest, ProposerID: 1, PoolDigest: pd1, PoolLock: pl1,
	})
	echoWire2, _ := cvDirAFreezeEchoCanonicalBytes(&cvDirAFreezeEchoScalar{
		ContextDigest: ctxDigest, ProposerID: 2, Bitmap: bmpB, PoolLock: pl2, PoolCert: pc2,
	})

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		w := w
		go func() {
			defer wg.Done()
			<-start
			for iter := 0; iter < 5; iter++ {
				switch w % 4 {
				case 0:
					dirA.handlePoolLockReq(Message{From: 1, To: 0, Tag: cvTagDirAPoolLockReqScalar, Body: reqA})
				case 1:
					dirA.handlePoolLockReq(Message{From: 1, To: 0, Tag: cvTagDirAPoolLockReqScalar, Body: reqB})
				case 2:
					dirA.handlePoolCertReq(Message{From: 1, To: 0, Tag: cvTagDirAPoolCertReqScalar, Body: certReq1})
				case 3:
					dirA.handleFreezeEcho(Message{From: 2, To: 0, Tag: cvTagDirAFreezeEchoScalar, Body: echoWire2})
				}
			}
		}()
	}
	close(start)
	wg.Wait()

	// After freeze is guaranteed set, any fresh proposer 3 PoolCertReq must be rejected.
	bmp3, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{0, 2, 3})
	pd3 := cvDirAPoolDigestScalar(ctxDigest, 3, bmp3)
	pl3, _ := makePoolLockAndCert(3, bmp3)
	certReq3, _ := cvDirAPoolCertReqCanonicalBytes(&cvDirAPoolCertReqScalar{
		ContextDigest: ctxDigest, ProposerID: 3, PoolDigest: pd3, PoolLock: pl3,
	})
	dirA.handlePoolCertReq(Message{From: 3, To: 0, Tag: cvTagDirAPoolCertReqScalar, Body: certReq3})

	dirA.mu.Lock()
	frozen := dirA.frozen
	signed1, has1 := dirA.poolLockSigned[1]
	_, has3 := dirA.poolCertSigned[3]
	dirA.mu.Unlock()

	if !frozen {
		t.Fatal("expected node 0 to be frozen")
	}
	pdB1 := cvDirAPoolDigestScalar(ctxDigest, 1, bmpB)
	if !has1 || (!bytes.Equal(signed1.PoolDigest, pd1) && !bytes.Equal(signed1.PoolDigest, pdB1)) {
		t.Fatalf("unexpected poolLockSigned state for equivocating proposer 1: has=%t", has1)
	}
	if has3 {
		t.Fatal("signed PoolCert for proposer 3 after frozen == true")
	}
}

func TestCVDirAByzantineEquivocatingProposerAndForgedControlMessages(t *testing.T) {
	cfg, rt, ctxDigest := cvDirATestRuntimeFixture(t, 4, 1, 2, "smoke")
	transport := newCVRouterTestTransport(append(append([]int(nil), cfg.OldCommittee...), cfg.NewCommittee...), 8192)
	t.Cleanup(func() { _ = transport.Close() })

	svcs := make([]*cvAPDBNetworkServiceScalar, 3)
	dirAs := make([]*cvDirAServiceScalar, 3)
	for i := 0; i < 3; i++ {
		svcs[i], dirAs[i] = newDirATestService(t, i, cfg, rt, transport)
	}

	// Nodes 0, 1, 2 lock and share valid all-ACK components (sufficient for AggCert quorum=3).
	locks := buildSignedTestCompLocks(t, []int{0, 1, 2, 3}, ctxDigest, cfg, rt, svcs, map[int]bool{
		0: true, 1: true, 2: true, 3: false,
	})
	for i := 0; i < 3; i++ {
		dirAs[i].ingestCompLocks(locks)
	}

	// Byzantine proposer 3 equivocates with conflicting bitmaps, plus forged control packets.
	bmp3a, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{0, 1, 3})
	bmp3b, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{0, 2, 3})
	req3a, _ := cvDirAPoolLockReqCanonicalBytes(&cvDirAPoolLockReqScalar{ContextDigest: ctxDigest, ProposerID: 3, Bitmap: bmp3a})
	req3b, _ := cvDirAPoolLockReqCanonicalBytes(&cvDirAPoolLockReqScalar{ContextDigest: ctxDigest, ProposerID: 3, Bitmap: bmp3b})
	dirAs[0].handleMessage(Message{From: 3, To: 0, Tag: cvTagDirAPoolLockReqScalar, Body: req3a})
	dirAs[1].handleMessage(Message{From: 3, To: 1, Tag: cvTagDirAPoolLockReqScalar, Body: req3a})
	dirAs[2].handleMessage(Message{From: 3, To: 2, Tag: cvTagDirAPoolLockReqScalar, Body: req3b})

	for i := 0; i < 3; i++ {
		// Forged PermCoinShare (valid wire wrapping garbage sig)
		badCoin, _ := cvDirAPermCoinShareMsgCanonicalBytes(&cvDirAPermCoinShareMsgScalar{
			ContextDigest: ctxDigest, Signature: bytes.Repeat([]byte{0x42}, 48),
		})
		dirAs[i].handleMessage(Message{From: 3, To: i, Tag: cvTagDirAPermCoinShareScalar, Body: badCoin})

		// Forged FreezeEcho (mutated PoolCert)
		badEcho, _ := cvDirAFreezeEchoCanonicalBytes(&cvDirAFreezeEchoScalar{
			ContextDigest: ctxDigest, ProposerID: 3, Bitmap: bmp3a,
			PoolLock: bytes.Repeat([]byte{0x11}, 48), PoolCert: bytes.Repeat([]byte{0x22}, 48),
		})
		dirAs[i].handleMessage(Message{From: 3, To: i, Tag: cvTagDirAFreezeEchoScalar, Body: badEcho})

		// Forged AggDone (mutated PayloadDigest & AggCert)
		pd3 := cvDirAPoolDigestScalar(ctxDigest, 3, bmp3a)
		selD := cvDirASelectedDealersDigestScalar([]int{0, 1})
		aggD := hashBytes([]byte("forged-agg"))
		payD := hashBytes([]byte("forged-pay"))
		sel, _ := cvDirASelectionDigestScalar(selD, aggD, payD)
		inst, _ := cvAggregateInstanceDigestScalar(ctxDigest, 3, pd3, sel)
		badDone, _ := cvDirAAgreementObjectCanonicalBytes(&cvDirAAgreementObjectScalar{
			Header: cvAggregateHeaderScalar{
				ContextDigest: ctxDigest, ProposerID: 3, PoolDigest: pd3, SelectionDigest: sel,
				AggregateDigest: aggD, PayloadDigest: payD, APDBInstance: inst, APDBRoot: hashBytes([]byte("r")),
			},
			SelectedDealersDigest: selD, PoolBitmap: bmp3a,
			PoolLock: bytes.Repeat([]byte{0x11}, 48), PoolCert: bytes.Repeat([]byte{0x22}, 48),
			AggCert: cvAPDBLockScalar{InstanceDigest: inst, Root: hashBytes([]byte("r")), Certificate: bytes.Repeat([]byte{0x33}, 48)},
		})
		dirAs[i].handleMessage(Message{From: 3, To: i, Tag: cvTagDirAAggDoneScalar, Body: badDone})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	objs := make([]*cvDirAAgreementObjectScalar, 3)
	errs := make([]error, 3)
	var wg sync.WaitGroup
	wg.Add(3)
	for i := 0; i < 3; i++ {
		i := i
		go func() {
			defer wg.Done()
			objs[i], errs[i] = dirAs[i].RunPreAgreement(ctx)
		}()
	}
	wg.Wait()

	for i := 0; i < 3; i++ {
		if errs[i] != nil {
			t.Fatalf("honest node %d RunPreAgreement failed under Byzantine equivocation/forgeries: %v", i, errs[i])
		}
		if err := cvDirAVerifyAgreementObjectScalar(
			objs[i], ctxDigest, cfg.OldCommittee, rt.params, rt.apdbSigner, rt.controlSigner,
		); err != nil {
			t.Fatalf("honest node %d accepted invalid AggDone: %v", i, err)
		}
		if !bytes.Equal(dirAs[i].permCoinSig, dirAs[0].permCoinSig) {
			t.Fatalf("honest node %d permCoinSig diverged", i)
		}
	}
}

func TestCVDirAConcurrentSelectPrefixSharedCompCacheAndCancelSafety(t *testing.T) {
	cfg, rt, ctxDigest := cvDirATestRuntimeFixture(t, 7, 2, 2, "smoke")
	transport := newCVRouterTestTransport(append(append([]int(nil), cfg.OldCommittee...), cfg.NewCommittee...), 4096)
	t.Cleanup(func() { _ = transport.Close() })

	svcs := make([]*cvAPDBNetworkServiceScalar, len(cfg.OldCommittee))
	dirAs := make([]*cvDirAServiceScalar, len(cfg.OldCommittee))
	for i := range cfg.OldCommittee {
		svcs[i], dirAs[i] = newDirATestService(t, i, cfg, rt, transport)
	}

	order := []int{3, 1, 0, 2, 4, 5, 6}
	rank := make(map[int]int, 7)
	for i, id := range order {
		rank[id] = i
	}
	dirAs[0].setPermutation(hashBytes([]byte("concurrent-coin")), order, rank)

	locks := buildSignedTestCompLocks(t, []int{3, 1, 0}, ctxDigest, cfg, rt, svcs, map[int]bool{
		3: false, 1: true, 0: true,
	})
	dirAs[0].ingestCompLocks(locks)

	bmp1, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{0, 1, 2, 3, 4})
	bmp2, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{0, 1, 3, 4, 5})

	type res struct {
		selected []int
		err      error
	}
	outCh := make(chan res, 6)
	var cancelFuncs []context.CancelFunc
	for i := 0; i < 6; i++ {
		i := i
		bmp := bmp1
		if i%2 == 1 {
			bmp = bmp2
		}
		cCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		if i < 2 {
			cancelFuncs = append(cancelFuncs, cancel)
		} else {
			defer cancel()
		}
		go func() {
			_, sel, err := dirAs[0].SelectPrefix(cCtx, bmp)
			outCh <- res{selected: sel, err: err}
		}()
	}
	time.Sleep(5 * time.Millisecond)
	for _, cancel := range cancelFuncs {
		cancel()
	}

	validCount := 0
	for i := 0; i < 6; i++ {
		r := <-outCh
		if r.err == nil {
			validCount++
			if !equalInts(r.selected, []int{1, 0}) {
				t.Fatalf("concurrent SelectPrefix got %v, want [1 0]", r.selected)
			}
		}
	}
	if validCount != 4 {
		t.Fatalf("expected 4 completed SelectPrefix callers after 2 canceled, got %d", validCount)
	}

	dirAs[0].mu.Lock()
	inFlightLen := len(dirAs[0].compInFlight)
	entry3 := dirAs[0].compCache[cvDirACompCacheKey(3, locks[0].Lock.Root)]
	entry1 := dirAs[0].compCache[cvDirACompCacheKey(1, locks[1].Lock.Root)]
	entry0 := dirAs[0].compCache[cvDirACompCacheKey(0, locks[2].Lock.Root)]
	dirAs[0].mu.Unlock()

	if inFlightLen != 0 {
		t.Fatalf("compInFlight leaked %d entries", inFlightLen)
	}
	if entry3 == nil || entry3.valid || entry1 == nil || !entry1.valid || entry0 == nil || !entry0.valid {
		t.Fatal("CompCache state unexpected after concurrent canceled/completed SelectPrefix")
	}
}

func TestCVDirATwoInvalidComponentsStage1AndStage2SkippedInSamePrefix(t *testing.T) {
	cfg, rt, ctxDigest := cvDirATestRuntimeFixture(t, 7, 2, 3, "smoke")
	transport := newCVRouterTestTransport(append(append([]int(nil), cfg.OldCommittee...), cfg.NewCommittee...), 4096)
	t.Cleanup(func() { _ = transport.Close() })

	svcs := make([]*cvAPDBNetworkServiceScalar, len(cfg.OldCommittee))
	dirAs := make([]*cvDirAServiceScalar, len(cfg.OldCommittee))
	for i := range cfg.OldCommittee {
		svcs[i], dirAs[i] = newDirATestService(t, i, cfg, rt, transport)
	}

	// Rank order starts with Byzantine 5 (Stage-1 APDB garbage), Byzantine 6 (Stage-2 mutated Bulletproof),
	// followed by honest 0 (mixed fallback=2), 1 (all-ACK), 2 (all-ACK).
	order := []int{5, 6, 0, 1, 2, 3, 4}
	rank := make(map[int]int, 7)
	for i, id := range order {
		rank[id] = i
	}
	dirAs[0].setPermutation(hashBytes([]byte("two-bad-coin")), order, rank)

	var locks []cvDirACompLockScalar
	for _, id := range []int{5, 6, 0, 1, 2} {
		var wire []byte
		switch id {
		case 5:
			wire = []byte("byzantine-stage1-garbage-apdb-codeword")
		case 6:
			leaf, _ := buildMixedACKFallbackTestLeaf(t, 6, rt.context, rt.receivers, rt.validators, 2)
			badLeaf := *leaf
			badLeaf.Fallback = cvCloneFallbackEvidenceScalar(leaf.Fallback)
			one := fr.One()
			badLeaf.Fallback.Range.proof.tHat.Add(&badLeaf.Fallback.Range.proof.tHat, &one)
			unsigned, err := cvLeafScalarUnsignedCanonicalBytesAfterValidation(&badLeaf, rt.receivers)
			if err != nil {
				t.Fatal(err)
			}
			stmt := hashBytes([]byte(cvDealerSignatureDomainScalar), unsigned)
			badLeaf.DealerSignature, err = cvSignValidatorScalar(rt.validators.localSecrets[6], cvDealerSignatureDomainScalar, stmt)
			if err != nil {
				t.Fatal(err)
			}
			wire, err = cvLeafScalarCanonicalBytesAfterValidation(&badLeaf, rt.receivers, rt.validators)
			if err != nil {
				t.Fatal(err)
			}
		case 0:
			_, wire = buildMixedACKFallbackTestLeaf(t, 0, rt.context, rt.receivers, rt.validators, 2)
		default:
			_, wire = buildMixedACKFallbackTestLeaf(t, id, rt.context, rt.receivers, rt.validators, 0)
		}
		inst, _ := cvComponentInstanceDigestScalar(ctxDigest, id)
		encoded, err := cvAPDBEncodeSizedScalar(inst, wire, svcs[0].cfg.DataShards, svcs[0].cfg.TotalShards, svcs[0].cfg.ShardBytes, svcs[0].cfg.MaximumPayload)
		if err != nil {
			t.Fatal(err)
		}
		sh := make(map[int][]byte, 5)
		for m := 0; m < 5; m++ {
			sh[m], err = svcs[m].holderStore.StoreAndSignOnce(cfg.SID, uint64(cfg.Epoch), m, cfg.OldCommittee, &encoded.stores[m],
				svcs[m].cfg.TotalShards, svcs[m].cfg.ShardBytes, rt.apdbSigner)
			if err != nil {
				t.Fatal(err)
			}
		}
		stmt, _ := cvAPDBStoredStatementScalar(inst, encoded.root)
		cert, err := rt.apdbSigner.Recover(cvAPDBStoredDomain, stmt, sh)
		if err != nil {
			t.Fatal(err)
		}
		locks = append(locks, cvDirACompLockScalar{
			ContextDigest: ctxDigest, DealerID: id,
			Lock: cvAPDBLockScalar{InstanceDigest: inst, Root: encoded.root, Certificate: cert},
		})
	}
	dirAs[0].ingestCompLocks(locks)

	bmp, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{5, 6, 0, 1, 2})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	leaves, selected, err := dirAs[0].SelectPrefix(ctx, bmp)
	if err != nil {
		t.Fatalf("SelectPrefix failed: %v", err)
	}
	if len(leaves) != 3 || !equalInts(selected, []int{0, 1, 2}) {
		t.Fatalf("SelectPrefix got %v, want [0 1 2] (skipping Stage-1 dealer 5 and Stage-2 dealer 6)", selected)
	}

	dirAs[0].mu.Lock()
	e5 := dirAs[0].compCache[cvDirACompCacheKey(5, locks[0].Lock.Root)]
	e6 := dirAs[0].compCache[cvDirACompCacheKey(6, locks[1].Lock.Root)]
	dirAs[0].mu.Unlock()
	if e5 == nil || e5.valid || e6 == nil || e6.valid {
		t.Fatal("invalid Byzantine dealers 5 and 6 were not cached valid=false")
	}
}

func TestRunCVEpochDirectionAScalarFourNodeBackToBackEpochs(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping back-to-back Direction A epochs in short mode")
	}
	t.Setenv("RLADKR_NODE_ADDRS", "")
	t.Setenv("RLADKR_MVBA_NODE_ADDRS", "")
	t.Setenv("RLADKR_LOCAL_NODE_IDS", "")
	t.Setenv("RLADKR_MVBA_PEER_WAIT_TARGET", "all")
	t.Setenv("RLADKR_MVBA_PEER_WAIT_MS", "30000")

	runOneEpoch := func(epoch int) *EpochResult {
		root := t.TempDir()
		publicDir := filepath.Join(root, "public")
		secretDir := filepath.Join(root, "secret")
		base := Config{
			SID: "dir-a-b2b", Epoch: epoch,
			OldCommittee: []int{0, 1, 2, 3}, NewCommittee: []int{4, 5, 6, 7},
			FOld: 1, FNew: 1, OldFaults: 1, NewFaults: 1,
			CVProtocolMode: CVProtocolModeDirectionA, CVSamplingFailureTarget: "smoke",
			APVSSMode: APVSSModeACKFallback, APVSSFallbackProfile: apvssFallbackFeldmanBatchProfile,
			AgreementTransport: "tcp-distributed", AgreementBindHost: "127.0.0.1",
			AgreementBasePort: cvAvailableEpochScalarBasePort(t),
			CVPublicKeyDir:    publicDir, CVLocalSecretDir: secretDir,
			WaitSPBCTimeout: 30 * time.Second, RouteSendTimeout: time.Second,
		}
		if err := GenerateCVScalarKeyMaterial(publicDir, secretDir, base); err != nil {
			t.Fatal(err)
		}
		allNodes := append(append([]int(nil), base.OldCommittee...), base.NewCommittee...)
		transport := newCVRouterTestTransport(allNodes, 65536)
		defer transport.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		type out struct {
			id  int
			res *EpochResult
			err error
		}
		ch := make(chan out, 4)
		for i, oldID := range base.OldCommittee {
			c := base
			c.LocalNodeIDs = []int{oldID}
			c.CVLocalReceiverIDs = []int{base.NewCommittee[i]}
			c.ArtifactCacheDir = filepath.Join(root, fmt.Sprintf("node-%d", oldID))
			c.protocolTransport = transport
			go func() {
				r, err := RunEpoch(ctx, c)
				ch <- out{id: oldID, res: r, err: err}
			}()
		}
		got := make([]*EpochResult, 4)
		for range base.OldCommittee {
			item := <-ch
			if item.err != nil {
				t.Fatalf("epoch %d node %d failed: %v", epoch, item.id, item.err)
			}
			got[item.id] = item.res
		}
		for i := 1; i < 4; i++ {
			if !bytes.Equal(got[i].AggRLODigest, got[0].AggRLODigest) ||
				!bytes.Equal(got[i].NewPublicKey, got[0].NewPublicKey) {
				t.Fatalf("epoch %d node %d disagreed", epoch, i)
			}
		}
		return got[0]
	}

	res1 := runOneEpoch(1)
	res2 := runOneEpoch(2)
	if !res1.RecoverAggSuccess || !res2.RecoverAggSuccess {
		t.Fatal("back-to-back Direction A epoch did not succeed")
	}
	if bytes.Equal(res1.AggRLODigest, res2.AggRLODigest) || bytes.Equal(res1.NewPublicKey, res2.NewPublicKey) {
		t.Fatal("back-to-back epochs produced identical outputs")
	}
}
