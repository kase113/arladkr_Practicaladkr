package core

import (
	"bytes"
	"container/heap"
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestCVDirAKappaSolverExactProfiles(t *testing.T) {
	cases := []struct {
		n      int
		target string
		wantK  int
	}{
		{4, "smoke", 2},
		{7, "smoke", 3},
		{64, "1e-8", 20},
		{64, "1e-10", 21},
		{64, "high-assurance", 22},
		{128, "1e-8", 26},
		{128, "1e-10", 29},
		{128, "high-assurance", 43},
		{256, "1e-8", 30},
		{256, "1e-10", 35},
		{256, "high-assurance", 63},
		{512, "1e-8", 33},
		{512, "1e-10", 39},
		{512, "high-assurance", 76},
		{1024, "1e-8", 36},
		{1024, "1e-10", 42},
		{1024, "high-assurance", 85},
	}
	for _, tc := range cases {
		f := (tc.n - 1) / 3
		rep, err := ResolveCVDirAKappa(tc.n, f, tc.target, 0)
		if err != nil {
			t.Fatalf("n=%d target=%s err=%v", tc.n, tc.target, err)
		}
		if rep.Kappa != tc.wantK {
			t.Fatalf("n=%d f=%d target=%s kappa=%d want=%d", tc.n, f, tc.target, rep.Kappa, tc.wantK)
		}
		if tc.target != "smoke" {
			_, _, budget, bErr := cvResolveFailureBudgetScalar(tc.target)
			if bErr != nil {
				t.Fatal(bErr)
			}
			if rep.EpochFailureBound.Cmp(budget) > 0 {
				t.Fatalf("n=%d target=%s bound=%v > budget=%v", tc.n, tc.target, rep.EpochFailureBound, budget)
			}
			if rep.Kappa > 1 {
				prev := cvDirAHypergeometricFailure(tc.n, tc.n-f, f, rep.Kappa-1)
				if prev.Cmp(budget) <= 0 {
					t.Fatalf("n=%d target=%s non-optimal kappa=%d (k-1=%d bound=%v <= budget=%v)",
						tc.n, tc.target, rep.Kappa, rep.Kappa-1, prev, budget)
				}
			}
		}
	}
}

func cvDirATestRuntimeFixture(t *testing.T, n, f, kappa int, target string) (Config, *cvEpochRuntimeScalar, []byte) {
	t.Helper()
	root := t.TempDir()
	pubDir := filepath.Join(root, "pub")
	secDir := filepath.Join(root, "sec")
	oldC := make([]int, n)
	newC := make([]int, n)
	for i := 0; i < n; i++ {
		oldC[i] = i
		newC[i] = n + i
	}
	cfg := NormalizeConfig(Config{
		SID: fmt.Sprintf("dira-fix-n%d", n), Epoch: 1,
		OldCommittee: oldC, NewCommittee: newC,
		FOld: f, FNew: f, OldFaults: f, NewFaults: f,
		CVSamplingFailureTarget: target, Kappa: kappa,
		CVProtocolMode:   CVProtocolModeDirectionA,
		CVPublicKeyDir:   pubDir,
		CVLocalSecretDir: secDir,
		ArtifactCacheDir: filepath.Join(root, "art"),
		LocalNodeIDs:     []int{0}, CVLocalReceiverIDs: []int{n},
	})
	if err := GenerateCVScalarKeyMaterial(pubDir, secDir, cfg); err != nil {
		t.Fatal(err)
	}
	// Load all members by loading node 0 then injecting all member shares via bundle helper.
	params, _, err := cvDeriveDirAParams(cfg)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := cvLoadOldCommitteeKeyBundleScalar(pubDir, secDir, cfg.SID, uint64(cfg.Epoch), oldC, oldC, params)
	if err != nil {
		t.Fatal(err)
	}
	apdbSigner, err := newTBLSThresholdSignerFromScalarMaterial(bundle.apdb)
	if err != nil {
		t.Fatal(err)
	}
	controlSigner, err := newTBLSThresholdSignerFromScalarMaterial(bundle.control)
	if err != nil {
		t.Fatal(err)
	}
	coinSigner, err := newTBLSThresholdSignerFromScalarMaterial(bundle.coin)
	if err != nil {
		t.Fatal(err)
	}
	receivers, err := cvLoadReceiverRegistryScalar(pubDir, secDir, cfg.SID, uint64(cfg.Epoch), newC, newC)
	if err != nil {
		t.Fatal(err)
	}
	validators, err := cvLoadValidatorRegistryScalar(pubDir, secDir, cfg.SID, uint64(cfg.Epoch), oldC, oldC)
	if err != nil {
		t.Fatal(err)
	}
	leafCtx := &cvLeafContextScalar{
		SID: cfg.SID, Epoch: uint64(cfg.Epoch), OldRoster: oldC, NewRoster: newC,
		ReceiverRegistryDigest: append([]byte(nil), receivers.registryDigest...),
		SharingDegree:          params.newShareDegree,
		Profile:                cvChunkProfile{chunkBits: 8, maxComponents: params.componentCount},
	}
	ctxDigest, err := cvLeafContextDigestScalar(leafCtx)
	if err != nil {
		t.Fatal(err)
	}
	rt := &cvEpochRuntimeScalar{
		params: params, context: leafCtx, receivers: receivers, validators: validators,
		apdbSigner: apdbSigner, controlSigner: controlSigner, coinSigner: coinSigner,
	}
	return cfg, rt, ctxDigest
}

func TestCVDirATypesCodecsAndExternalValidityQ(t *testing.T) {
	cfg, rt, ctxDigest := cvDirATestRuntimeFixture(t, 7, 2, 2, "smoke")

	// [C4] Verify coinSigner has threshold f+1=3 while PermCoin rejects coinSigner and requires controlSigner (n-f=5).
	if rt.coinSigner.Threshold() != 3 || rt.controlSigner.Threshold() != 5 {
		t.Fatalf("thresholds coin=%d control=%d want 3,5", rt.coinSigner.Threshold(), rt.controlSigner.Threshold())
	}
	if _, err := cvDirASignPermCoinShareScalar(ctxDigest, 0, rt.coinSigner, rt.params); err == nil {
		t.Fatal("PermCoin accepted low-threshold coinSigner ([C4] regression)")
	}
	coinShares := make(map[int][]byte, 5)
	for m := 0; m < 5; m++ {
		s, err := cvDirASignPermCoinShareScalar(ctxDigest, m, rt.controlSigner, rt.params)
		if err != nil {
			t.Fatal(err)
		}
		coinShares[m] = s
	}
	coinSig, err := cvDirARecoverPermCoinScalar(ctxDigest, coinShares, rt.controlSigner, rt.params)
	if err != nil {
		t.Fatal(err)
	}
	order, rank, err := cvDirAPermutationFromCoinScalar(cfg.OldCommittee, coinSig)
	if err != nil || len(order) != 7 || len(rank) != 7 {
		t.Fatalf("perm output invalid: len=%d err=%v", len(order), err)
	}

	// Build a valid agreement object and test 5-line ExternalValidityQ(A) rejections.
	dealers := []int{0, 1, 2, 3, 4}
	bmp, err := cvDirAEncodePoolBitmap(cfg.OldCommittee, dealers)
	if err != nil {
		t.Fatal(err)
	}
	proposer := 0
	pd := cvDirAPoolDigestScalar(ctxDigest, proposer, bmp)
	lockStmt := cvDirAPoolLockStatementScalar(ctxDigest, proposer, pd)
	lockShares := make(map[int][]byte, 5)
	for m := 0; m < 5; m++ {
		lockShares[m], _ = rt.controlSigner.SignShare(m, cvDirAPoolLockDomain, lockStmt)
	}
	poolLock, err := rt.controlSigner.Recover(cvDirAPoolLockDomain, lockStmt, lockShares)
	if err != nil {
		t.Fatal(err)
	}
	certStmt := cvDirAPoolCertStatementScalar(ctxDigest, proposer, pd, poolLock)
	certShares := make(map[int][]byte, 5)
	for m := 0; m < 5; m++ {
		certShares[m], _ = rt.controlSigner.SignShare(m, cvDirAPoolCertDomain, certStmt)
	}
	poolCert, err := rt.controlSigner.Recover(cvDirAPoolCertDomain, certStmt, certShares)
	if err != nil {
		t.Fatal(err)
	}

	selDealersDigest := cvDirASelectedDealersDigestScalar([]int{order[0], order[1]})
	aggDigest := hashBytes([]byte("test-agg-digest"))
	payDigest := hashBytes([]byte("test-payload-digest"))
	selDigest, err := cvDirASelectionDigestScalar(selDealersDigest, aggDigest, payDigest)
	if err != nil {
		t.Fatal(err)
	}
	aggInstance, err := cvAggregateInstanceDigestScalar(ctxDigest, proposer, pd, selDigest)
	if err != nil {
		t.Fatal(err)
	}
	aggRoot := hashBytes([]byte("test-agg-root"))
	aggStmt, _ := cvAPDBStoredStatementScalar(aggInstance, aggRoot)
	aggShares := make(map[int][]byte, 5)
	for m := 0; m < 5; m++ {
		aggShares[m], _ = rt.apdbSigner.SignShare(m, cvAPDBStoredDomain, aggStmt)
	}
	aggCertBytes, err := rt.apdbSigner.Recover(cvAPDBStoredDomain, aggStmt, aggShares)
	if err != nil {
		t.Fatal(err)
	}
	obj := &cvDirAAgreementObjectScalar{
		Header: cvAggregateHeaderScalar{
			ContextDigest: ctxDigest, ProposerID: proposer, PoolDigest: pd, SelectionDigest: selDigest,
			AggregateDigest: aggDigest, PayloadDigest: payDigest, APDBInstance: aggInstance, APDBRoot: aggRoot,
		},
		SelectedDealersDigest: selDealersDigest,
		PoolBitmap:            bmp, PoolLock: poolLock, PoolCert: poolCert,
		AggCert: cvAPDBLockScalar{InstanceDigest: aggInstance, Root: aggRoot, Certificate: aggCertBytes},
	}
	wire, err := cvDirAAgreementObjectCanonicalBytes(obj)
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) >= 1024 {
		t.Fatalf("compact Direction A agreement object too large: %d B", len(wire))
	}
	t.Logf("dir_a_agreement_object_n7 bytes=%d", len(wire))
	if err := cvDirAVerifyAgreementObjectScalar(obj, ctxDigest, cfg.OldCommittee, rt.params, rt.apdbSigner, rt.controlSigner); err != nil {
		t.Fatalf("valid ExternalValidityQ rejected: %v", err)
	}

	// Mutate PoolDigest -> must reject
	badPD := *obj
	badPD.Header.PoolDigest = append([]byte(nil), obj.Header.PoolDigest...)
	badPD.Header.PoolDigest[0] ^= 1
	if err := cvDirAVerifyAgreementObjectScalar(&badPD, ctxDigest, cfg.OldCommittee, rt.params, rt.apdbSigner, rt.controlSigner); err == nil {
		t.Fatal("accepted mutated PoolDigest")
	}
	// Mutate PoolCert -> must reject
	badCert := *obj
	badCert.PoolCert = append([]byte(nil), obj.PoolCert...)
	badCert.PoolCert[0] ^= 1
	if err := cvDirAVerifyAgreementObjectScalar(&badCert, ctxDigest, cfg.OldCommittee, rt.params, rt.apdbSigner, rt.controlSigner); err == nil {
		t.Fatal("accepted mutated PoolCert")
	}
	// Mutate APDBInstance binding -> must reject
	badInst := *obj
	badInst.Header.APDBInstance = append([]byte(nil), obj.Header.APDBInstance...)
	badInst.Header.APDBInstance[0] ^= 1
	if err := cvDirAVerifyAgreementObjectScalar(&badInst, ctxDigest, cfg.OldCommittee, rt.params, rt.apdbSigner, rt.controlSigner); err == nil {
		t.Fatal("accepted unverified APDBInstance mismatch")
	}
	// Mutate AggregateDigest keeping AggCert unchanged -> must reject via SelectionDigest binding
	badAgg := *obj
	badAgg.Header.AggregateDigest = append([]byte(nil), obj.Header.AggregateDigest...)
	badAgg.Header.AggregateDigest[0] ^= 1
	if err := cvDirAVerifyAgreementObjectScalar(&badAgg, ctxDigest, cfg.OldCommittee, rt.params, rt.apdbSigner, rt.controlSigner); err == nil {
		t.Fatal("accepted mutated AggregateDigest")
	}
	// Mutate PayloadDigest keeping AggCert unchanged -> must reject via SelectionDigest binding
	badPay := *obj
	badPay.Header.PayloadDigest = append([]byte(nil), obj.Header.PayloadDigest...)
	badPay.Header.PayloadDigest[0] ^= 1
	if err := cvDirAVerifyAgreementObjectScalar(&badPay, ctxDigest, cfg.OldCommittee, rt.params, rt.apdbSigner, rt.controlSigner); err == nil {
		t.Fatal("accepted mutated PayloadDigest")
	}
}

func newDirATestService(t *testing.T, node int, cfg Config, rt *cvEpochRuntimeScalar, transport *cvRouterTestTransport) (*cvAPDBNetworkServiceScalar, *cvDirAServiceScalar) {
	t.Helper()
	auth, err := newCVNetworkAuthenticatorScalar(rt.validators, rt.receivers)
	if err != nil {
		t.Fatal(err)
	}
	router, err := newCVSAPVSSRouterWithReceivers(
		context.Background(), transport, cfg.SID, cfg.Epoch, cfg.OldCommittee, cfg.NewCommittee,
		[]int{node}, 1024, auth,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = router.Close() })
	holderStore, err := newCVAPDBHolderStoreScalar(filepath.Join(t.TempDir(), fmt.Sprintf("h-%d", node)))
	if err != nil {
		t.Fatal(err)
	}
	ctxDigest, _ := cvLeafContextDigestScalar(rt.context)
	shardBytes, _ := cvEpochShardBytesUpperBoundScalar(rt.context, rt.params, rt.receivers, rt.validators, rt.params.recoveryThreshold)
	svcCfg := cvAPDBNetworkServiceConfigScalar{
		SID: cfg.SID, Epoch: uint64(cfg.Epoch), OldRoster: cfg.OldCommittee, NewRoster: cfg.NewCommittee,
		LocalNode: node, ExpectedContext: ctxDigest, TotalShards: len(cfg.OldCommittee),
		DataShards: rt.params.recoveryThreshold, ShardBytes: shardBytes, MaximumPayload: cvMaxLeafWireBytes,
		Params: rt.params, LeafContext: rt.context, Receivers: rt.receivers, Validators: rt.validators,
	}
	svc, err := newCVAPDBNetworkServiceScalar(context.Background(), svcCfg, transport, router, auth,
		holderStore, rt.apdbSigner, rt.controlSigner, rt.coinSigner)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	dirA := newCVDirAServiceScalar(context.Background(), svc)
	svc.setDirAHandlerScalar(dirA.handleMessage)
	t.Cleanup(dirA.Close)
	return svc, dirA
}

func TestCVDirAFreezeAtomicityAndNoPostFreezePoolCert(t *testing.T) {
	cfg, rt, ctxDigest := cvDirATestRuntimeFixture(t, 4, 1, 2, "smoke")
	transport := newCVRouterTestTransport(append(append([]int(nil), cfg.OldCommittee...), cfg.NewCommittee...), 4096)
	t.Cleanup(func() { _ = transport.Close() })

	_, dirA := newDirATestService(t, 0, cfg, rt, transport)

	// Populate all 4 component locks so node 0 is ready to sign PoolLock.
	var locks []cvDirACompLockScalar
	for _, id := range cfg.OldCommittee {
		inst, _ := cvComponentInstanceDigestScalar(ctxDigest, id)
		root := hashBytes([]byte("root"), []byte{byte(id)})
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

	// Proposer 1 sends two equivocating PoolLock requests (bitmap A vs bitmap B) -> must only sign A.
	bmpA, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{0, 1, 2})
	bmpB, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{1, 2, 3})
	reqA, _ := cvDirAPoolLockReqCanonicalBytes(&cvDirAPoolLockReqScalar{ContextDigest: ctxDigest, ProposerID: 1, Bitmap: bmpA})
	reqB, _ := cvDirAPoolLockReqCanonicalBytes(&cvDirAPoolLockReqScalar{ContextDigest: ctxDigest, ProposerID: 1, Bitmap: bmpB})
	dirA.handlePoolLockReq(Message{From: 1, To: 0, Tag: cvTagDirAPoolLockReqScalar, Body: reqA})
	dirA.handlePoolLockReq(Message{From: 1, To: 0, Tag: cvTagDirAPoolLockReqScalar, Body: reqB})

	pdA := cvDirAPoolDigestScalar(ctxDigest, 1, bmpA)
	dirA.mu.Lock()
	signedA, ok := dirA.poolLockSigned[1]
	dirA.mu.Unlock()
	if !ok || !bytes.Equal(signedA.PoolDigest, pdA) {
		t.Fatal("node 0 did not record first PoolLock share for proposer 1")
	}

	// Now freeze node 0 via FREEZE_ECHO from proposer 2.
	pd2 := cvDirAPoolDigestScalar(ctxDigest, 2, bmpB)
	ls2 := cvDirAPoolLockStatementScalar(ctxDigest, 2, pd2)
	shL2 := make(map[int][]byte, 3)
	for m := 0; m < 3; m++ {
		shL2[m], _ = rt.controlSigner.SignShare(m, cvDirAPoolLockDomain, ls2)
	}
	pl2, _ := rt.controlSigner.Recover(cvDirAPoolLockDomain, ls2, shL2)
	cs2 := cvDirAPoolCertStatementScalar(ctxDigest, 2, pd2, pl2)
	shC2 := make(map[int][]byte, 3)
	for m := 0; m < 3; m++ {
		shC2[m], _ = rt.controlSigner.SignShare(m, cvDirAPoolCertDomain, cs2)
	}
	pc2, _ := rt.controlSigner.Recover(cvDirAPoolCertDomain, cs2, shC2)
	echoWire, _ := cvDirAFreezeEchoCanonicalBytes(&cvDirAFreezeEchoScalar{
		ContextDigest: ctxDigest, ProposerID: 2, Bitmap: bmpB, PoolLock: pl2, PoolCert: pc2,
	})
	dirA.handleFreezeEcho(Message{From: 2, To: 0, Tag: cvTagDirAFreezeEchoScalar, Body: echoWire})

	// Proposer 1 now asks node 0 for a PoolCert share -> must be rejected because frozen == true!
	ls1 := cvDirAPoolLockStatementScalar(ctxDigest, 1, pdA)
	shL1 := make(map[int][]byte, 3)
	for m := 0; m < 3; m++ {
		shL1[m], _ = rt.controlSigner.SignShare(m, cvDirAPoolLockDomain, ls1)
	}
	pl1, _ := rt.controlSigner.Recover(cvDirAPoolLockDomain, ls1, shL1)
	certReq1, _ := cvDirAPoolCertReqCanonicalBytes(&cvDirAPoolCertReqScalar{
		ContextDigest: ctxDigest, ProposerID: 1, PoolDigest: pdA, PoolLock: pl1,
	})
	dirA.handlePoolCertReq(Message{From: 1, To: 0, Tag: cvTagDirAPoolCertReqScalar, Body: certReq1})

	dirA.mu.Lock()
	_, postFreezeSigned := dirA.poolCertSigned[1]
	frozen := dirA.frozen
	dirA.mu.Unlock()
	if !frozen || postFreezeSigned {
		t.Fatalf("post-freeze PoolCert violated: frozen=%t postFreezeSigned=%t", frozen, postFreezeSigned)
	}
}

func TestCVDirAPullLocksBroadcastRecoversMissingLock(t *testing.T) {
	cfg, rt, ctxDigest := cvDirATestRuntimeFixture(t, 4, 1, 2, "smoke")
	transport := newCVRouterTestTransport(append(append([]int(nil), cfg.OldCommittee...), cfg.NewCommittee...), 4096)
	t.Cleanup(func() { _ = transport.Close() })

	_, dirA0 := newDirATestService(t, 0, cfg, rt, transport)
	_, dirA2 := newDirATestService(t, 2, cfg, rt, transport)

	// Give lock for dealer 3 to node 2 (not to node 0); ask node 0 to lock pool {0,1,3}.
	var lock3 cvDirACompLockScalar
	for _, id := range []int{0, 1, 3} {
		inst, _ := cvComponentInstanceDigestScalar(ctxDigest, id)
		root := hashBytes([]byte("pull-root"), []byte{byte(id)})
		stmt, _ := cvAPDBStoredStatementScalar(inst, root)
		sh := make(map[int][]byte, 3)
		for m := 0; m < 3; m++ {
			sh[m], _ = rt.apdbSigner.SignShare(m, cvAPDBStoredDomain, stmt)
		}
		cert, _ := rt.apdbSigner.Recover(cvAPDBStoredDomain, stmt, sh)
		cl := cvDirACompLockScalar{
			ContextDigest: ctxDigest, DealerID: id,
			Lock: cvAPDBLockScalar{InstanceDigest: inst, Root: root, Certificate: cert},
		}
		if id == 3 {
			lock3 = cl
		} else {
			dirA0.ingestCompLocks([]cvDirACompLockScalar{cl})
		}
	}
	dirA2.ingestCompLocks([]cvDirACompLockScalar{lock3})

	bmp, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{0, 1, 3})
	reqWire, _ := cvDirAPoolLockReqCanonicalBytes(&cvDirAPoolLockReqScalar{
		ContextDigest: ctxDigest, ProposerID: 1, Bitmap: bmp,
	})
	dirA0.handlePoolLockReq(Message{From: 1, To: 0, Tag: cvTagDirAPoolLockReqScalar, Body: reqWire})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		dirA0.mu.Lock()
		_, hasLock3 := dirA0.compLocks[3]
		_, hasSigned := dirA0.poolLockSigned[1]
		dirA0.mu.Unlock()
		if hasLock3 && hasSigned {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("broadcast PULL_LOCKS/PUSH_LOCKS did not recover missing lock 3 or sign pending PoolLock")
}

func TestCVDirAInvalidAPDBAndLeafSkippedDeterministically(t *testing.T) {
	cfg, rt, ctxDigest := cvDirATestRuntimeFixture(t, 7, 2, 2, "smoke")
	transport := newCVRouterTestTransport(append(append([]int(nil), cfg.OldCommittee...), cfg.NewCommittee...), 4096)
	t.Cleanup(func() { _ = transport.Close() })

	svcs := make([]*cvAPDBNetworkServiceScalar, len(cfg.OldCommittee))
	dirAs := make([]*cvDirAServiceScalar, len(cfg.OldCommittee))
	for i := range cfg.OldCommittee {
		svcs[i], dirAs[i] = newDirATestService(t, i, cfg, rt, transport)
	}

	// Permutation order: [3, 1, 0, 2, 4, 5, 6]. Bitmap picks {3, 1, 0, 2, 4}.
	// Plant garbage payload for dealer 3 (APDB root matches garbage, not valid leaf!)
	// and valid leaves for dealers 1 and 0.
	order := []int{3, 1, 0, 2, 4, 5, 6}
	rank := make(map[int]int, 7)
	for i, id := range order {
		rank[id] = i
	}
	dirAs[0].setPermutation(hashBytes([]byte("coin")), order, rank)

	var locks []cvDirACompLockScalar
	for _, id := range []int{3, 1, 0} {
		inst, _ := cvComponentInstanceDigestScalar(ctxDigest, id)
		var payload []byte
		if id == 3 {
			payload = []byte("malicious-non-leaf-garbage-payload")
		} else {
			leaf, err := cvBuildReferenceAllACKLeafScalar(id, rt.context, rt.receivers, rt.validators)
			if err != nil {
				t.Fatal(err)
			}
			payload, err = cvLeafScalarCanonicalBytesAfterValidation(leaf, rt.receivers, rt.validators)
			if err != nil {
				t.Fatal(err)
			}
		}
		encoded, err := cvAPDBEncodeSizedScalar(inst, payload, svcs[0].cfg.DataShards, svcs[0].cfg.TotalShards, svcs[0].cfg.ShardBytes, svcs[0].cfg.MaximumPayload)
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

	bmp, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{0, 1, 2, 3, 4})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	leaves, selected, err := dirAs[0].SelectPrefix(ctx, bmp)
	if err != nil {
		t.Fatalf("SelectPrefix failed: %v", err)
	}
	if len(leaves) != 2 || !equalInts(selected, []int{1, 0}) {
		t.Fatalf("SelectPrefix got %v, want [1 0] (skipping invalid dealer 3)", selected)
	}
	// Verify dealer 3 was cached as invalid in CompCache.
	dirAs[0].mu.Lock()
	entry3 := dirAs[0].compCache[cvDirACompCacheKey(3, locks[0].Lock.Root)]
	dirAs[0].mu.Unlock()
	if entry3 == nil || entry3.valid {
		t.Fatal("invalid dealer 3 was not cached as valid=false in CompCache")
	}
}

func TestCVDirAAggPriorityQueueAndAggDoneShortCircuit(t *testing.T) {
	cfg, rt, ctxDigest := cvDirATestRuntimeFixture(t, 4, 1, 2, "smoke")
	transport := newCVRouterTestTransport(append(append([]int(nil), cfg.OldCommittee...), cfg.NewCommittee...), 4096)
	t.Cleanup(func() { _ = transport.Close() })

	_, dirA := newDirATestService(t, 0, cfg, rt, transport)
	order := []int{2, 0, 1, 3}
	rank := map[int]int{2: 0, 0: 1, 1: 2, 3: 3}

	// Verify ascending permRank min-heap pops proposer 2 before proposer 1 before proposer 3.
	h := cvDirAAggHeap{
		&cvDirAAggQueueItem{req: cvDirAAggReqScalar{ProposerID: 3}, rank: rank[3]},
		&cvDirAAggQueueItem{req: cvDirAAggReqScalar{ProposerID: 1}, rank: rank[1]},
		&cvDirAAggQueueItem{req: cvDirAAggReqScalar{ProposerID: 2}, rank: rank[2]},
	}
	heap.Init(&h)
	var popped []int
	for h.Len() > 0 {
		popped = append(popped, heap.Pop(&h).(*cvDirAAggQueueItem).req.ProposerID)
	}
	if !equalInts(popped, []int{2, 1, 3}) {
		t.Fatalf("agg heap popped %v want [2 1 3]", popped)
	}

	// Verify setAggDone clears queued items and immediately replies AGG_DONE without materializing.
	dirA.setPermutation(hashBytes([]byte("c")), order, rank)
	bmp, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{0, 1, 2})
	pd := cvDirAPoolDigestScalar(ctxDigest, 1, bmp)
	dummyObj := &cvDirAAgreementObjectScalar{
		Header: cvAggregateHeaderScalar{
			ContextDigest: ctxDigest, ProposerID: 1, PoolDigest: pd,
			SelectionDigest: hashBytes([]byte("s")),
			AggregateDigest: hashBytes([]byte("a")), PayloadDigest: hashBytes([]byte("p")),
			APDBInstance: hashBytes([]byte("i")), APDBRoot: hashBytes([]byte("r")),
		},
		SelectedDealersDigest: hashBytes([]byte("sel")),
		PoolBitmap:            bmp, PoolLock: []byte{1}, PoolCert: []byte{2},
		AggCert: cvAPDBLockScalar{InstanceDigest: hashBytes([]byte("i")), Root: hashBytes([]byte("r")), Certificate: []byte{3}},
	}
	dirA.setAggDone(dummyObj, []byte("done-wire"))
	dirA.enqueueAggRequest(2, cvDirAAggReqScalar{
		ContextDigest: ctxDigest, ProposerID: 2, Bitmap: bmp, PoolLock: []byte{1}, PoolCert: []byte{2},
	})
	dirA.mu.Lock()
	qLen := dirA.aggQueue.Len()
	dirA.mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && transport.sentCount(cvTagDirAAggDoneScalar) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if qLen != 0 || transport.sentCount(cvTagDirAAggDoneScalar) == 0 {
		t.Fatalf("AGG_DONE did not short-circuit queue (qLen=%d doneSent=%d)", qLen, transport.sentCount(cvTagDirAAggDoneScalar))
	}
}

func TestRunCVEpochDirectionAScalarFourNodeEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real four-node Direction A epoch in short mode")
	}
	t.Setenv("RLADKR_NODE_ADDRS", "")
	t.Setenv("RLADKR_MVBA_NODE_ADDRS", "")
	t.Setenv("RLADKR_LOCAL_NODE_IDS", "")
	t.Setenv("RLADKR_MVBA_PEER_WAIT_TARGET", "all")
	t.Setenv("RLADKR_MVBA_PEER_WAIT_MS", "30000")

	root := t.TempDir()
	publicDir := filepath.Join(root, "public")
	secretDir := filepath.Join(root, "secret")
	base := Config{
		SID: "dir-a-four-node-epoch", Epoch: 1,
		OldCommittee: []int{0, 1, 2, 3}, NewCommittee: []int{4, 5, 6, 7},
		FOld: 1, FNew: 1, OldFaults: 1, NewFaults: 1,
		CVProtocolMode:          CVProtocolModeDirectionA,
		CVSamplingFailureTarget: "smoke",
		APVSSMode:               APVSSModeACKFallback, APVSSFallbackProfile: apvssFallbackFeldmanBatchProfile,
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
	t.Cleanup(func() { _ = transport.Close() })

	type epochResult struct {
		oldID  int
		result *EpochResult
		err    error
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	results := make(chan epochResult, len(base.OldCommittee))
	for i, oldID := range base.OldCommittee {
		cfg := base
		cfg.LocalNodeIDs = []int{oldID}
		cfg.CVLocalReceiverIDs = []int{base.NewCommittee[i]}
		cfg.ArtifactCacheDir = filepath.Join(root, fmt.Sprintf("node-%d", oldID))
		cfg.protocolTransport = transport
		go func() {
			result, err := RunEpoch(ctx, cfg)
			results <- epochResult{oldID: oldID, result: result, err: err}
		}()
	}

	got := make([]*EpochResult, len(base.OldCommittee))
	for range base.OldCommittee {
		out := <-results
		if out.err != nil {
			t.Fatalf("Direction A 4-node node %d failed: %v", out.oldID, out.err)
		}
		got[out.oldID] = out.result
	}
	if transport.sentCount(cvTagValidationRequestScalar) != 0 || transport.sentCount(cvTagPoolOfferScalar) != 0 {
		t.Fatal("Direction A unexpectedly emitted legacy V2 PoolOffer/ValidationRequest messages")
	}
	for node, res := range got {
		if res == nil || !res.RecoverAggSuccess || res.AgreementMode != "single-mvba-dir-a" {
			t.Fatalf("node %d unexpected result: %+v", node, res)
		}
		if res.CVAgreementObjectWireBytes >= 1024 {
			t.Fatalf("node %d agreement object too large: %d", node, res.CVAgreementObjectWireBytes)
		}
		if !bytes.Equal(res.AggRLODigest, got[0].AggRLODigest) ||
			!bytes.Equal(res.RecoveredAggregate, got[0].RecoveredAggregate) ||
			!bytes.Equal(res.NewPublicKey, got[0].NewPublicKey) {
			t.Fatalf("node %d disagreed on output", node)
		}
	}
	t.Logf("dir_a_4node agreement_bytes=%d leaf_bytes=%d agg_bytes=%d",
		got[0].CVAgreementObjectWireBytes, got[0].CVAPVSSLeafWireBytes, got[0].CVAggregatePayloadBytes)
}

func TestRunCVEpochDirectionAScalarSevenNodeWithByzantineFaults(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real seven-node Byzantine Direction A epoch in short mode")
	}
	t.Setenv("RLADKR_NODE_ADDRS", "")
	t.Setenv("RLADKR_MVBA_NODE_ADDRS", "")
	t.Setenv("RLADKR_LOCAL_NODE_IDS", "")
	t.Setenv("RLADKR_MVBA_PEER_WAIT_TARGET", "quorum")
	t.Setenv("RLADKR_MVBA_PEER_WAIT_MS", "30000")
	t.Setenv("RLADKR_MVBA_DIAL_TIMEOUT_MS", "250")
	t.Setenv("RLADKR_MVBA_SEND_RETRIES", "2")
	t.Setenv("RLADKR_MVBA_RETRY_BACKOFF_MS", "25")

	root := t.TempDir()
	publicDir := filepath.Join(root, "public")
	secretDir := filepath.Join(root, "secret")
	oldC := []int{0, 1, 2, 3, 4, 5, 6}
	newC := []int{7, 8, 9, 10, 11, 12, 13}
	base := Config{
		SID: "dir-a-seven-node-byz", Epoch: 1,
		OldCommittee: oldC, NewCommittee: newC,
		FOld: 2, FNew: 2, OldFaults: 2, NewFaults: 2,
		CVProtocolMode:          CVProtocolModeDirectionA,
		CVSamplingFailureTarget: "smoke",
		APVSSMode:               APVSSModeACKFallback, APVSSFallbackProfile: apvssFallbackFeldmanBatchProfile,
		AgreementTransport: "tcp-distributed", AgreementBindHost: "127.0.0.1",
		AgreementBasePort: cvAvailableEpochScalarBasePort(t),
		CVPublicKeyDir:    publicDir, CVLocalSecretDir: secretDir,
		WaitSPBCTimeout: 30 * time.Second, RouteSendTimeout: time.Second,
	}
	if err := GenerateCVScalarKeyMaterial(publicDir, secretDir, base); err != nil {
		t.Fatal(err)
	}

	allNodes := append(append([]int(nil), oldC...), newC...)
	transport := newCVRouterTestTransport(allNodes, 65536)
	t.Cleanup(func() { _ = transport.Close() })

	// Node 6 is completely silent; node 5 locks a garbage payload in APDB with honest holders
	// and broadcasts its valid CompLock so SelectPrefix encounters and skips Byzantine node 5.
	params, _, _ := cvDeriveDirAParams(base)
	rt5Cfg := base
	rt5Cfg.LocalNodeIDs = []int{5}
	rt5Cfg.CVLocalReceiverIDs = []int{12}
	rt5, err := cvLoadEpochRuntimeScalar(rt5Cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctxDigest5, _ := cvLeafContextDigestScalar(rt5.context)
	shardBytes5, _ := cvEpochShardBytesUpperBoundScalar(rt5.context, rt5.params, rt5.receivers, rt5.validators, rt5.params.recoveryThreshold)
	auth5, err := newCVNetworkAuthenticatorScalar(rt5.validators, rt5.receivers)
	if err != nil {
		t.Fatal(err)
	}
	router5, err := newCVSAPVSSRouterWithReceivers(context.Background(), transport, base.SID, base.Epoch, oldC, newC, []int{5}, 4096, auth5)
	if err != nil {
		t.Fatal(err)
	}
	defer router5.Close()
	holder5, err := newCVAPDBHolderStoreScalar(filepath.Join(root, "node-5-holder"))
	if err != nil {
		t.Fatal(err)
	}
	svc5, err := newCVAPDBNetworkServiceScalar(context.Background(), cvAPDBNetworkServiceConfigScalar{
		SID: base.SID, Epoch: 1, OldRoster: oldC, NewRoster: newC, LocalNode: 5,
		ExpectedContext: ctxDigest5, TotalShards: 7, DataShards: params.recoveryThreshold,
		ShardBytes: shardBytes5, MaximumPayload: cvMaxLeafWireBytes, Params: params,
		LeafContext: rt5.context, Receivers: rt5.receivers, Validators: rt5.validators,
	}, transport, router5, auth5, holder5, rt5.apdbSigner, rt5.controlSigner, rt5.coinSigner)
	if err != nil {
		t.Fatal(err)
	}
	defer svc5.Close()

	type epochResult struct {
		oldID  int
		result *EpochResult
		err    error
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	results := make(chan epochResult, 5)
	// Launch 5 honest old nodes (0..4) + receivers (7..11). Receivers 12,13 stay silent (f_n=2 fallback).
	for i := 0; i < 5; i++ {
		oldID := oldC[i]
		cfg := base
		cfg.LocalNodeIDs = []int{oldID}
		cfg.CVLocalReceiverIDs = []int{newC[i]}
		cfg.ArtifactCacheDir = filepath.Join(root, fmt.Sprintf("node-%d", oldID))
		cfg.protocolTransport = transport
		go func() {
			result, err := RunEpoch(ctx, cfg)
			results <- epochResult{oldID: oldID, result: result, err: err}
		}()
	}

	// Byzantine node 5 locks invalid payload once honest holders' APDB services are up.
	go func() {
		time.Sleep(300 * time.Millisecond)
		inst5, _ := cvComponentInstanceDigestScalar(ctxDigest5, 5)
		badPayload := []byte("byzantine-corrupted-apvss-payload")
		encoded5, eErr := cvAPDBEncodeSizedScalar(inst5, badPayload, 3, 7, shardBytes5, cvMaxLeafWireBytes)
		if eErr != nil {
			return
		}
		lock5, lErr := svc5.Lock(ctx, encoded5)
		if lErr != nil {
			return
		}
		clWire, wErr := cvDirACompLockScalarCanonicalBytes(&cvDirACompLockScalar{
			ContextDigest: ctxDigest5, DealerID: 5, Lock: *lock5,
		})
		if wErr == nil {
			for m := 0; m < 5; m++ {
				_ = svc5.send(m, cvTagDirACompLockScalar, clWire)
			}
		}
	}()

	got := make(map[int]*EpochResult, 5)
	for i := 0; i < 5; i++ {
		out := <-results
		if out.err != nil {
			t.Fatalf("Byzantine Direction A 7-node node %d failed: %v", out.oldID, out.err)
		}
		got[out.oldID] = out.result
	}
	ref := got[0]
	for node, res := range got {
		if res == nil || !res.RecoverAggSuccess || res.CVAPVSSFallbackCount != 2 {
			t.Fatalf("node %d unexpected result (want fallback=2): %+v", node, res)
		}
		if !bytes.Equal(res.AggRLODigest, ref.AggRLODigest) ||
			!bytes.Equal(res.RecoveredAggregate, ref.RecoveredAggregate) ||
			!bytes.Equal(res.NewPublicKey, ref.NewPublicKey) {
			t.Fatalf("node %d disagreed on output under Byzantine faults", node)
		}
	}
	t.Logf("dir_a_7node_byz selected=%v fallback=%d leaf_bytes=%d",
		ref.SampledSet, ref.CVAPVSSFallbackCount, ref.CVAPVSSLeafWireBytes)
}

func TestCVDirAParamsQuorumIntersectionAtNonTightCommittees(t *testing.T) {
	for _, n := range []int{4, 5, 7, 8, 64, 128, 256, 512, 1024} {
		f := (n - 1) / 3
		oldC := make([]int, n)
		newC := make([]int, n)
		for i := 0; i < n; i++ {
			oldC[i] = i
			newC[i] = n + i
		}
		cfg := NormalizeConfig(Config{
			SID: fmt.Sprintf("dira-quorum-n%d", n), Epoch: 1,
			OldCommittee: oldC, NewCommittee: newC,
			FOld: f, FNew: f, OldFaults: f, NewFaults: f,
			CVSamplingFailureTarget: "smoke",
			CVProtocolMode:          CVProtocolModeDirectionA,
		})
		params, _, err := cvDeriveDirAParams(cfg)
		if err != nil {
			t.Fatalf("n=%d f=%d err=%v", n, f, err)
		}
		if params.apdbLockThreshold != n-f {
			t.Fatalf("n=%d apdbLockThreshold=%d want %d", n, params.apdbLockThreshold, n-f)
		}
		if 2*params.apdbLockThreshold-n < f+1 {
			t.Fatalf("n=%d f=%d lacks honest lock intersection: 2*q-n=%d < f+1=%d",
				n, f, 2*params.apdbLockThreshold-n, f+1)
		}
		if params.apdbLockThreshold-f < params.recoveryThreshold {
			t.Fatalf("n=%d f=%d honest holders=%d < recovery=%d",
				n, f, params.apdbLockThreshold-f, params.recoveryThreshold)
		}
	}
}

func TestCVDirABalancedComponentFirstWaveScalar(t *testing.T) {
	recipients := make([]int, 16)
	for i := range recipients {
		recipients[i] = i
	}
	dealer := 5
	count := 7

	// Distinct callers rotate across holders and do not all put dealer first.
	firstHolders := make(map[int]struct{}, len(recipients))
	dealerFirstCount := 0
	for caller := 0; caller < len(recipients); caller++ {
		wave := cvBalancedComponentFirstWaveScalar(recipients, count, caller, dealer)
		if len(wave) != count {
			t.Fatalf("caller=%d len=%d want %d", caller, len(wave), count)
		}
		firstHolders[wave[0]] = struct{}{}
		if wave[0] == dealer {
			dealerFirstCount++
		}
		seen := make(map[int]struct{}, len(wave))
		for _, id := range wave {
			if _, dup := seen[id]; dup {
				t.Fatalf("caller=%d duplicate recipient %d in wave %v", caller, id, wave)
			}
			seen[id] = struct{}{}
		}
	}
	if len(firstHolders) < 8 {
		t.Fatalf("callers did not rotate across holders: distinct first holders=%d", len(firstHolders))
	}
	if dealerFirstCount > 1 {
		t.Fatalf("dealer=%d was placed first for %d callers (expected at most 1)", dealer, dealerFirstCount)
	}

	// Count is clamped to len(unique(recipients)); negative rotateBy/dealer work safely.
	clamped := cvBalancedComponentFirstWaveScalar([]int{3, 1, 2, 1}, 10, -3, -5)
	if len(clamped) != 3 {
		t.Fatalf("clamped len=%d want 3 (wave=%v)", len(clamped), clamped)
	}
	if got := cvBalancedComponentFirstWaveScalar(nil, 5, 0, 0); got != nil {
		t.Fatalf("empty recipients returned %v, want nil", got)
	}
	if got := cvBalancedComponentFirstWaveScalar(recipients, 0, 0, 0); got != nil {
		t.Fatalf("zero count returned %v, want nil", got)
	}
}

func TestCVDirAACKSettleGraceForCommitteeScalar(t *testing.T) {
	t.Setenv("RLADKR_ACK_SETTLE_GRACE_MS", "")
	if got := cvACKSettleGraceForCommitteeScalar(16); got != 250*time.Millisecond {
		t.Fatalf("n=16 default ACK settle grace=%s, want 250ms", got)
	}
	if got := cvACKSettleGraceForCommitteeScalar(64); got != 1500*time.Millisecond {
		t.Fatalf("n=64 default ACK settle grace=%s, want 1500ms", got)
	}
	t.Setenv("RLADKR_ACK_SETTLE_GRACE_MS", "3000")
	if got := cvACKSettleGraceForCommitteeScalar(16); got != 3000*time.Millisecond {
		t.Fatalf("n=16 configured ACK settle grace=%s, want 3000ms", got)
	}
	if got := cvACKSettleGraceForCommitteeScalar(64); got != 3000*time.Millisecond {
		t.Fatalf("n=64 configured ACK settle grace=%s, want 3000ms", got)
	}
	t.Setenv("RLADKR_ACK_SETTLE_GRACE_MS", "8000")
	if got := cvACKSettleGraceForCommitteeScalar(64); got != 5000*time.Millisecond {
		t.Fatalf("n=64 capped ACK settle grace=%s, want 5000ms", got)
	}
	t.Setenv("RLADKR_ACK_SETTLE_GRACE_MS", "0")
	if got := cvACKSettleGraceForCommitteeScalar(64); got != 0 {
		t.Fatalf("n=64 disabled ACK settle grace=%s, want 0", got)
	}
}

func TestCVDirAPermCoinAndAggDoneReplyOncePerPeer(t *testing.T) {
	cfg, rt, ctxDigest := cvDirATestRuntimeFixture(t, 4, 1, 2, "smoke")
	transport := newCVRouterTestTransport(append(append([]int(nil), cfg.OldCommittee...), cfg.NewCommittee...), 4096)
	t.Cleanup(func() { _ = transport.Close() })

	_, dirA := newDirATestService(t, 0, cfg, rt, transport)

	localShare, err := cvDirASignPermCoinShareScalar(ctxDigest, 0, rt.controlSigner, rt.params)
	if err != nil {
		t.Fatal(err)
	}
	share1, err := cvDirASignPermCoinShareScalar(ctxDigest, 1, rt.controlSigner, rt.params)
	if err != nil {
		t.Fatal(err)
	}
	share2, err := cvDirASignPermCoinShareScalar(ctxDigest, 2, rt.controlSigner, rt.params)
	if err != nil {
		t.Fatal(err)
	}
	wire1, err := cvDirAPermCoinShareMsgCanonicalBytes(&cvDirAPermCoinShareMsgScalar{
		ContextDigest: ctxDigest, Signature: share1,
	})
	if err != nil {
		t.Fatal(err)
	}
	wire2, err := cvDirAPermCoinShareMsgCanonicalBytes(&cvDirAPermCoinShareMsgScalar{
		ContextDigest: ctxDigest, Signature: share2,
	})
	if err != nil {
		t.Fatal(err)
	}
	badSig1 := append([]byte(nil), share1...)
	badSig1[0] ^= 0xff
	badWire1, err := cvDirAPermCoinShareMsgCanonicalBytes(&cvDirAPermCoinShareMsgScalar{
		ContextDigest: ctxDigest, Signature: badSig1,
	})
	if err != nil {
		t.Fatal(err)
	}
	badSig2 := append([]byte(nil), share2...)
	badSig2[0] ^= 0xff
	badWire2, err := cvDirAPermCoinShareMsgCanonicalBytes(&cvDirAPermCoinShareMsgScalar{
		ContextDigest: ctxDigest, Signature: badSig2,
	})
	if err != nil {
		t.Fatal(err)
	}

	dirA.mu.Lock()
	dirA.permCoinShare = append([]byte(nil), localShare...)
	dirA.permCoinShares[0] = append([]byte(nil), localShare...)
	dirA.mu.Unlock()

	// Peer 1: first valid share records share (no reply); duplicates (even with corrupted
	// signature bytes) skip BLS verify and reply at most once.
	dirA.handlePermCoinShare(Message{From: 1, To: 0, Tag: cvTagDirAPermCoinShareScalar, Body: wire1})
	dirA.handlePermCoinShare(Message{From: 1, To: 0, Tag: cvTagDirAPermCoinShareScalar, Body: badWire1})
	dirA.handlePermCoinShare(Message{From: 1, To: 0, Tag: cvTagDirAPermCoinShareScalar, Body: badWire1})
	dirA.handlePermCoinShare(Message{From: 1, To: 0, Tag: cvTagDirAPermCoinShareScalar, Body: wire1})

	// Peer 2: first valid share, then corrupted duplicates -> replies once to peer 2.
	dirA.handlePermCoinShare(Message{From: 2, To: 0, Tag: cvTagDirAPermCoinShareScalar, Body: wire2})
	dirA.handlePermCoinShare(Message{From: 2, To: 0, Tag: cvTagDirAPermCoinShareScalar, Body: badWire2})
	dirA.handlePermCoinShare(Message{From: 2, To: 0, Tag: cvTagDirAPermCoinShareScalar, Body: wire2})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && transport.sentCount(cvTagDirAPermCoinShareScalar) < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if got := transport.sentCount(cvTagDirAPermCoinShareScalar); got != 2 {
		t.Fatalf("handlePermCoinShare sent %d replies, want 2 (1 per peer)", got)
	}
	dirA.mu.Lock()
	repliedCoinPeers := len(dirA.permCoinReplied)
	dirA.mu.Unlock()
	if repliedCoinPeers != 2 {
		t.Fatalf("permCoinReplied count=%d, want 2", repliedCoinPeers)
	}

	// Now set aggDone and verify enqueueAggRequest replies AGG_DONE at most once per peer.
	bmp, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{0, 1, 2})
	pd := cvDirAPoolDigestScalar(ctxDigest, 1, bmp)
	dummyObj := &cvDirAAgreementObjectScalar{
		Header: cvAggregateHeaderScalar{
			ContextDigest: ctxDigest, ProposerID: 1, PoolDigest: pd,
			SelectionDigest: hashBytes([]byte("s")),
			AggregateDigest: hashBytes([]byte("a")), PayloadDigest: hashBytes([]byte("p")),
			APDBInstance: hashBytes([]byte("i")), APDBRoot: hashBytes([]byte("r")),
		},
		SelectedDealersDigest: hashBytes([]byte("sel")),
		PoolBitmap:            bmp, PoolLock: []byte{1}, PoolCert: []byte{2},
		AggCert: cvAPDBLockScalar{InstanceDigest: hashBytes([]byte("i")), Root: hashBytes([]byte("r")), Certificate: []byte{3}},
	}
	dirA.setAggDone(dummyObj, []byte("done-wire"))
	aggReq := cvDirAAggReqScalar{
		ContextDigest: ctxDigest, ProposerID: 2, Bitmap: bmp, PoolLock: []byte{1}, PoolCert: []byte{2},
	}
	dirA.enqueueAggRequest(0, aggReq) // self: 0 replies
	dirA.enqueueAggRequest(1, aggReq)
	dirA.enqueueAggRequest(1, aggReq)
	dirA.enqueueAggRequest(1, aggReq)
	dirA.enqueueAggRequest(2, aggReq)
	dirA.enqueueAggRequest(2, aggReq)

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && transport.sentCount(cvTagDirAAggDoneScalar) < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if got := transport.sentCount(cvTagDirAAggDoneScalar); got != 2 {
		t.Fatalf("enqueueAggRequest sent %d AGG_DONE replies, want 2 (1 per peer)", got)
	}
	dirA.mu.Lock()
	repliedDonePeers := len(dirA.aggDoneReplied)
	dirA.mu.Unlock()
	if repliedDonePeers != 2 {
		t.Fatalf("aggDoneReplied count=%d, want 2", repliedDonePeers)
	}
}

func TestCVDirADecisionAndAggregateShareReplyOncePerKeyAndPeer(t *testing.T) {
	cfg, rt, _ := cvDirATestRuntimeFixture(t, 4, 1, 2, "smoke")
	transport := newCVRouterTestTransport(append(append([]int(nil), cfg.OldCommittee...), cfg.NewCommittee...), 4096)
	t.Cleanup(func() { _ = transport.Close() })

	svc, _ := newDirATestService(t, 0, cfg, rt, transport)
	if svc.decisionShareReplied == nil || svc.scalarShareReplied == nil {
		t.Fatal("newCVAPDBNetworkServiceScalar did not initialize reply tracking maps")
	}

	// Part 1: handleDecisionShare replies at most once per (key, peer) on duplicates
	// and when pending == nil after completion.
	statement := hashBytes([]byte("dira-decision-statement"))
	decKey := string(statement)
	localDecSig, err := rt.controlSigner.SignShare(0, cvDecisionCertificateScalarDomain, statement)
	if err != nil {
		t.Fatal(err)
	}
	localDecWire, err := cvDecisionShareScalarCanonicalBytes(&cvDecisionShareScalar{
		Statement: statement, Signature: localDecSig,
	})
	if err != nil {
		t.Fatal(err)
	}
	peer1DecSig, err := rt.controlSigner.SignShare(1, cvDecisionCertificateScalarDomain, statement)
	if err != nil {
		t.Fatal(err)
	}
	peer1DecWire, err := cvDecisionShareScalarCanonicalBytes(&cvDecisionShareScalar{
		Statement: statement, Signature: peer1DecSig,
	})
	if err != nil {
		t.Fatal(err)
	}
	badPeer1DecSig := append([]byte(nil), peer1DecSig...)
	badPeer1DecSig[0] ^= 0xff
	badPeer1DecWire, err := cvDecisionShareScalarCanonicalBytes(&cvDecisionShareScalar{
		Statement: statement, Signature: badPeer1DecSig,
	})
	if err != nil {
		t.Fatal(err)
	}
	peer2DecSig, err := rt.controlSigner.SignShare(2, cvDecisionCertificateScalarDomain, statement)
	if err != nil {
		t.Fatal(err)
	}
	badPeer2DecSig := append([]byte(nil), peer2DecSig...)
	badPeer2DecSig[0] ^= 0xff
	badPeer2DecWire, err := cvDecisionShareScalarCanonicalBytes(&cvDecisionShareScalar{
		Statement: statement, Signature: badPeer2DecSig,
	})
	if err != nil {
		t.Fatal(err)
	}

	pendingDec := &cvPendingDecisionScalar{
		statement: statement,
		shares:    map[int][]byte{0: append([]byte(nil), localDecSig...)},
		ready:     make(chan struct{}, 1),
	}
	svc.mu.Lock()
	svc.pendingDecisions[decKey] = pendingDec
	svc.decisionLocalShares[decKey] = append([]byte(nil), localDecSig...)
	svc.decisionLocalShareWires[decKey] = append([]byte(nil), localDecWire...)
	svc.mu.Unlock()

	// Active pending: peer 1 valid share, followed by corrupted duplicates -> 1 reply total.
	svc.handleDecisionShare(Message{From: 1, To: 0, Tag: cvTagDecisionShareScalar, Body: peer1DecWire})
	svc.handleDecisionShare(Message{From: 1, To: 0, Tag: cvTagDecisionShareScalar, Body: badPeer1DecWire})
	svc.handleDecisionShare(Message{From: 1, To: 0, Tag: cvTagDecisionShareScalar, Body: peer1DecWire})

	// Post-completion: pending == nil and decided == true.
	svc.mu.Lock()
	delete(svc.pendingDecisions, decKey)
	svc.decisionCertificates[decKey] = []byte("decided-cert")
	svc.mu.Unlock()

	// Peer 1 already replied -> 0 additional replies.
	svc.handleDecisionShare(Message{From: 1, To: 0, Tag: cvTagDecisionShareScalar, Body: badPeer1DecWire})
	// Peer 2 late arrival after completion (even with unverified/corrupted share bytes since
	// VerifyShare is skipped when pending == nil && decided) -> 1 reply total.
	svc.handleDecisionShare(Message{From: 2, To: 0, Tag: cvTagDecisionShareScalar, Body: badPeer2DecWire})
	svc.handleDecisionShare(Message{From: 2, To: 0, Tag: cvTagDecisionShareScalar, Body: badPeer2DecWire})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && transport.sentCount(cvTagDecisionShareScalar) < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if got := transport.sentCount(cvTagDecisionShareScalar); got != 2 {
		t.Fatalf("handleDecisionShare sent %d replies, want 2 (1 per peer)", got)
	}
	svc.mu.Lock()
	repliedDecPeers := len(svc.decisionShareReplied[decKey])
	svc.mu.Unlock()
	if repliedDecPeers != 2 {
		t.Fatalf("decisionShareReplied count=%d, want 2", repliedDecPeers)
	}

	// Part 2: handleAggregateShare replies at most once per (key, peer) on duplicates
	// and when pending == nil after completion.
	aggregate, leafContext, params, receivers := cvAggregateForShareScalarFixture(t)
	outputs := make([]*cvScalarShareOutputScalar, 3)
	for i := range outputs {
		receiverID := leafContext.NewRoster[i]
		_, outputs[i], err = cvDecryptAggregateShareScalar(
			aggregate, leafContext, params, receiverID, i+1,
			&receivers.encryptionPublicKeys[i], receivers.localEncryptionSecrets[receiverID],
		)
		if err != nil {
			t.Fatal(err)
		}
	}
	localScalarWire, err := cvScalarShareOutputScalarCanonicalBytes(outputs[0])
	if err != nil {
		t.Fatal(err)
	}
	peer1ScalarWire, err := cvScalarShareOutputScalarCanonicalBytes(outputs[1])
	if err != nil {
		t.Fatal(err)
	}
	badPeer1ScalarWire := append([]byte(nil), peer1ScalarWire...)
	badPeer1ScalarWire[len(badPeer1ScalarWire)-1] ^= 1
	peer2ScalarWire, err := cvScalarShareOutputScalarCanonicalBytes(outputs[2])
	if err != nil {
		t.Fatal(err)
	}
	badPeer2ScalarWire := append([]byte(nil), peer2ScalarWire...)
	badPeer2ScalarWire[len(badPeer2ScalarWire)-1] ^= 1

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	aggKey := string(aggregate.Digest)
	recvSvc := &cvAPDBNetworkServiceScalar{
		ctx: ctx,
		cfg: cvAPDBNetworkServiceConfigScalar{
			LocalNode:   leafContext.NewRoster[0],
			NewRoster:   leafContext.NewRoster,
			LeafContext: leafContext,
			Receivers:   receivers,
			Params:      params,
		},
		localScalarOutputs: map[string][]byte{aggKey: localScalarWire},
		scalarAggregates:   map[string]*cvAggregateScalar{aggKey: aggregate},
		pendingScalarShares: map[string]*cvPendingScalarSharesScalar{
			aggKey: {
				aggregate: aggregate,
				outputs:   map[int]*cvScalarShareOutputScalar{leafContext.NewRoster[0]: outputs[0]},
				wires:     map[int][]byte{leafContext.NewRoster[0]: localScalarWire},
				ready:     make(chan struct{}, 1),
			},
		},
		scalarShareReplied: make(map[string]map[int]struct{}),
		outbound:           make(chan cvOutboundMessageScalar, 8),
	}

	// Active pending: peer 1 valid share, followed by duplicates (including mutated) -> 1 reply.
	recvSvc.handleAggregateShare(Message{From: outputs[1].ReceiverID, Body: peer1ScalarWire})
	recvSvc.handleAggregateShare(Message{From: outputs[1].ReceiverID, Body: peer1ScalarWire})
	recvSvc.handleAggregateShare(Message{From: outputs[1].ReceiverID, Body: badPeer1ScalarWire})

	// Post-completion: pending == nil.
	recvSvc.mu.Lock()
	delete(recvSvc.pendingScalarShares, aggKey)
	recvSvc.mu.Unlock()

	// Peer 1 already replied -> 0 additional replies.
	recvSvc.handleAggregateShare(Message{From: outputs[1].ReceiverID, Body: peer1ScalarWire})
	// Peer 2 late arrival when pending == nil -> skips decode and replies once.
	recvSvc.handleAggregateShare(Message{From: outputs[2].ReceiverID, Body: badPeer2ScalarWire})
	recvSvc.handleAggregateShare(Message{From: outputs[2].ReceiverID, Body: peer2ScalarWire})

	if got := len(recvSvc.outbound); got != 2 {
		t.Fatalf("handleAggregateShare queued %d replies, want 2 (1 per peer)", got)
	}
	if len(recvSvc.scalarShareReplied[aggKey]) != 2 {
		t.Fatalf("scalarShareReplied count=%d, want 2", len(recvSvc.scalarShareReplied[aggKey]))
	}
}
