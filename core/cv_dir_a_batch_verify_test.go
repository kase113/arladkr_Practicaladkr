package core

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestAPVSSCompactRangeBatchVerifyIdenticalAndBisectsByzantine(t *testing.T) {
	valueSets := [][]uint64{
		{0, 1, 255, 42},
		{17, 254, 128, 99, 12, 3, 200, 1},
		{255, 255, 255, 0, 77, 88, 99, 100, 111, 122},
		{5, 6, 7, 8},
		{1, 2, 4, 8, 16, 32, 64, 128, 255, 19, 23, 47},
		{9, 18, 27, 36},
	}
	inputs := make([]apvssCompactRangeVerifyInput, len(valueSets))
	for i, values := range valueSets {
		stmt, blindings, commitments := apvssCompactRangeFixture(t, values, 8)
		proof, err := apvssProveCompactRange(stmt, commitments, values, blindings, 8)
		if err != nil {
			t.Fatal(err)
		}
		if err := apvssVerifyCompactRange(stmt, commitments, proof, 8); err != nil {
			t.Fatalf("single proof %d rejected: %v", i, err)
		}
		inputs[i] = apvssCompactRangeVerifyInput{
			Statement:   stmt,
			Commitments: commitments,
			Proof:       proof,
			Bits:        8,
		}
	}

	errs := apvssBatchVerifyCompactRanges(inputs)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("valid batch item %d failed: %v", i, err)
		}
	}

	// Single Byzantine proof mutation inside mixed batch -> isolated via bisection.
	oneBad := append([]apvssCompactRangeVerifyInput(nil), inputs...)
	mutated2 := apvssCloneCompactRangeProofForTest(inputs[2].Proof)
	one := fr.One()
	mutated2.inner.a.Add(&mutated2.inner.a, &one)
	oneBad[2].Proof = mutated2
	errs1 := apvssBatchVerifyCompactRanges(oneBad)
	for i, err := range errs1 {
		if i == 2 && err == nil {
			t.Fatal("batch verifier accepted mutated proof index 2")
		}
		if i != 2 && err != nil {
			t.Fatalf("batch verifier rejected honest proof index %d: %v", i, err)
		}
	}

	// Two Byzantine mutations (indices 0 and 4) -> both isolated, honest peers pass.
	twoBad := append([]apvssCompactRangeVerifyInput(nil), oneBad...)
	mutated0 := apvssCloneCompactRangeProofForTest(inputs[0].Proof)
	mutated0.tHat.Add(&mutated0.tHat, &one)
	twoBad[0].Proof = mutated0
	mutated4 := apvssCloneCompactRangeProofForTest(inputs[4].Proof)
	mutated4.tauX.Add(&mutated4.tauX, &one)
	twoBad[4].Proof = mutated4
	twoBad[2] = inputs[2]
	errs2 := apvssBatchVerifyCompactRanges(twoBad)
	for i, err := range errs2 {
		isBad := i == 0 || i == 4
		if isBad && err == nil {
			t.Fatalf("batch verifier accepted mutated proof index %d", i)
		}
		if !isBad && err != nil {
			t.Fatalf("batch verifier rejected honest proof index %d: %v", i, err)
		}
	}
}

func buildMixedACKFallbackTestLeaf(
	t *testing.T, dealerID int, leafCtx *cvLeafContextScalar,
	receivers *cvReceiverKeyMaterialScalar, validators *cvValidatorKeyMaterialScalar,
	fallbackCount int,
) (*cvLeafScalar, []byte) {
	t.Helper()
	n := len(leafCtx.NewRoster)
	coeffCount := leafCtx.SharingDegree + 1
	scalarCoeffs := make([]fr.Element, coeffCount)
	blindCoeffs := make([]fr.Element, coeffCount)
	for i := 0; i < coeffCount; i++ {
		_, _ = scalarCoeffs[i].SetRandom()
		_, _ = blindCoeffs[i].SetRandom()
	}
	commitments, coreProof, err := cvProveCoreScalar(leafCtx, dealerID, scalarCoeffs, blindCoeffs)
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := cvChunkCount(leafCtx.Profile)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := cvGenerateDealerSharedRandomnessScalar(chunks)
	if err != nil {
		t.Fatal(err)
	}
	offers := make([]*cvReceiverLaneOfferScalar, n)
	witnesses := make([]*cvDealerReceiverWitnessScalar, n)
	for i, rid := range leafCtx.NewRoster {
		sVal := cvEvaluateScalarPolynomialScalar(scalarCoeffs, i+1)
		bVal := cvEvaluateScalarPolynomialScalar(blindCoeffs, i+1)
		offers[i], witnesses[i], err = cvEncryptReceiverLanesWithSharedRandomnessScalar(
			leafCtx, dealerID, rid, i+1, &receivers.encryptionPublicKeys[i], sVal, bVal, shared,
		)
		if err != nil {
			t.Fatal(err)
		}
	}
	ackCount := n - fallbackCount
	ackIndices := make([]int, ackCount)
	ackOffers := make([]*cvReceiverLaneOfferScalar, ackCount)
	ackKeys := make([]bls12381.G1Affine, ackCount)
	ackWitnesses := make([]*cvDealerReceiverWitnessScalar, ackCount)
	acks := make([]*cvACKEvidenceScalar, n)
	for i := 0; i < ackCount; i++ {
		rid := leafCtx.NewRoster[i]
		ackIndices[i] = i + 1
		ackOffers[i] = offers[i]
		ackKeys[i] = receivers.encryptionPublicKeys[i]
		ackWitnesses[i] = witnesses[i]
		acks[i], _, _, err = cvVerifyDecryptAndSignACKScalar(
			leafCtx, dealerID, offers[i], &receivers.encryptionPublicKeys[i],
			receivers.localEncryptionSecrets[rid], receivers.identityPublicKeys[i],
			receivers.localIdentitySecrets[rid],
		)
		if err != nil {
			t.Fatal(err)
		}
	}
	blindingProof, err := cvProveBlindingScalar(leafCtx, dealerID, ackOffers, ackKeys, ackWitnesses)
	if err != nil {
		t.Fatal(err)
	}
	var fallbackIndices []int
	var fallback *cvFallbackEvidenceScalar
	if fallbackCount > 0 {
		fallbackIndices = make([]int, fallbackCount)
		fbOffers := make([]*cvReceiverLaneOfferScalar, fallbackCount)
		fbKeys := make([]bls12381.G1Affine, fallbackCount)
		fbWitnesses := make([]*cvDealerReceiverWitnessScalar, fallbackCount)
		for k := 0; k < fallbackCount; k++ {
			idx := ackCount + k
			fallbackIndices[k] = idx + 1
			fbOffers[k] = offers[idx]
			fbKeys[k] = receivers.encryptionPublicKeys[idx]
			fbWitnesses[k] = witnesses[idx]
		}
		fallback, err = cvBuildFallbackEvidenceScalar(leafCtx, dealerID, fbOffers, fbKeys, fbWitnesses)
		if err != nil {
			t.Fatal(err)
		}
	}
	leaf, wire, err := cvBuildLeafMaterialAfterValidationScalar(
		leafCtx, dealerID, commitments, coreProof, offers, acks,
		&cvEvidencePartitionScalar{ACKReceiverIndices: ackIndices, FallbackReceiverIndices: fallbackIndices},
		blindingProof, fallback, receivers, validators,
	)
	if err != nil {
		t.Fatal(err)
	}
	return leaf, wire
}

func TestCVDirASelectPrefixBatchedFallbackWithByzantineBulletproof(t *testing.T) {
	cfg, rt, ctxDigest := cvDirATestRuntimeFixture(t, 7, 2, 2, "smoke")
	transport := newCVRouterTestTransport(append(append([]int(nil), cfg.OldCommittee...), cfg.NewCommittee...), 4096)
	t.Cleanup(func() { _ = transport.Close() })

	svcs := make([]*cvAPDBNetworkServiceScalar, len(cfg.OldCommittee))
	dirAs := make([]*cvDirAServiceScalar, len(cfg.OldCommittee))
	for i := range cfg.OldCommittee {
		svcs[i], dirAs[i] = newDirATestService(t, i, cfg, rt, transport)
	}

	// Order starts with [0, 1, 2, ...], bitmap selects {0, 1, 2, 3, 4}.
	order := []int{0, 1, 2, 3, 4, 5, 6}
	rank := make(map[int]int, 7)
	for i, id := range order {
		rank[id] = i
	}
	dirAs[0].setPermutation(hashBytes([]byte("batch-coin")), order, rank)

	var locks []cvDirACompLockScalar
	for _, id := range []int{0, 1, 2} {
		leaf, wire := buildMixedACKFallbackTestLeaf(t, id, rt.context, rt.receivers, rt.validators, 2)
		if id == 0 {
			// Corrupt ONLY dealer 0's Bulletproof range response and re-sign canonically so
			// Stage 1 (Core+Eval+Blinding+ACKs+Link+DealerSig) passes and only Stage 2 fails.
			badLeaf := *leaf
			badLeaf.Fallback = cvCloneFallbackEvidenceScalar(leaf.Fallback)
			one := fr.One()
			badLeaf.Fallback.Range.proof.tHat.Add(&badLeaf.Fallback.Range.proof.tHat, &one)
			unsigned, err := cvLeafScalarUnsignedCanonicalBytesAfterValidation(&badLeaf, rt.receivers)
			if err != nil {
				t.Fatal(err)
			}
			stmt := hashBytes([]byte(cvDealerSignatureDomainScalar), unsigned)
			badLeaf.DealerSignature, err = cvSignValidatorScalar(rt.validators.localSecrets[0], cvDealerSignatureDomainScalar, stmt)
			if err != nil {
				t.Fatal(err)
			}
			wire, err = cvLeafScalarCanonicalBytesAfterValidation(&badLeaf, rt.receivers, rt.validators)
			if err != nil {
				t.Fatal(err)
			}
			// Sanity check: Stage 1 (deferRange=true) succeeds, normal verify fails.
			if _, rngIn, s1Err := cvDecodeLeafScalarDeferRangeWithHints(wire, nil, rt.context, rt.receivers, rt.validators); s1Err != nil || rngIn == nil {
				t.Fatalf("expected mutated dealer 0 leaf to pass Stage 1 and defer range, got err=%v", s1Err)
			}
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

	bmp, _ := cvDirAEncodePoolBitmap(cfg.OldCommittee, []int{0, 1, 2, 3, 4})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	leaves, selected, err := dirAs[0].SelectPrefix(ctx, bmp)
	if err != nil {
		t.Fatalf("SelectPrefix failed: %v", err)
	}
	if len(leaves) != 2 || !equalInts(selected, []int{1, 2}) {
		t.Fatalf("SelectPrefix got %v, want [1 2] (skipping Stage-2 invalid dealer 0)", selected)
	}
	dirAs[0].mu.Lock()
	entry0 := dirAs[0].compCache[cvDirACompCacheKey(0, locks[0].Lock.Root)]
	dirAs[0].mu.Unlock()
	if entry0 == nil || entry0.valid {
		t.Fatal("dealer 0 failing Stage 2 batch Bulletproof was not cached valid=false")
	}
}

func TestPR3FallbackBatchSpeedupAndN1024B2Profile(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PR 3 fallback batch speedup and n=1024 B2 profile in short mode")
	}

	// Part A: Serial vs Batch Bulletproof verification on 8 fallback leaves (n=16, f=5).
	const (
		nA = 16
		fA = 5
	)
	oldA := make([]int, nA)
	newA := make([]int, nA)
	for i := 0; i < nA; i++ {
		oldA[i] = i
		newA[i] = nA + i
	}
	rootA := t.TempDir()
	rPubA := filepath.Join(rootA, "r-pub")
	rSecA := filepath.Join(rootA, "r-sec")
	vPubA := filepath.Join(rootA, "v-pub")
	vSecA := filepath.Join(rootA, "v-sec")
	sidA := "pr3-fb-batch-n16"
	if err := cvGenerateReceiverRegistryScalar(rPubA, rSecA, sidA, 1, newA); err != nil {
		t.Fatal(err)
	}
	if err := cvGenerateValidatorRegistryScalar(vPubA, vSecA, sidA, 1, oldA); err != nil {
		t.Fatal(err)
	}
	recvA, err := cvLoadReceiverRegistryScalar(rPubA, rSecA, sidA, 1, newA, newA)
	if err != nil {
		t.Fatal(err)
	}
	valA, err := cvLoadValidatorRegistryScalar(vPubA, vSecA, sidA, 1, oldA, oldA)
	if err != nil {
		t.Fatal(err)
	}
	ctxA := &cvLeafContextScalar{
		SID: sidA, Epoch: 1, OldRoster: oldA, NewRoster: newA,
		ReceiverRegistryDigest: append([]byte(nil), recvA.registryDigest...),
		SharingDegree:          nA - fA - 1,
		Profile:                cvChunkProfile{chunkBits: 8, maxComponents: fA + 1},
	}

	const batchLeaves = 8
	wiresA := make([][]byte, batchLeaves)
	hintsA := make([][]byte, batchLeaves)
	for d := 0; d < batchLeaves; d++ {
		_, wire := buildMixedACKFallbackTestLeaf(t, d, ctxA, recvA, valA, fA)
		wiresA[d] = wire
		hintsA[d] = cvRecordLeafDeferredHintsScalar(wire, ctxA, recvA, valA)
	}

	tSerial := time.Now()
	for d := 0; d < batchLeaves; d++ {
		if _, err := cvDecodeLeafScalarWithHints(wiresA[d], hintsA[d], ctxA, recvA, valA); err != nil {
			t.Fatal(err)
		}
	}
	serialDur := time.Since(tSerial)

	tBatch := time.Now()
	rangeInputs := make([]apvssCompactRangeVerifyInput, 0, batchLeaves)
	for d := 0; d < batchLeaves; d++ {
		_, rIn, err := cvDecodeLeafScalarDeferRangeWithHints(wiresA[d], hintsA[d], ctxA, recvA, valA)
		if err != nil || rIn == nil {
			t.Fatalf("defer range failed for leaf %d: err=%v", d, err)
		}
		rangeInputs = append(rangeInputs, *rIn)
	}
	batchErrs := apvssBatchVerifyCompactRanges(rangeInputs)
	batchDur := time.Since(tBatch)
	for d, err := range batchErrs {
		if err != nil {
			t.Fatalf("batch leaf %d failed: %v", d, err)
		}
	}
	speedup := float64(serialDur) / float64(batchDur)
	t.Logf("pr3_fallback_8leaves_n16f5 serial=%.2fms batch=%.2fms speedup=%.2fx",
		float64(serialDur.Microseconds())/1000.0,
		float64(batchDur.Microseconds())/1000.0,
		speedup,
	)

	// Part B: n=1024 B1-a all-ACK B2 (Ed25519 vs total leaf verify) CPU share profiling.
	const (
		nBig = 1024
		fBig = 341
		kBig = 42 // Dir-A Delta=1e-10
	)
	oldB := make([]int, nBig)
	newB := make([]int, nBig)
	for i := 0; i < nBig; i++ {
		oldB[i] = i
		newB[i] = nBig + i
	}
	rootB := t.TempDir()
	rPubB := filepath.Join(rootB, "r-pub")
	rSecB := filepath.Join(rootB, "r-sec")
	vPubB := filepath.Join(rootB, "v-pub")
	vSecB := filepath.Join(rootB, "v-sec")
	sidB := "pr3-b2-profile-n1024"
	if err := cvGenerateReceiverRegistryScalar(rPubB, rSecB, sidB, 1, newB); err != nil {
		t.Fatal(err)
	}
	if err := cvGenerateValidatorRegistryScalar(vPubB, vSecB, sidB, 1, oldB); err != nil {
		t.Fatal(err)
	}
	recvB, err := cvLoadReceiverRegistryScalar(rPubB, rSecB, sidB, 1, newB, newB)
	if err != nil {
		t.Fatal(err)
	}
	valB, err := cvLoadValidatorRegistryScalar(vPubB, vSecB, sidB, 1, oldB, oldB)
	if err != nil {
		t.Fatal(err)
	}
	ctxB := &cvLeafContextScalar{
		SID: sidB, Epoch: 1, OldRoster: oldB, NewRoster: newB,
		ReceiverRegistryDigest: append([]byte(nil), recvB.registryDigest...),
		SharingDegree:          nBig - fBig - 1,
		Profile:                cvChunkProfile{chunkBits: 8, maxComponents: kBig},
	}
	_, wireBig := buildMixedACKFallbackTestLeaf(t, 0, ctxB, recvB, valB, 0)
	hintsBig := cvRecordLeafDeferredHintsScalar(wireBig, ctxB, recvB, valB)

	tDec := time.Now()
	leafBig, err := cvDecodeLeafScalarWithHints(wireBig, hintsBig, ctxB, recvB, valB)
	if err != nil {
		t.Fatal(err)
	}
	totalDur := time.Since(tDec)

	tEd := time.Now()
	for i := range leafBig.Receivers {
		rec := &leafBig.Receivers[i]
		if err := cvVerifyACKAfterLocalOwnershipValidationScalar(
			ctxB, leafBig.DealerID, &rec.Offer, recvB.identityPublicKeys[i], rec.ACK,
		); err != nil {
			t.Fatalf("n=1024 ACK %d verify failed: %v", i, err)
		}
	}
	edDur := time.Since(tEd)
	edPct := 100.0 * float64(edDur) / float64(totalDur)
	t.Logf("pr3_n1024_b1a_b2_profile raw_bytes=%d decode_verify=%.2fms ed25519_1024=%.2fms ed25519_pct=%.2f%%",
		len(wireBig),
		float64(totalDur.Microseconds())/1000.0,
		float64(edDur.Microseconds())/1000.0,
		edPct,
	)
}
