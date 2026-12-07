package core

import (
	"bytes"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestCVAggregateHeaderScalarAndSelectionDigestAreCanonical(t *testing.T) {
	coin := &cvCoinOutputScalar{Invocation: []byte("contributor invocation"), Certificate: []byte("threshold certificate"), Value: hashBytes([]byte("coin value"))}
	indices, err := cvSelectedPoolIndicesScalar(5, 3, coin.Value)
	if err != nil {
		t.Fatal(err)
	}
	selection, err := cvSelectionDigestScalar(coin, indices, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	context := hashBytes([]byte("context"))
	pool := hashBytes([]byte("pool"))
	instance, err := cvAggregateInstanceDigestScalar(context, 2, pool, selection)
	if err != nil {
		t.Fatal(err)
	}
	header := &cvAggregateHeaderScalar{ContextDigest: context, ProposerID: 2, PoolDigest: pool, SelectionDigest: selection,
		AggregateDigest: hashBytes([]byte("aggregate")), PayloadDigest: hashBytes([]byte("payload")), APDBInstance: instance, APDBRoot: hashBytes([]byte("root"))}
	wire, err := cvAggregateHeaderScalarCanonicalBytes(header)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := cvDecodeAggregateHeaderScalar(wire)
	if err != nil || !bytes.Equal(decoded.APDBInstance, instance) {
		t.Fatalf("aggregate header V2 codec: %v", err)
	}
	bad := append([]int(nil), indices...)
	bad[0], bad[1] = bad[1], bad[0]
	if _, err := cvSelectionDigestScalar(coin, bad, 5, 3); err == nil {
		t.Fatal("accepted a reordered contributor selection")
	}
	mutated := *header
	mutated.SelectionDigest = append([]byte(nil), header.SelectionDigest...)
	mutated.SelectionDigest[0] ^= 1
	if _, err := cvAggregateHeaderScalarCanonicalBytes(&mutated); err == nil {
		t.Fatal("accepted aggregate header with an unrelated APDB instance")
	}
}

func TestCVAggScalarBuildCodecAndRecomputeVerification(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real V2 aggregate proof test in short mode")
	}
	first, context, receivers, validators := cvAllACKLeafScalarFixture(t)
	params, err := cvDeriveScalarParams(cvScalarParamsTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	leaves := []*cvLeafScalar{first}
	for i := 1; i < params.componentCount; i++ {
		leaves = append(leaves, cvBuildAllACKLeafForDealerScalar(t, context.OldRoster[i], context, receivers, validators))
	}
	aggregate, err := cvAggScalar(leaves, context, params, receivers, validators)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := cvAggregateScalarCanonicalBytes(aggregate, context, params)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := cvDecodeAggregateScalar(payload, context, params)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := cvAVerScalar(payload, leaves, context, params, receivers, validators)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.Digest, aggregate.Digest) || !bytes.Equal(verified.Digest, aggregate.Digest) {
		t.Fatal("CV V2 aggregate codec changed its digest")
	}

	contextDigest, err := cvLeafContextDigestScalar(context)
	if err != nil {
		t.Fatal(err)
	}
	poolDigest := hashBytes([]byte("aggregate pool"))
	selectionDigest := hashBytes([]byte("aggregate selection"))
	instance, err := cvAggregateInstanceDigestScalar(contextDigest, context.OldRoster[0], poolDigest, selectionDigest)
	if err != nil {
		t.Fatal(err)
	}
	payloadDigest, err := cvAggregatePayloadDigestScalar(payload)
	if err != nil {
		t.Fatal(err)
	}
	header := &cvAggregateHeaderScalar{
		ContextDigest: contextDigest, ProposerID: context.OldRoster[0], PoolDigest: poolDigest,
		SelectionDigest: selectionDigest, AggregateDigest: aggregate.Digest, PayloadDigest: payloadDigest,
		APDBInstance: instance, APDBRoot: hashBytes([]byte("aggregate APDB root")),
	}
	if err := cvVerifyAggregateHeaderPayloadScalar(header, payload, aggregate); err != nil {
		t.Fatal(err)
	}
	badHeader := *header
	badHeader.PayloadDigest = hashBytes([]byte("wrong payload"))
	if err := cvVerifyAggregateHeaderPayloadScalar(&badHeader, payload, aggregate); err == nil {
		t.Fatal("accepted aggregate header with wrong payload digest")
	}

	reordered := append([]*cvLeafScalar(nil), leaves...)
	reordered[0], reordered[1] = reordered[1], reordered[0]
	if _, err := cvAVerScalar(payload, reordered, context, params, receivers, validators); err == nil {
		t.Fatal("accepted aggregate payload for reordered selected components")
	}
	duplicate := append([]*cvLeafScalar(nil), leaves...)
	duplicate[1] = duplicate[0]
	if _, err := cvAggScalar(duplicate, context, params, receivers, validators); err == nil {
		t.Fatal("accepted duplicate aggregate dealer")
	}
	if _, err := cvDecodeAggregateScalar(append(append([]byte(nil), payload...), 0), context, params); err == nil {
		t.Fatal("accepted aggregate payload with trailing bytes")
	}
	badEvaluation := *decoded
	badEvaluation.Components = append([]cvAggregateComponentScalar(nil), decoded.Components...)
	badEvaluation.CoefficientCommitments = append([]bls12381.G1Affine(nil), decoded.CoefficientCommitments...)
	badEvaluation.Receivers = append([]cvAggregateReceiverScalar(nil), decoded.Receivers...)
	badEvaluation.Receivers[0] = decoded.Receivers[0]
	badEvaluation.Receivers[0].Evaluation.Add(&badEvaluation.Receivers[0].Evaluation, &genG1)
	badUnsigned, err := cvAggregateScalarUnsignedCanonicalBytesAfterValidation(&badEvaluation, context, params)
	if err != nil {
		t.Fatal(err)
	}
	badEvaluation.Digest = hashBytes([]byte(cvAggregateDigestScalarDomain), badUnsigned)
	badWire, err := cvAggregateScalarCanonicalBytesAfterValidation(&badEvaluation, context, params)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cvDecodeAggregateScalar(badWire, context, params); err == nil {
		t.Fatal("decoded aggregate accepted a digest-resigned evaluation mutation")
	}
	mutatedLeaf := *leaves[0]
	mutatedLeaf.Digest = append([]byte(nil), leaves[0].Digest...)
	mutatedLeaf.Digest[0] ^= 1
	badLeaves := append([]*cvLeafScalar(nil), leaves...)
	badLeaves[0] = &mutatedLeaf
	if _, err := cvAVerScalar(payload, badLeaves, context, params, receivers, validators); err == nil {
		t.Fatal("accepted aggregate with an invalid selected leaf")
	}
}

func TestCVScalarAggregateFitsEpochShardUpperBound(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real V2 aggregate sizing test in short mode")
	}
	first, context, receivers, validators := cvAllACKLeafScalarFixture(t)
	params, err := cvDeriveScalarParams(cvScalarParamsTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	leaves := []*cvLeafScalar{first}
	for i := 1; i < params.componentCount; i++ {
		leaves = append(leaves, cvBuildAllACKLeafForDealerScalar(t, context.OldRoster[i], context, receivers, validators))
	}
	aggregate, err := cvAggScalar(leaves, context, params, receivers, validators)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := cvAggregateScalarCanonicalBytes(aggregate, context, params)
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		t.Fatal(err)
	}
	if want := cvAggregateWireSizeScalar(context, params, chunks); len(payload) != want {
		t.Fatalf("aggregate V2 sizing mismatch: got=%d want=%d", len(payload), want)
	}
	shardBytes, err := cvEpochShardBytesUpperBoundScalar(
		context, params, receivers, validators, params.recoveryThreshold,
	)
	if err != nil {
		t.Fatal(err)
	}
	if 8+len(payload) > params.recoveryThreshold*shardBytes {
		t.Fatalf("aggregate exceeds epoch shard capacity: payload=%d shard=%d", len(payload), shardBytes)
	}
}

func cvBuildAllACKLeafForDealerScalar(
	t *testing.T, dealer int, context *cvLeafContextScalar,
	receivers *cvReceiverKeyMaterialScalar, validators *cvValidatorKeyMaterialScalar,
) *cvLeafScalar {
	t.Helper()
	count := context.SharingDegree + 1
	scalarCoefficients := make([]fr.Element, count)
	blindingCoefficients := make([]fr.Element, count)
	for i := 0; i < count; i++ {
		if _, err := scalarCoefficients[i].SetRandom(); err != nil {
			t.Fatal(err)
		}
		if _, err := blindingCoefficients[i].SetRandom(); err != nil {
			t.Fatal(err)
		}
	}
	commitments, coreProof, err := cvProveCoreScalar(context, dealer, scalarCoefficients, blindingCoefficients)
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := cvGenerateDealerSharedRandomnessScalar(chunks)
	if err != nil {
		t.Fatal(err)
	}
	offers := make([]*cvReceiverLaneOfferScalar, len(context.NewRoster))
	witnesses := make([]*cvDealerReceiverWitnessScalar, len(context.NewRoster))
	acks := make([]*cvACKEvidenceScalar, len(context.NewRoster))
	for i, receiverID := range context.NewRoster {
		index := i + 1
		scalar := cvEvaluateScalarPolynomialScalar(scalarCoefficients, index)
		blinding := cvEvaluateScalarPolynomialScalar(blindingCoefficients, index)
		offers[i], witnesses[i], err = cvEncryptReceiverLanesWithSharedRandomnessScalar(
			context, dealer, receiverID, index, &receivers.encryptionPublicKeys[i], scalar, blinding, shared,
		)
		if err != nil {
			t.Fatal(err)
		}
		acks[i], _, _, err = cvVerifyDecryptAndSignACKScalar(
			context, dealer, offers[i], &receivers.encryptionPublicKeys[i],
			receivers.localEncryptionSecrets[receiverID], receivers.identityPublicKeys[i],
			receivers.localIdentitySecrets[receiverID],
		)
		if err != nil {
			t.Fatal(err)
		}
	}
	blindingProof, err := cvProveBlindingScalar(context, dealer, offers, receivers.encryptionPublicKeys, witnesses)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := cvBuildAllACKLeafScalar(
		context, dealer, commitments, coreProof, offers, acks, blindingProof, receivers, validators,
	)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestCVAggregateScalarRejectsMismatchedSharedR(t *testing.T) {
	first, context, receivers, validators := cvAllACKLeafScalarFixture(t)
	params, err := cvDeriveScalarParams(cvScalarParamsTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	leaves := []*cvLeafScalar{first}
	for i := 1; i < params.componentCount; i++ {
		leaves = append(leaves, cvBuildAllACKLeafForDealerScalar(t, context.OldRoster[i], context, receivers, validators))
	}
	aggregate, err := cvAggScalar(leaves, context, params, receivers, validators)
	if err != nil {
		t.Fatal(err)
	}

	mismatchScalar := *aggregate
	mismatchScalar.Receivers = append([]cvAggregateReceiverScalar(nil), aggregate.Receivers...)
	mismatchScalar.Receivers[0].ScalarChunks = append([]cvElGamalCiphertext(nil), aggregate.Receivers[0].ScalarChunks...)
	mismatchScalar.Receivers[0].ScalarChunks[0].r.Add(&mismatchScalar.Receivers[0].ScalarChunks[0].r, &genG1)
	if _, err := cvAggregateScalarUnsignedCanonicalBytes(&mismatchScalar, context, params); err == nil {
		t.Fatal("aggregate encoder accepted mismatched ScalarChunks[0].r")
	}

	mismatchBlinding := *aggregate
	mismatchBlinding.Receivers = append([]cvAggregateReceiverScalar(nil), aggregate.Receivers...)
	mismatchBlinding.Receivers[0].Blinding.r.Add(&mismatchBlinding.Receivers[0].Blinding.r, &genG1)
	if _, err := cvAggregateScalarUnsignedCanonicalBytes(&mismatchBlinding, context, params); err == nil {
		t.Fatal("aggregate encoder accepted mismatched Blinding.r")
	}

	badLeaf := *leaves[0]
	badLeaf.Receivers = append([]cvLeafReceiverScalar(nil), leaves[0].Receivers...)
	badLeaf.Receivers[0].Offer = *cvClonePublicLaneOfferScalar(&leaves[0].Receivers[0].Offer)
	badLeaf.Receivers[0].Offer.ScalarChunks[0].r.Add(&badLeaf.Receivers[0].Offer.ScalarChunks[0].r, &genG1)
	badLeaves := append([]*cvLeafScalar(nil), leaves...)
	badLeaves[0] = &badLeaf
	if _, err := cvAggVerifiedScalar(badLeaves, context, params); err == nil {
		t.Fatal("cvAggVerifiedScalar accepted leaf with mismatched shared R")
	}
}

func TestCVScalarSharedRN64WireSizeBudget(t *testing.T) {
	const (
		n = 64
		f = 21
	)
	oldRoster := make([]int, n)
	newRoster := make([]int, n)
	for i := 0; i < n; i++ {
		oldRoster[i] = i
		newRoster[i] = n + i
	}
	cfg := Config{
		SID: "cv-shared-r-n64-budget", Epoch: 1,
		OldCommittee: oldRoster, NewCommittee: newRoster,
		OldFaults: f, NewFaults: f,
		CVProposerSampleSize: 10, CVValidatorSampleSize: 10,
	}
	params, err := cvDeriveScalarParams(cfg)
	if err != nil {
		t.Fatal(err)
	}
	context := &cvLeafContextScalar{
		SID: cfg.SID, Epoch: uint64(cfg.Epoch),
		OldRoster: oldRoster, NewRoster: newRoster,
		ReceiverRegistryDigest: hashBytes([]byte("cv-shared-r-n64-registry")),
		SharingDegree:          params.newShareDegree,
		Profile:                cvChunkProfile{chunkBits: cvDefaultScalarChunkBits, maxComponents: params.componentCount},
	}
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		t.Fatal(err)
	}
	leafBytes, err := cvLeafWireSizeScalar(context, chunks, 0)
	if err != nil {
		t.Fatal(err)
	}
	aggBytes := cvAggregateWireSizeScalar(context, params, chunks)
	if leafBytes > 85*1024 {
		t.Fatalf("n=64 all-ACK leaf wire size=%d exceeds 85 KB budget", leafBytes)
	}
	if aggBytes > 65*1024 {
		t.Fatalf("n=64 aggregate wire size=%d exceeds 65 KB budget", aggBytes)
	}
	t.Logf("shared-R n=64 (chunkBits=%d, chunks=%d): all_ack_leaf=%d bytes, aggregate=%d bytes",
		cvDefaultScalarChunkBits, chunks, leafBytes, aggBytes)
}
