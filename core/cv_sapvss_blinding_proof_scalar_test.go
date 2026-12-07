package core

import (
	"bytes"
	"compress/flate"
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestCVBlindingProofScalarProveVerifyAndCodec(t *testing.T) {
	leaf, context, receivers, _ := cvAllACKLeafScalarFixture(t)
	ackOffers := make([]*cvReceiverLaneOfferScalar, len(leaf.Receivers))
	for i := range leaf.Receivers {
		ackOffers[i] = &leaf.Receivers[i].Offer
	}
	if err := cvVerifyBlindingScalar(
		context, leaf.DealerID, ackOffers, receivers.encryptionPublicKeys, &leaf.BlindingProof,
	); err != nil {
		t.Fatalf("verify real blinding proof: %v", err)
	}
	wire, err := cvBlindingProofScalarCanonicalBytes(&leaf.BlindingProof, len(ackOffers))
	if err != nil {
		t.Fatal(err)
	}
	if want := cvBlindingProofWireSizeScalar(len(ackOffers)); len(wire) != want {
		t.Fatalf("blinding proof wire size=%d, want=%d", len(wire), want)
	}
	decoded, err := cvDecodeBlindingProofScalar(wire, len(ackOffers))
	if err != nil {
		t.Fatal(err)
	}
	if err := cvVerifyBlindingScalar(
		context, leaf.DealerID, ackOffers, receivers.encryptionPublicKeys, decoded,
	); err != nil {
		t.Fatalf("verify decoded blinding proof: %v", err)
	}
	if _, err := cvDecodeBlindingProofScalar(append(append([]byte(nil), wire...), 0), len(ackOffers)); err == nil {
		t.Fatal("accepted blinding proof with trailing bytes")
	}
}

func TestCVBlindingProofScalarRejectsMutations(t *testing.T) {
	leaf, context, receivers, _ := cvAllACKLeafScalarFixture(t)
	ackOffers := make([]*cvReceiverLaneOfferScalar, len(leaf.Receivers))
	for i := range leaf.Receivers {
		ackOffers[i] = &leaf.Receivers[i].Offer
	}
	one := fr.One()

	badChallenge := cvCloneBlindingProofScalar(&leaf.BlindingProof)
	badChallenge.Challenge.Add(&badChallenge.Challenge, &one)
	if err := cvVerifyBlindingScalar(context, leaf.DealerID, ackOffers, receivers.encryptionPublicKeys, &badChallenge); err == nil {
		t.Fatal("accepted blinding proof with mutated challenge")
	}

	badCoinResp := cvCloneBlindingProofScalar(&leaf.BlindingProof)
	badCoinResp.BlindingCoinResponse.Add(&badCoinResp.BlindingCoinResponse, &one)
	if err := cvVerifyBlindingScalar(context, leaf.DealerID, ackOffers, receivers.encryptionPublicKeys, &badCoinResp); err == nil {
		t.Fatal("accepted blinding proof with mutated coin response")
	}

	badShareResp := cvCloneBlindingProofScalar(&leaf.BlindingProof)
	badShareResp.BlindingShareResponses[0].Add(&badShareResp.BlindingShareResponses[0], &one)
	if err := cvVerifyBlindingScalar(context, leaf.DealerID, ackOffers, receivers.encryptionPublicKeys, &badShareResp); err == nil {
		t.Fatal("accepted blinding proof with mutated share response")
	}

	badCipherOffers := append([]*cvReceiverLaneOfferScalar(nil), ackOffers...)
	badCipher := cvClonePublicLaneOfferScalar(ackOffers[0])
	badCipher.Blinding.r.Add(&badCipher.Blinding.r, &genG1)
	badCipherOffers[0] = badCipher
	if err := cvVerifyBlindingScalar(context, leaf.DealerID, badCipherOffers, receivers.encryptionPublicKeys, &leaf.BlindingProof); err == nil {
		t.Fatal("accepted blinding proof with mismatched Blinding.r")
	}

	shiftedAllROffers := make([]*cvReceiverLaneOfferScalar, len(ackOffers))
	for i := range ackOffers {
		shifted := cvClonePublicLaneOfferScalar(ackOffers[i])
		shifted.Blinding.r.Add(&shifted.Blinding.r, &genG1)
		shiftedAllROffers[i] = shifted
	}
	if err := cvVerifyBlindingScalar(context, leaf.DealerID, shiftedAllROffers, receivers.encryptionPublicKeys, &leaf.BlindingProof); err == nil {
		t.Fatal("accepted blinding proof with globally shifted Blinding.r")
	}

	if err := cvVerifyBlindingScalar(context, leaf.DealerID+1, ackOffers, receivers.encryptionPublicKeys, &leaf.BlindingProof); err == nil {
		t.Fatal("accepted blinding proof for wrong dealerID")
	}

	badContext := *context
	badContext.Epoch++
	if err := cvVerifyBlindingScalar(&badContext, leaf.DealerID, ackOffers, receivers.encryptionPublicKeys, &leaf.BlindingProof); err == nil {
		t.Fatal("accepted blinding proof for wrong context")
	}

	swappedOffers := append([]*cvReceiverLaneOfferScalar(nil), ackOffers...)
	swappedOffers[0], swappedOffers[1] = swappedOffers[1], swappedOffers[0]
	if err := cvVerifyBlindingScalar(context, leaf.DealerID, swappedOffers, receivers.encryptionPublicKeys, &leaf.BlindingProof); err == nil {
		t.Fatal("accepted blinding proof with reordered offers")
	}
}

// TestCVBlindingProofScalarRejectsColludingGOffsetAttack verifies the [S1] fix:
// a corrupted dealer colluding with corrupted receiver u cannot smuggle a
// g^Delta factor into Blinding.c while reusing/re-signing an Ed25519 ACK to
// shift the scalar opening without breaking pi_bl / VerifyAPVSS.
func TestCVBlindingProofScalarRejectsColludingGOffsetAttack(t *testing.T) {
	leaf, context, receivers, validators := cvAllACKLeafScalarFixture(t)
	mutated := *leaf
	mutated.Receivers = append([]cvLeafReceiverScalar(nil), leaf.Receivers...)
	targetIdx := 0
	targetRID := context.NewRoster[targetIdx]

	// Shift offer[0].Blinding.c by g^{Delta} (representing h^{s^1} * g^{Delta}),
	// and shift ScalarChunks[0] downward accordingly to keep Evaluation constant;
	// colluding corrupted receiver signs a valid Ed25519 ACK over the shifted offer.
	shiftedOffer := *cvClonePublicLaneOfferScalar(&leaf.Receivers[targetIdx].Offer)
	shiftedOffer.Blinding.c.Add(&shiftedOffer.Blinding.c, &genG1)
	shiftedOffer.ScalarChunks[0].c.Sub(&shiftedOffer.ScalarChunks[0].c, &genG1)
	// Compute exact ACK statement over validated shiftedOffer and sign with receiver key:
	ackStmt, err := cvACKStatementAfterValidationScalar(context, leaf.DealerID, &shiftedOffer)
	if err != nil {
		t.Fatal(err)
	}
	idSec, ok := receivers.localIdentitySecrets[targetRID]
	if !ok {
		t.Fatal("missing test receiver identity secret")
	}
	forgedSig := ed25519.Sign(idSec, ackStmt)
	mutated.Receivers[targetIdx] = cvLeafReceiverScalar{
		Offer: shiftedOffer,
		ACK:   &cvACKEvidenceScalar{Signature: forgedSig},
	}

	// Re-sign dealer signature over the modified unsigned leaf.
	unsigned, err := cvLeafScalarUnsignedCanonicalBytesAfterValidation(&mutated, receivers)
	if err != nil {
		t.Fatal(err)
	}
	dealerSec, ok := validators.localSecrets[leaf.DealerID]
	if !ok {
		t.Fatal("missing dealer secret")
	}
	mutated.DealerSignature, err = cvSignValidatorScalar(
		dealerSec, cvDealerSignatureDomainScalar, hashBytes([]byte(cvDealerSignatureDomainScalar), unsigned),
	)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := cvLeafScalarCanonicalBytesAfterValidation(&mutated, receivers, validators)
	if err != nil {
		t.Fatal(err)
	}
	mutated.Digest = hashBytes([]byte(cvLeafDigestDomainScalar), wire)

	ackOffers := make([]*cvReceiverLaneOfferScalar, len(mutated.Receivers))
	for i := range mutated.Receivers {
		ackOffers[i] = &mutated.Receivers[i].Offer
	}
	if err := cvVerifyBlindingScalar(
		context, mutated.DealerID, ackOffers, receivers.encryptionPublicKeys, &mutated.BlindingProof,
	); err == nil {
		t.Fatal("pi_bl accepted g^Delta smuggled into Blinding.c")
	}
	if err := cvVerifyAPVSSScalar(&mutated, context, receivers, validators); err == nil {
		t.Fatal("VerifyAPVSS accepted colluding g^Delta shift attack")
	}
	if _, err := cvDecodeLeafScalar(wire, context, receivers, validators); err == nil {
		t.Fatal("DecodeLeaf accepted colluding g^Delta shift attack")
	}
}

func TestCVLeafScalarB1aLiveN64SizeAndVerifySpeed(t *testing.T) {
	const n = 64
	const f = 21
	oldRoster := make([]int, n)
	newRoster := make([]int, n)
	for i := 0; i < n; i++ {
		oldRoster[i] = i
		newRoster[i] = n + i
	}
	sid := "b1a-live-n64"
	keyRoot := t.TempDir()
	rPub := filepath.Join(keyRoot, "r-pub")
	rSec := filepath.Join(keyRoot, "r-sec")
	if err := cvGenerateReceiverRegistryScalar(rPub, rSec, sid, 1, newRoster); err != nil {
		t.Fatal(err)
	}
	receivers, err := cvLoadReceiverRegistryScalar(rPub, rSec, sid, 1, newRoster, newRoster)
	if err != nil {
		t.Fatal(err)
	}
	vPub := filepath.Join(keyRoot, "v-pub")
	vSec := filepath.Join(keyRoot, "v-sec")
	if err := cvGenerateValidatorRegistryScalar(vPub, vSec, sid, 1, oldRoster); err != nil {
		t.Fatal(err)
	}
	validators, err := cvLoadValidatorRegistryScalar(vPub, vSec, sid, 1, oldRoster, oldRoster)
	if err != nil {
		t.Fatal(err)
	}
	context := &cvLeafContextScalar{
		SID: sid, Epoch: 1, OldRoster: oldRoster, NewRoster: newRoster,
		ReceiverRegistryDigest: append([]byte(nil), receivers.registryDigest...),
		SharingDegree:          n - f - 1,
		Profile:                cvChunkProfile{chunkBits: 8, maxComponents: f + 1},
	}
	dealer := oldRoster[0]
	coeffCount := context.SharingDegree + 1
	scalarCoeffs := make([]fr.Element, coeffCount)
	blindCoeffs := make([]fr.Element, coeffCount)
	for i := 0; i < coeffCount; i++ {
		_, _ = scalarCoeffs[i].SetRandom()
		_, _ = blindCoeffs[i].SetRandom()
	}
	commitments, coreProof, err := cvProveCoreScalar(context, dealer, scalarCoeffs, blindCoeffs)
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
	offers := make([]*cvReceiverLaneOfferScalar, n)
	witnesses := make([]*cvDealerReceiverWitnessScalar, n)
	acks := make([]*cvACKEvidenceScalar, n)
	for i, rid := range newRoster {
		sVal := cvEvaluateScalarPolynomialScalar(scalarCoeffs, i+1)
		bVal := cvEvaluateScalarPolynomialScalar(blindCoeffs, i+1)
		offers[i], witnesses[i], err = cvEncryptReceiverLanesWithSharedRandomnessScalar(
			context, dealer, rid, i+1, &receivers.encryptionPublicKeys[i], sVal, bVal, shared,
		)
		if err != nil {
			t.Fatal(err)
		}
		acks[i], _, _, err = cvVerifyDecryptAndSignACKScalar(
			context, dealer, offers[i], &receivers.encryptionPublicKeys[i],
			receivers.localEncryptionSecrets[rid], receivers.identityPublicKeys[i],
			receivers.localIdentitySecrets[rid],
		)
		if err != nil {
			t.Fatal(err)
		}
	}
	tProveBl := time.Now()
	blindingProof, err := cvProveBlindingScalar(context, dealer, offers, receivers.encryptionPublicKeys, witnesses)
	if err != nil {
		t.Fatal(err)
	}
	proveBlDur := time.Since(tProveBl)

	leaf, wire, err := cvBuildLeafMaterialAfterValidationScalar(
		context, dealer, commitments, coreProof, offers, acks,
		&cvEvidencePartitionScalar{ACKReceiverIndices: func() []int {
			out := make([]int, n)
			for i := range out {
				out[i] = i + 1
			}
			return out
		}()},
		blindingProof, nil, receivers, validators,
	)
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, err := cvLeafWireSizeScalar(context, chunks, 0)
	if err != nil || len(wire) != wantBytes {
		t.Fatalf("live B1-a n64 wire=%d want=%d err=%v", len(wire), wantBytes, err)
	}
	if len(wire) >= 240000 {
		t.Fatalf("live B1-a n64 leaf too large: %d", len(wire))
	}

	tVerify := time.Now()
	if err := cvVerifyAPVSSScalar(leaf, context, receivers, validators); err != nil {
		t.Fatal(err)
	}
	verifyDur := time.Since(tVerify)

	tDecode := time.Now()
	decoded, err := cvDecodeLeafScalar(wire, context, receivers, validators)
	if err != nil {
		t.Fatal(err)
	}
	decodeDur := time.Since(tDecode)

	var defBuf bytes.Buffer
	w, err := flate.NewWriter(&defBuf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(wire)
	_ = w.Close()

	inst, err := cvAPDBInstanceDigestScalar("b1a-live-n64-apdb", []byte("n64"))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := cvAPDBEncodeScalar(inst, wire, f+1, n, len(wire))
	if err != nil {
		t.Fatal(err)
	}
	_, _, proofBytes, leafWireBytes, err := cvLeafExperimentMetricsFromWireScalar(decoded, wire, context)
	if err != nil || leafWireBytes != len(wire) {
		t.Fatalf("metrics error: %v", err)
	}
	t.Logf("b1a_live_n64 raw=%d deflate=%d apdb_shard=%d proof_bytes=%d prove_bl=%.2fms verify_apvss=%.2fms decode_and_verify=%.2fms",
		len(wire), defBuf.Len(), enc.shardBytes, proofBytes,
		float64(proveBlDur.Microseconds())/1000.0,
		float64(verifyDur.Microseconds())/1000.0,
		float64(decodeDur.Microseconds())/1000.0,
	)
}
