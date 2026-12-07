package core

import (
	"math/big"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestCVFallbackLinkScalarBindsCommitmentsCiphertextsAndEvaluation(t *testing.T) {
	context, dealer, receiverID, receiverIndex, _, publicKey, scalar, blinding := cvReceiverLanesScalarFixture(t)
	offer, witness, err := cvEncryptReceiverLanesScalar(
		context, dealer, receiverID, receiverIndex, &publicKey, scalar, blinding,
	)
	if err != nil {
		t.Fatal(err)
	}
	proof, local, err := cvProveFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{offer}, []bls12381.G1Affine{publicKey},
		[]*cvDealerReceiverWitnessScalar{witness},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(local.Blindings) != len(proof.DigitCommitments) {
		t.Fatal("fallback range witness does not match digit commitments")
	}
	if err := cvVerifyFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{offer}, []bls12381.G1Affine{publicKey}, proof,
	); err != nil {
		t.Fatal(err)
	}
	wire, err := cvFallbackLinkProofScalarCanonicalBytes(proof, context, 1)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := cvDecodeFallbackLinkProofScalar(wire, context, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := cvVerifyFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{offer}, []bls12381.G1Affine{publicKey}, decoded,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := cvDecodeFallbackLinkProofScalar(append(append([]byte(nil), wire...), 0), context, 1); err == nil {
		t.Fatal("accepted fallback-link proof with trailing bytes")
	}

	badCommitment := *proof
	badCommitment.DigitCommitments = append([]bls12381.G1Affine(nil), proof.DigitCommitments...)
	badCommitment.DigitCommitments[0].Add(&badCommitment.DigitCommitments[0], &genG1)
	if err := cvVerifyFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{offer}, []bls12381.G1Affine{publicKey}, &badCommitment,
	); err == nil {
		t.Fatal("accepted mutated fallback digit commitment")
	}
	badResponse := *proof
	badResponse.DigitResponses = append([]fr.Element(nil), proof.DigitResponses...)
	var one fr.Element
	one.SetOne()
	badResponse.DigitResponses[0].Add(&badResponse.DigitResponses[0], &one)
	if err := cvVerifyFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{offer}, []bls12381.G1Affine{publicKey}, &badResponse,
	); err == nil {
		t.Fatal("accepted mutated fallback digit response")
	}
	badChallenge := *proof
	badChallenge.Challenge.Add(&badChallenge.Challenge, &one)
	if err := cvVerifyFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{offer}, []bls12381.G1Affine{publicKey}, &badChallenge,
	); err == nil {
		t.Fatal("accepted mutated fallback challenge")
	}
	badScalarCoinResp := *proof
	badScalarCoinResp.ScalarCoinResponses = append([]fr.Element(nil), proof.ScalarCoinResponses...)
	badScalarCoinResp.ScalarCoinResponses[0].Add(&badScalarCoinResp.ScalarCoinResponses[0], &one)
	if err := cvVerifyFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{offer}, []bls12381.G1Affine{publicKey}, &badScalarCoinResp,
	); err == nil {
		t.Fatal("accepted mutated fallback scalar coin response")
	}
	badBlindingCoinResp := *proof
	badBlindingCoinResp.BlindingCoinResponse.Add(&badBlindingCoinResp.BlindingCoinResponse, &one)
	if err := cvVerifyFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{offer}, []bls12381.G1Affine{publicKey}, &badBlindingCoinResp,
	); err == nil {
		t.Fatal("accepted mutated fallback blinding coin response")
	}
	badDigitBlindResp := *proof
	badDigitBlindResp.DigitBlindResponses = append([]fr.Element(nil), proof.DigitBlindResponses...)
	badDigitBlindResp.DigitBlindResponses[0].Add(&badDigitBlindResp.DigitBlindResponses[0], &one)
	if err := cvVerifyFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{offer}, []bls12381.G1Affine{publicKey}, &badDigitBlindResp,
	); err == nil {
		t.Fatal("accepted mutated fallback digit blinding response")
	}
	badBlindingShareResp := *proof
	badBlindingShareResp.BlindingShareResponses = append([]fr.Element(nil), proof.BlindingShareResponses...)
	badBlindingShareResp.BlindingShareResponses[0].Add(&badBlindingShareResp.BlindingShareResponses[0], &one)
	if err := cvVerifyFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{offer}, []bls12381.G1Affine{publicKey}, &badBlindingShareResp,
	); err == nil {
		t.Fatal("accepted mutated fallback blinding share response")
	}
	badOffer := *cvCloneReceiverLaneOfferScalar(offer)
	badOffer.ScalarChunks[0].c.Add(&badOffer.ScalarChunks[0].c, &genG1)
	if err := cvVerifyFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{&badOffer}, []bls12381.G1Affine{publicKey}, proof,
	); err == nil {
		t.Fatal("replayed fallback-link proof after ciphertext mutation")
	}
	badBlinding := *cvCloneReceiverLaneOfferScalar(offer)
	badBlinding.Blinding.c.Add(&badBlinding.Blinding.c, &genG1)
	if err := cvVerifyFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{&badBlinding}, []bls12381.G1Affine{publicKey}, proof,
	); err == nil {
		t.Fatal("replayed fallback-link proof after blinding ciphertext mutation")
	}
	badEvaluation := *cvCloneReceiverLaneOfferScalar(offer)
	badEvaluation.Evaluation.Add(&badEvaluation.Evaluation, &genG1)
	if err := cvVerifyFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{&badEvaluation}, []bls12381.G1Affine{publicKey}, proof,
	); err == nil {
		t.Fatal("replayed fallback-link proof after evaluation mutation")
	}
	if err := cvVerifyFallbackLinkScalar(
		context, 99, []*cvReceiverLaneOfferScalar{offer}, []bls12381.G1Affine{publicKey}, proof,
	); err == nil {
		t.Fatal("accepted fallback-link proof for a dealer outside the old roster")
	}
}

func TestCVFallbackLinkScalarDoesNotMasqueradeAsRangeProof(t *testing.T) {
	context, dealer, receiverID, receiverIndex, _, publicKey, scalar, blinding := cvReceiverLanesScalarFixture(t)
	offer, witness, err := cvEncryptReceiverLanesScalar(
		context, dealer, receiverID, receiverIndex, &publicKey, scalar, blinding,
	)
	if err != nil {
		t.Fatal(err)
	}
	base, _, _, err := cvProfile(context.Profile)
	if err != nil {
		t.Fatal(err)
	}
	oldDigit := witness.ScalarDigits[0]
	witness.ScalarDigits[0] = base
	var outOfRangePoint bls12381.G1Affine
	outOfRangePoint.ScalarMultiplication(&genG1, new(big.Int).SetUint64(base))
	offer.ScalarChunks[0], err = cvEncryptPoint(&publicKey, &outOfRangePoint, witness.ScalarCoins[0])
	if err != nil {
		t.Fatal(err)
	}
	delta := new(big.Int).SetUint64(base - oldDigit)
	var deltaPoint bls12381.G1Affine
	deltaPoint.ScalarMultiplication(&genG1, delta)
	offer.Evaluation.Add(&offer.Evaluation, &deltaPoint)
	proof, _, err := cvProveFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{offer}, []bls12381.G1Affine{publicKey},
		[]*cvDealerReceiverWitnessScalar{witness},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := cvVerifyFallbackLinkScalar(
		context, dealer, []*cvReceiverLaneOfferScalar{offer}, []bls12381.G1Affine{publicKey}, proof,
	); err != nil {
		t.Fatalf("link proof incorrectly enforced the missing range relation: %v", err)
	}
}

func TestCVFallbackLinkScalarMultiReceiverSharedRAndWireSize(t *testing.T) {
	oldRoster := make([]int, 64)
	newRoster := make([]int, 64)
	for i := range oldRoster {
		oldRoster[i] = i
		newRoster[i] = 64 + i
	}
	context := &cvLeafContextScalar{
		SID: "cv-fallback-link-c3-n64", Epoch: 1,
		OldRoster: oldRoster, NewRoster: newRoster,
		ReceiverRegistryDigest: hashBytes([]byte("cv-fallback-link-c3-n64-registry")),
		SharingDegree:          42,
		Profile:                cvChunkProfile{chunkBits: 16, maxComponents: 1},
	}
	dealer := oldRoster[0]
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := cvGenerateDealerSharedRandomnessScalar(chunks)
	if err != nil {
		t.Fatal(err)
	}
	const fallbackCount = 9
	offers := make([]*cvReceiverLaneOfferScalar, fallbackCount)
	pks := make([]bls12381.G1Affine, fallbackCount)
	witnesses := make([]*cvDealerReceiverWitnessScalar, fallbackCount)
	for i := 0; i < fallbackCount; i++ {
		var sec, sVal, bVal fr.Element
		if _, err := sec.SetRandom(); err != nil {
			t.Fatal(err)
		}
		if _, err := sVal.SetRandom(); err != nil {
			t.Fatal(err)
		}
		if _, err := bVal.SetRandom(); err != nil {
			t.Fatal(err)
		}
		pks[i], err = cvReceiverPublicKey(sec)
		if err != nil {
			t.Fatal(err)
		}
		offers[i], witnesses[i], err = cvEncryptReceiverLanesWithSharedRandomnessScalar(
			context, dealer, newRoster[i], i+1, &pks[i], sVal, bVal, shared,
		)
		if err != nil {
			t.Fatal(err)
		}
	}

	proof, _, err := cvProveFallbackLinkScalar(context, dealer, offers, pks, witnesses)
	if err != nil {
		t.Fatal(err)
	}
	if err := cvVerifyFallbackLinkScalar(context, dealer, offers, pks, proof); err != nil {
		t.Fatal(err)
	}
	linkWire, err := cvFallbackLinkProofScalarCanonicalBytes(proof, context, fallbackCount)
	if err != nil {
		t.Fatal(err)
	}
	decodedLink, err := cvDecodeFallbackLinkProofScalar(linkWire, context, fallbackCount)
	if err != nil {
		t.Fatal(err)
	}
	if err := cvVerifyFallbackLinkScalar(context, dealer, offers, pks, decodedLink); err != nil {
		t.Fatal(err)
	}

	total := fallbackCount * chunks
	wantLinkBytes := cvFramedWireSizeScalar(len(cvFallbackLinkWireDomainScalar)) +
		fr.Bytes +
		cvPointVectorWireSizeScalar(total) +
		cvScalarVectorWireSizeScalar(chunks) +
		fr.Bytes +
		2*cvScalarVectorWireSizeScalar(total) +
		cvScalarVectorWireSizeScalar(fallbackCount)
	if len(linkWire) != wantLinkBytes {
		t.Fatalf("fallback-link wire size mismatch: got=%d want=%d", len(linkWire), wantLinkBytes)
	}
	t.Logf("b=16 n=64 |I|=9 fallback-link wire=%d bytes (%.1f bytes/fallback-receiver)",
		len(linkWire), float64(len(linkWire))/float64(fallbackCount))

	// Check full fallback evidence (link + range) exact match with cvFallbackEvidenceWireSizeScalar.
	subOffers := offers[:2]
	subPKs := pks[:2]
	subWitnesses := witnesses[:2]
	evidence, err := cvBuildFallbackEvidenceScalar(context, dealer, subOffers, subPKs, subWitnesses)
	if err != nil {
		t.Fatal(err)
	}
	if err := cvVerifyFallbackEvidenceScalar(context, dealer, subOffers, subPKs, evidence); err != nil {
		t.Fatal(err)
	}
	evidenceWire, err := cvFallbackEvidenceScalarCanonicalBytes(evidence, context)
	if err != nil {
		t.Fatal(err)
	}
	wantEvidenceBytes, err := cvFallbackEvidenceWireSizeScalar(context, chunks, len(subOffers))
	if err != nil || len(evidenceWire) != wantEvidenceBytes {
		t.Fatalf("fallback evidence wire size mismatch: got=%d want=%d err=%v", len(evidenceWire), wantEvidenceBytes, err)
	}

	// Negative tests: mismatched ScalarCoins / BlindingCoin in witnesses.
	one := fr.One()
	badCoinWitness := *witnesses[1]
	badCoinWitness.ScalarCoins = append([]fr.Element(nil), witnesses[1].ScalarCoins...)
	badCoinWitness.ScalarCoins[0].Add(&badCoinWitness.ScalarCoins[0], &one)
	if _, _, err := cvProveFallbackLinkScalar(
		context, dealer, offers, pks, append([]*cvDealerReceiverWitnessScalar{witnesses[0], &badCoinWitness}, witnesses[2:]...),
	); err == nil {
		t.Fatal("prover accepted mismatched ScalarCoins across fallback receivers")
	}

	badBlindCoinWitness := *witnesses[1]
	badBlindCoinWitness.BlindingCoin.Add(&badBlindCoinWitness.BlindingCoin, &one)
	if _, _, err := cvProveFallbackLinkScalar(
		context, dealer, offers, pks, append([]*cvDealerReceiverWitnessScalar{witnesses[0], &badBlindCoinWitness}, witnesses[2:]...),
	); err == nil {
		t.Fatal("prover accepted mismatched BlindingCoin across fallback receivers")
	}

	// Negative tests: mismatched shared ScalarChunks[0].r or Blinding.r in offers.
	badScalarROffer := *cvCloneReceiverLaneOfferScalar(offers[1])
	badScalarROffer.ScalarChunks[0].r.Add(&badScalarROffer.ScalarChunks[0].r, &genG1)
	badScalarROffers := append([]*cvReceiverLaneOfferScalar{offers[0], &badScalarROffer}, offers[2:]...)
	if _, _, err := cvProveFallbackLinkScalar(context, dealer, badScalarROffers, pks, witnesses); err == nil {
		t.Fatal("prover accepted mismatched ScalarChunks[0].r across fallback receivers")
	}
	if err := cvVerifyFallbackLinkScalar(context, dealer, badScalarROffers, pks, proof); err == nil {
		t.Fatal("verifier accepted mismatched ScalarChunks[0].r across fallback receivers")
	}

	badBlindROffer := *cvCloneReceiverLaneOfferScalar(offers[1])
	badBlindROffer.Blinding.r.Add(&badBlindROffer.Blinding.r, &genG1)
	badBlindROffers := append([]*cvReceiverLaneOfferScalar{offers[0], &badBlindROffer}, offers[2:]...)
	if _, _, err := cvProveFallbackLinkScalar(context, dealer, badBlindROffers, pks, witnesses); err == nil {
		t.Fatal("prover accepted mismatched Blinding.r across fallback receivers")
	}
	if err := cvVerifyFallbackLinkScalar(context, dealer, badBlindROffers, pks, proof); err == nil {
		t.Fatal("verifier accepted mismatched Blinding.r across fallback receivers")
	}
}
