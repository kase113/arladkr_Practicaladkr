package core

import (
	"bytes"
	"fmt"
	"math/big"
	"math/rand"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func cvReceiverLanesScalarFixture(
	t *testing.T,
) (*cvLeafContextScalar, int, int, int, fr.Element, bls12381.G1Affine, fr.Element, fr.Element) {
	t.Helper()
	context, coefficients, blindings := cvCoreProofScalarFixture(t)
	dealer := context.OldRoster[0]
	receiverID := context.NewRoster[1]
	receiverIndex := 2
	var receiverSecret fr.Element
	if _, err := receiverSecret.SetRandom(); err != nil {
		t.Fatal(err)
	}
	receiverPublic, err := cvReceiverPublicKey(receiverSecret)
	if err != nil {
		t.Fatal(err)
	}
	return context, dealer, receiverID, receiverIndex, receiverSecret, receiverPublic, coefficients[0], blindings[0]
}

func TestCVReceiverLanesScalarUseScalarChunksAndGroupBlinding(t *testing.T) {
	context, dealer, receiverID, receiverIndex, secret, publicKey, scalar, blinding := cvReceiverLanesScalarFixture(t)
	offer, witness, err := cvEncryptReceiverLanesScalar(
		context, dealer, receiverID, receiverIndex, &publicKey, scalar, blinding,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := cvVerifyOwnershipScalar(context, dealer, offer, &publicKey); err != nil {
		t.Fatalf("verify V2 ownership proof: %v", err)
	}
	recoveredScalar, recoveredBlinding, err := cvVerifyAndDecryptReceiverLanesScalar(
		context, dealer, offer, &publicKey, secret,
	)
	if err != nil {
		t.Fatal(err)
	}
	h, err := cvPedersenBase()
	if err != nil {
		t.Fatal(err)
	}
	wantBlinding := cvPointTimes(&h, &blinding)
	if !recoveredScalar.Equal(&scalar) || !recoveredBlinding.Equal(&wantBlinding) {
		t.Fatal("scalar/group decryption did not recover the Pedersen opening")
	}
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		t.Fatal(err)
	}
	if len(offer.ScalarChunks) != chunks || len(witness.ScalarCoins) != chunks ||
		!cvValidCiphertext(&offer.Blinding) {
		t.Fatal("V2 offer is not exactly scalar chunks plus one blinding ciphertext")
	}
	seenCoins := make(map[[bls12381.SizeOfG1AffineCompressed]byte]struct{})
	for chunk := range offer.ScalarChunks {
		key := cvPointKey(&offer.ScalarChunks[chunk].r)
		if _, duplicate := seenCoins[key]; duplicate {
			t.Fatal("V2 scalar chunks reused an encryption coin")
		}
		seenCoins[key] = struct{}{}
	}
	if _, duplicate := seenCoins[cvPointKey(&offer.Blinding.r)]; duplicate {
		t.Fatal("V2 blinding ciphertext reused a scalar encryption coin")
	}
}

func TestCVReceiverLanesScalarDecodedPathStillVerifiesOwnershipEquations(t *testing.T) {
	context, dealer, receiverID, receiverIndex, secret, publicKey, scalar, blinding := cvReceiverLanesScalarFixture(t)
	offer, _, err := cvEncryptReceiverLanesScalar(
		context, dealer, receiverID, receiverIndex, &publicKey, scalar, blinding,
	)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := cvReceiverLaneOfferScalarCanonicalBytesAfterValidation(context, dealer, offer)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := cvDecodeReceiverLaneOfferBeforeVerificationScalar(
		wire, context, dealer, receiverID, receiverIndex, &publicKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := cvVerifyAndDecryptReceiverLanesAfterPointDecodingScalar(
		context, dealer, decoded, &publicKey, secret,
	); err != nil {
		t.Fatalf("decoded receiver lane verification failed: %v", err)
	}

	badProof := *decoded
	badProof.Ownership = cvCloneOwnershipProofScalar(&decoded.Ownership)
	one := fr.One()
	badProof.Ownership.BlindingShareResponse.Add(&badProof.Ownership.BlindingShareResponse, &one)
	if _, _, err := cvVerifyAndDecryptReceiverLanesAfterPointDecodingScalar(
		context, dealer, &badProof, &publicKey, secret,
	); err == nil {
		t.Fatal("decoded receiver path accepted a mutated ownership response")
	}

	badCiphertext := *decoded
	badCiphertext.ScalarChunks = append([]cvElGamalCiphertext(nil), decoded.ScalarChunks...)
	badCiphertext.ScalarChunks[0].c.Add(&badCiphertext.ScalarChunks[0].c, &genG1)
	if _, _, err := cvVerifyAndDecryptReceiverLanesAfterPointDecodingScalar(
		context, dealer, &badCiphertext, &publicKey, secret,
	); err == nil {
		t.Fatal("decoded receiver path accepted a ciphertext mutation")
	}
}

func TestCVOwnershipProofScalarRejectsCiphertextEvaluationAndBindingMutations(t *testing.T) {
	context, dealer, receiverID, receiverIndex, _, publicKey, scalar, blinding := cvReceiverLanesScalarFixture(t)
	offer, _, err := cvEncryptReceiverLanesScalar(
		context, dealer, receiverID, receiverIndex, &publicKey, scalar, blinding,
	)
	if err != nil {
		t.Fatal(err)
	}

	badCiphertext := *offer
	badCiphertext.ScalarChunks = append([]cvElGamalCiphertext(nil), offer.ScalarChunks...)
	badCiphertext.ScalarChunks[0].c.Add(&badCiphertext.ScalarChunks[0].c, &genG1)
	if err := cvVerifyOwnershipScalar(context, dealer, &badCiphertext, &publicKey); err == nil {
		t.Fatal("accepted ownership proof after ciphertext mutation")
	}
	badBlinding := *offer
	badBlinding.Blinding.c.Add(&badBlinding.Blinding.c, &genG1)
	if err := cvVerifyOwnershipScalar(context, dealer, &badBlinding, &publicKey); err == nil {
		t.Fatal("accepted ownership proof after blinding ciphertext mutation")
	}

	badEvaluation := *offer
	badEvaluation.Evaluation.Add(&badEvaluation.Evaluation, &genG1)
	if err := cvVerifyOwnershipScalar(context, dealer, &badEvaluation, &publicKey); err == nil {
		t.Fatal("accepted ownership proof after evaluation mutation")
	}
	if err := cvVerifyOwnershipScalar(context, dealer+1, offer, &publicKey); err == nil {
		t.Fatal("accepted ownership proof under another dealer")
	}
	badReceiver := *offer
	badReceiver.ReceiverID = context.NewRoster[0]
	if err := cvVerifyOwnershipScalar(context, dealer, &badReceiver, &publicKey); err == nil {
		t.Fatal("accepted ownership proof under a mismatched receiver binding")
	}
	badIndex := *offer
	badIndex.ReceiverIndex = 1
	if err := cvVerifyOwnershipScalar(context, dealer, &badIndex, &publicKey); err == nil {
		t.Fatal("accepted ownership proof under another receiver index")
	}
	badContext := *context
	badContext.ReceiverRegistryDigest = append([]byte(nil), context.ReceiverRegistryDigest...)
	badContext.ReceiverRegistryDigest[0] ^= 1
	if err := cvVerifyOwnershipScalar(&badContext, dealer, offer, &publicKey); err == nil {
		t.Fatal("accepted ownership proof under another receiver registry")
	}
	badProof := *offer
	badProof.Ownership = cvCloneOwnershipProofScalar(&offer.Ownership)
	var one fr.Element
	one.SetOne()
	badProof.Ownership.BlindingShareResponse.Add(&badProof.Ownership.BlindingShareResponse, &one)
	if err := cvVerifyOwnershipScalar(context, dealer, &badProof, &publicKey); err == nil {
		t.Fatal("accepted mutated blinding-share ownership response")
	}

	var wrongSecret fr.Element
	if _, err := wrongSecret.SetRandom(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cvVerifyAndDecryptReceiverLanesScalar(context, dealer, offer, &publicKey, wrongSecret); err == nil {
		t.Fatal("decrypted V2 lanes with a secret outside the receiver registry")
	}
}

func TestCVReceiverLanesScalarRejectOutOfRangeDigitAfterValidOwnershipProof(t *testing.T) {
	context, dealer, receiverID, receiverIndex, secret, publicKey, scalar, blinding := cvReceiverLanesScalarFixture(t)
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
	proof, err := cvProveOwnershipScalar(context, dealer, offer, &publicKey, witness)
	if err != nil {
		t.Fatal(err)
	}
	offer.Ownership = *proof
	if err := cvVerifyOwnershipScalar(context, dealer, offer, &publicKey); err != nil {
		t.Fatalf("ownership proof should not claim a range relation: %v", err)
	}
	if _, _, err := cvVerifyAndDecryptReceiverLanesScalar(context, dealer, offer, &publicKey, secret); err == nil {
		t.Fatal("accepted out-of-range V2 digit after valid ownership proof")
	}
}

func TestCVReceiverLanesScalarBatchedOfferMatchesScalarReference(t *testing.T) {
	context, dealer, receiverID, receiverIndex, secret, publicKey, scalar, blinding := cvReceiverLanesScalarFixture(t)
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		t.Fatal(err)
	}
	randomness := &cvReceiverLaneRandomnessScalar{
		scalarCoins: make([]fr.Element, chunks), coinNonces: make([]fr.Element, chunks),
		digitNonces: make([]fr.Element, chunks),
	}
	for chunk := 0; chunk < chunks; chunk++ {
		randomness.scalarCoins[chunk].SetUint64(uint64(chunk + 1))
		randomness.coinNonces[chunk].SetUint64(uint64(3*chunks + chunk))
		randomness.digitNonces[chunk].SetUint64(uint64(5*chunks + chunk))
	}
	randomness.blindingCoin.SetUint64(101)
	randomness.blindingCoinNonce.SetUint64(102)
	randomness.blindingShareNonce.SetUint64(103)
	offer, witness, err := cvComputeReceiverLaneOfferScalar(
		context, dealer, receiverID, receiverIndex, &publicKey, scalar, blinding, randomness,
	)
	if err != nil {
		t.Fatal(err)
	}
	h, err := cvPedersenBase()
	if err != nil {
		t.Fatal(err)
	}
	scalarMult := func(point *bls12381.G1Affine, value fr.Element) bls12381.G1Affine {
		var result bls12381.G1Affine
		result.ScalarMultiplication(point, value.BigInt(new(big.Int)))
		return result
	}
	for chunk := range offer.ScalarChunks {
		wantR := scalarMult(&genG1, randomness.scalarCoins[chunk])
		if !offer.ScalarChunks[chunk].r.Equal(&wantR) {
			t.Fatalf("chunk %d r mismatch", chunk)
		}
		digit := witness.ScalarDigits[chunk]
		wantDigit := scalarMult(&genG1, func() fr.Element { var d fr.Element; d.SetUint64(digit); return d }())
		wantShared := scalarMult(&publicKey, randomness.scalarCoins[chunk])
		wantC := cvPointSum(&wantShared, &wantDigit)
		if !offer.ScalarChunks[chunk].c.Equal(&wantC) {
			t.Fatalf("chunk %d c mismatch", chunk)
		}
		wantCoin := scalarMult(&genG1, randomness.coinNonces[chunk])
		if !offer.Ownership.ScalarCoinCommitments[chunk].Equal(&wantCoin) {
			t.Fatalf("chunk %d coin commitment mismatch", chunk)
		}
		wantDigitNonce := scalarMult(&genG1, randomness.digitNonces[chunk])
		wantCipher := cvPointSum(&wantDigitNonce, pointPtr(scalarMult(&publicKey, randomness.coinNonces[chunk])))
		if !offer.Ownership.ScalarCipherCommitments[chunk].Equal(&wantCipher) {
			t.Fatalf("chunk %d cipher commitment mismatch", chunk)
		}
	}
	wantBlindingR := scalarMult(&genG1, randomness.blindingCoin)
	if !offer.Blinding.r.Equal(&wantBlindingR) {
		t.Fatal("blinding r mismatch")
	}
	wantBlindingC := cvPointSum(
		pointPtr(scalarMult(&publicKey, randomness.blindingCoin)),
		pointPtr(cvPointTimes(&h, &blinding)),
	)
	if !offer.Blinding.c.Equal(&wantBlindingC) {
		t.Fatal("blinding c mismatch")
	}
	wantEvaluation := cvPointSum(pointPtr(scalarMult(&genG1, scalar)), pointPtr(cvPointTimes(&h, &blinding)))
	if !offer.Evaluation.Equal(&wantEvaluation) {
		t.Fatal("evaluation mismatch")
	}
	wantBlindingCoinCommitment := scalarMult(&genG1, randomness.blindingCoinNonce)
	if !offer.Ownership.BlindingCoinCommitment.Equal(&wantBlindingCoinCommitment) {
		t.Fatal("blinding coin commitment mismatch")
	}
	weightedDigitNonce, err := cvWeightedScalarScalar(randomness.digitNonces, context.Profile.chunkBits)
	if err != nil {
		t.Fatal(err)
	}
	hShare := cvPointTimes(&h, &randomness.blindingShareNonce)
	wantBlindingCipher := cvPointSum(
		pointPtr(scalarMult(&publicKey, randomness.blindingCoinNonce)), &hShare,
	)
	if !offer.Ownership.BlindingCipherCommitment.Equal(&wantBlindingCipher) {
		t.Fatal("blinding cipher commitment mismatch")
	}
	wantEvaluationCommitment := cvPointSum(pointPtr(scalarMult(&genG1, weightedDigitNonce)), &hShare)
	if !offer.Ownership.EvaluationCommitment.Equal(&wantEvaluationCommitment) {
		t.Fatal("ownership evaluation commitment mismatch")
	}
	if err := cvVerifyOwnershipScalar(context, dealer, offer, &publicKey); err != nil {
		t.Fatalf("batched offer does not verify: %v", err)
	}
	recoveredScalar, recoveredBlinding, err := cvVerifyAndDecryptReceiverLanesScalar(
		context, dealer, offer, &publicKey, secret,
	)
	if err != nil {
		t.Fatal(err)
	}
	wantOpening := cvPointTimes(&h, &blinding)
	if !recoveredScalar.Equal(&scalar) || !recoveredBlinding.Equal(&wantOpening) {
		t.Fatal("batched offer decryption did not recover the Pedersen opening")
	}
}

// cvEncryptReceiverLanesLegacyScalar preserves the pre-batching implementation for
// equivalence and performance comparison against cvComputeReceiverLaneOfferScalar.
func cvEncryptReceiverLanesLegacyScalar(
	context *cvLeafContextScalar, dealerID, receiverID, receiverIndex int,
	receiverPublicKey *bls12381.G1Affine, scalar, blinding fr.Element,
	randomness *cvReceiverLaneRandomnessScalar,
) (*cvReceiverLaneOfferScalar, *cvDealerReceiverWitnessScalar, error) {
	if err := cvValidateReceiverBindingScalar(context, receiverID, receiverIndex, receiverPublicKey); err != nil ||
		dealerID < 0 || randomness == nil {
		return nil, nil, fmt.Errorf("invalid CV V2 receiver lane input")
	}
	scalarDigits, err := cvScalarDigits(scalar, context.Profile)
	if err != nil {
		return nil, nil, err
	}
	h, err := cvPedersenBase()
	if err != nil {
		return nil, nil, err
	}
	offer := &cvReceiverLaneOfferScalar{
		ReceiverID: receiverID, ReceiverIndex: receiverIndex,
		ScalarChunks: make([]cvElGamalCiphertext, len(scalarDigits)),
	}
	witness := &cvDealerReceiverWitnessScalar{
		ScalarDigits: scalarDigits, ScalarCoins: make([]fr.Element, len(scalarDigits)), Blinding: blinding,
	}
	for chunk, digit := range witness.ScalarDigits {
		witness.ScalarCoins[chunk].Set(&randomness.scalarCoins[chunk])
		var digitPoint bls12381.G1Affine
		digitPoint.ScalarMultiplication(&genG1, new(big.Int).SetUint64(digit))
		offer.ScalarChunks[chunk] = cvEncryptPointAfterValidationScalar(
			receiverPublicKey, &digitPoint, witness.ScalarCoins[chunk],
		)
	}
	witness.BlindingCoin.Set(&randomness.blindingCoin)
	blindingPoint := cvPointTimes(&h, &blinding)
	offer.Blinding = cvEncryptPointAfterValidationScalar(receiverPublicKey, &blindingPoint, witness.BlindingCoin)
	offer.Evaluation = cvPointBaseAndTimes(&scalar, &h, &blinding)
	chunks := len(scalarDigits)
	proof := &cvOwnershipProofScalar{
		ScalarCoinCommitments:   make([]bls12381.G1Affine, chunks),
		ScalarCipherCommitments: make([]bls12381.G1Affine, chunks),
		ScalarCoinResponses:     make([]fr.Element, chunks), ScalarDigitResponses: make([]fr.Element, chunks),
	}
	for chunk := 0; chunk < chunks; chunk++ {
		proof.ScalarCoinCommitments[chunk] = cvPointTimes(&genG1, &randomness.coinNonces[chunk])
		proof.ScalarCipherCommitments[chunk] = cvPointBaseAndTimes(
			&randomness.digitNonces[chunk], receiverPublicKey, &randomness.coinNonces[chunk],
		)
	}
	proof.BlindingCoinCommitment = cvPointTimes(&genG1, &randomness.blindingCoinNonce)
	proof.BlindingCipherCommitment = cvPointJointTimes(
		receiverPublicKey, &randomness.blindingCoinNonce, &h, &randomness.blindingShareNonce,
	)
	weightedDigitNonce, err := cvWeightedScalarScalar(randomness.digitNonces, context.Profile.chunkBits)
	if err != nil {
		return nil, nil, err
	}
	proof.EvaluationCommitment = cvPointBaseAndTimes(&weightedDigitNonce, &h, &randomness.blindingShareNonce)
	if err := cvFinishOwnershipProofScalar(
		context, dealerID, offer, receiverPublicKey, witness, proof,
		randomness.coinNonces, randomness.digitNonces,
		randomness.blindingCoinNonce, randomness.blindingShareNonce,
	); err != nil {
		return nil, nil, err
	}
	offer.Ownership = *proof
	return offer, witness, nil
}

func TestCVReceiverLanesScalarBatchedMatchesLegacyImplementation(t *testing.T) {
	context, dealer, receiverID, receiverIndex, _, publicKey, scalar, blinding := cvReceiverLanesScalarFixture(t)
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		t.Fatal(err)
	}
	randomness, err := cvGenerateReceiverLaneRandomnessScalar(chunks)
	if err != nil {
		t.Fatal(err)
	}
	batched, batchedWitness, err := cvComputeReceiverLaneOfferScalar(
		context, dealer, receiverID, receiverIndex, &publicKey, scalar, blinding, randomness,
	)
	if err != nil {
		t.Fatal(err)
	}
	legacy, legacyWitness, err := cvEncryptReceiverLanesLegacyScalar(
		context, dealer, receiverID, receiverIndex, &publicKey, scalar, blinding, randomness,
	)
	if err != nil {
		t.Fatal(err)
	}
	batchedWire, err := cvReceiverLaneOfferScalarCanonicalBytesAfterValidation(context, dealer, batched)
	if err != nil {
		t.Fatal(err)
	}
	legacyWire, err := cvReceiverLaneOfferScalarCanonicalBytesAfterValidation(context, dealer, legacy)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(batchedWire, legacyWire) {
		t.Fatal("batched and legacy receiver lane offers differ on the wire")
	}
	if len(batchedWitness.ScalarCoins) != len(legacyWitness.ScalarCoins) ||
		!batchedWitness.Blinding.Equal(&legacyWitness.Blinding) ||
		!batchedWitness.BlindingCoin.Equal(&legacyWitness.BlindingCoin) {
		t.Fatal("batched and legacy witnesses differ")
	}
	for chunk := range batchedWitness.ScalarCoins {
		if !batchedWitness.ScalarCoins[chunk].Equal(&legacyWitness.ScalarCoins[chunk]) {
			t.Fatalf("witness coin %d differs", chunk)
		}
	}
}

func TestCVScalarBoundedDLogBase16ACKAndAggregate(t *testing.T) {
	h, err := cvPedersenBase()
	if err != nil {
		t.Fatal(err)
	}
	pointFor := func(base *bls12381.G1Affine, v uint64) bls12381.G1Affine {
		var p bls12381.G1Affine
		p.ScalarMultiplication(base, new(big.Int).SetUint64(v))
		return p
	}
	rng := rand.New(rand.NewSource(20261207))

	t.Run("ack_bound_65535", func(t *testing.T) {
		const bound = uint64(65535)
		solver := cvNewBoundedDLogSolverForBaseScalar(&genG1, bound)
		if solver.step != 65536 || solver.maxGiant != 0 {
			t.Fatalf("unexpected ACK solver params: step=%d maxGiant=%d", solver.step, solver.maxGiant)
		}
		cases := []uint64{0, 1, 2, 255, 256, 65534, 65535}
		for i := 0; i < 16; i++ {
			cases = append(cases, uint64(rng.Intn(65536)))
		}
		for _, want := range cases {
			p := pointFor(&genG1, want)
			got, ok := solver.solve(&p)
			if !ok || got != want {
				t.Fatalf("solve(%d*G) = (%d, %v), want (%d, true)", want, got, ok, want)
			}
		}
		for _, bad := range []uint64{65536, 65537, 131072} {
			p := pointFor(&genG1, bad)
			if got, ok := solver.solve(&p); ok {
				t.Fatalf("solve(%d*G) unexpectedly succeeded with %d", bad, got)
			}
		}
		if got, ok := solver.solve(&h); ok {
			t.Fatalf("solve(H) unexpectedly succeeded with %d", got)
		}
		if got, ok := solver.solve(nil); ok {
			t.Fatalf("solve(nil) unexpectedly succeeded with %d", got)
		}
	})

	t.Run("aggregate_bound_n1024", func(t *testing.T) {
		const bound = uint64(342) * 65535
		solver := cvNewBoundedDLogSolverForBaseScalar(&genG1, bound)
		if solver.step != 65536 || solver.maxGiant != bound/65536 {
			t.Fatalf("unexpected aggregate solver params: step=%d maxGiant=%d", solver.step, solver.maxGiant)
		}
		cases := []uint64{0, 1, 65535, 65536, 65537, 100 * 65535, bound - 1, bound}
		for i := 0; i < 8; i++ {
			cases = append(cases, uint64(rng.Int63n(int64(bound)+1)))
		}
		for _, want := range cases {
			p := pointFor(&genG1, want)
			got, ok := solver.solve(&p)
			if !ok || got != want {
				t.Fatalf("solve(%d*G) = (%d, %v), want (%d, true)", want, got, ok, want)
			}
		}
		for _, bad := range []uint64{bound + 1, bound + 2, bound + 65536} {
			p := pointFor(&genG1, bad)
			if got, ok := solver.solve(&p); ok {
				t.Fatalf("solve(%d*G) unexpectedly succeeded with %d", bad, got)
			}
		}
		if got, ok := solver.solve(&h); ok {
			t.Fatalf("solve(H) unexpectedly succeeded with %d", got)
		}
	})

	t.Run("dynamic_fallback", func(t *testing.T) {
		small := cvNewBoundedDLogSolverForBaseScalar(&genG1, 254)
		for _, want := range []uint64{0, 1, 254} {
			p := pointFor(&genG1, want)
			if got, ok := small.solve(&p); !ok || got != want {
				t.Fatalf("small solver(%d) = (%d, %v)", want, got, ok)
			}
		}
		if p := pointFor(&genG1, 255); func() bool { _, ok := small.solve(&p); return ok }() {
			t.Fatal("small solver accepted 255 > bound 254")
		}

		nonGen := cvNewBoundedDLogSolverForBaseScalar(&h, 300)
		for _, want := range []uint64{0, 1, 299, 300} {
			p := pointFor(&h, want)
			if got, ok := nonGen.solve(&p); !ok || got != want {
				t.Fatalf("non-gen solver(%d) = (%d, %v)", want, got, ok)
			}
		}
		if p := pointFor(&h, 301); func() bool { _, ok := nonGen.solve(&p); return ok }() {
			t.Fatal("non-gen solver accepted 301 > bound 300")
		}
	})
}

func TestCVReceiverLanesScalarChunkBits16TableMatchesDecryption(t *testing.T) {
	baseCtx, dealer, receiverID, receiverIndex, secret, publicKey, scalar, blinding := cvReceiverLanesScalarFixture(t)
	ctx := *baseCtx
	ctx.Profile = cvChunkProfile{chunkBits: 16, maxComponents: 342}

	chunks, err := cvChunkCount(ctx.Profile)
	if err != nil {
		t.Fatal(err)
	}
	if chunks != 16 {
		t.Fatalf("expected 16 chunks for chunkBits=16, got %d", chunks)
	}
	randomness, err := cvGenerateReceiverLaneRandomnessScalar(chunks)
	if err != nil {
		t.Fatal(err)
	}
	offer, witness, err := cvComputeReceiverLaneOfferScalar(
		&ctx, dealer, receiverID, receiverIndex, &publicKey, scalar, blinding, randomness,
	)
	if err != nil {
		t.Fatal(err)
	}
	for chunk, digit := range witness.ScalarDigits {
		var wantDigit, wantShared, wantC bls12381.G1Affine
		wantDigit.ScalarMultiplication(&genG1, new(big.Int).SetUint64(digit))
		wantShared.ScalarMultiplication(&publicKey, randomness.scalarCoins[chunk].BigInt(new(big.Int)))
		wantC.Add(&wantShared, &wantDigit)
		if !offer.ScalarChunks[chunk].c.Equal(&wantC) {
			t.Fatalf("chunkBits=16 chunk %d ciphertext mismatch against reference ScalarMultiplication", chunk)
		}
	}
	if err := cvVerifyOwnershipScalar(&ctx, dealer, offer, &publicKey); err != nil {
		t.Fatalf("verify chunkBits=16 ownership proof: %v", err)
	}
	recoveredScalar, recoveredBlinding, err := cvVerifyAndDecryptReceiverLanesScalar(
		&ctx, dealer, offer, &publicKey, secret,
	)
	if err != nil {
		t.Fatalf("decrypt chunkBits=16 receiver lanes: %v", err)
	}
	h, err := cvPedersenBase()
	if err != nil {
		t.Fatal(err)
	}
	wantBlinding := cvPointTimes(&h, &blinding)
	if !recoveredScalar.Equal(&scalar) || !recoveredBlinding.Equal(&wantBlinding) {
		t.Fatal("chunkBits=16 decryption did not recover scalar/blinding")
	}
}

func TestCVDealerSharedRandomnessUsesFreshOwnershipNonces(t *testing.T) {
	ctx, dealer, rid0, idx0, sec0, pk0, s0, b0 := cvReceiverLanesScalarFixture(t)
	rid1 := ctx.NewRoster[0]
	idx1 := 1
	var sec1 fr.Element
	if _, err := sec1.SetRandom(); err != nil {
		t.Fatal(err)
	}
	pk1, err := cvReceiverPublicKey(sec1)
	if err != nil {
		t.Fatal(err)
	}
	var s1, b1 fr.Element
	if _, err := s1.SetRandom(); err != nil {
		t.Fatal(err)
	}
	if _, err := b1.SetRandom(); err != nil {
		t.Fatal(err)
	}
	chunks, err := cvChunkCount(ctx.Profile)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := cvGenerateDealerSharedRandomnessScalar(chunks)
	if err != nil {
		t.Fatal(err)
	}
	offer0, w0, err := cvEncryptReceiverLanesWithSharedRandomnessScalar(
		ctx, dealer, rid0, idx0, &pk0, s0, b0, shared,
	)
	if err != nil {
		t.Fatal(err)
	}
	offer1, w1, err := cvEncryptReceiverLanesWithSharedRandomnessScalar(
		ctx, dealer, rid1, idx1, &pk1, s1, b1, shared,
	)
	if err != nil {
		t.Fatal(err)
	}
	for chunk := 0; chunk < chunks; chunk++ {
		if !offer0.ScalarChunks[chunk].r.Equal(&offer1.ScalarChunks[chunk].r) {
			t.Fatalf("chunk %d R not shared across receivers", chunk)
		}
		if offer0.Ownership.ScalarCoinCommitments[chunk].Equal(&offer1.Ownership.ScalarCoinCommitments[chunk]) {
			t.Fatalf("chunk %d Schnorr coin commitment reused across receivers", chunk)
		}
	}
	if !offer0.Blinding.r.Equal(&offer1.Blinding.r) {
		t.Fatal("blinding R not shared across receivers")
	}
	if offer0.Ownership.BlindingCoinCommitment.Equal(&offer1.Ownership.BlindingCoinCommitment) {
		t.Fatal("blinding Schnorr coin commitment reused across receivers")
	}
	if !w0.BlindingCoin.Equal(&w1.BlindingCoin) {
		t.Fatal("witnesses did not preserve shared blinding coin")
	}
	gotS0, _, err := cvVerifyAndDecryptReceiverLanesScalar(ctx, dealer, offer0, &pk0, sec0)
	if err != nil || !gotS0.Equal(&s0) {
		t.Fatalf("decrypt shared-R offer0 failed: err=%v", err)
	}
	gotS1, _, err := cvVerifyAndDecryptReceiverLanesScalar(ctx, dealer, offer1, &pk1, sec1)
	if err != nil || !gotS1.Equal(&s1) {
		t.Fatalf("decrypt shared-R offer1 failed: err=%v", err)
	}
}
