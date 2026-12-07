package core

import (
	"bytes"
	"fmt"
	"math"
	"math/big"
	"sync"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	cvOwnershipProofChallengeScalar = "ARL-CV-sAPVSS/v2-scalar-group/ownership-proof/challenge"
	cvBase16TableSizeScalar         = 1 << 16
)

type cvBase16TableScalar struct {
	points   []bls12381.G1Affine
	babies   map[[bls12381.SizeOfG1AffineCompressed]byte]uint64
	negGiant bls12381.G1Affine
}

var (
	cvBase16TableOnceScalar sync.Once
	cvBase16TableValScalar  cvBase16TableScalar
)

func cvGetBase16TableScalar() *cvBase16TableScalar {
	cvBase16TableOnceScalar.Do(func() {
		jac := make([]bls12381.G1Jac, cvBase16TableSizeScalar)
		jac[1].FromAffine(&genG1)
		for i := 2; i < cvBase16TableSizeScalar; i++ {
			jac[i] = jac[i-1]
			jac[i].AddMixed(&genG1)
		}
		points := bls12381.BatchJacobianToAffineG1(jac)
		babies := make(map[[bls12381.SizeOfG1AffineCompressed]byte]uint64, cvBase16TableSizeScalar)
		for j := range points {
			babies[cvPointKey(&points[j])] = uint64(j)
		}
		var giant, negGiant bls12381.G1Affine
		giant.Add(&points[cvBase16TableSizeScalar-1], &genG1)
		negGiant.Neg(&giant)
		cvBase16TableValScalar = cvBase16TableScalar{
			points:   points,
			babies:   babies,
			negGiant: negGiant,
		}
	})
	return &cvBase16TableValScalar
}

type cvOwnershipProofScalar struct {
	ScalarCoinCommitments    []bls12381.G1Affine
	ScalarCipherCommitments  []bls12381.G1Affine
	BlindingCoinCommitment   bls12381.G1Affine
	BlindingCipherCommitment bls12381.G1Affine
	EvaluationCommitment     bls12381.G1Affine
	ScalarCoinResponses      []fr.Element
	ScalarDigitResponses     []fr.Element
	BlindingCoinResponse     fr.Element
	BlindingShareResponse    fr.Element
}

type cvReceiverLaneOfferScalar struct {
	ReceiverID    int
	ReceiverIndex int
	Evaluation    bls12381.G1Affine
	ScalarChunks  []cvElGamalCiphertext
	Blinding      cvElGamalCiphertext
	Ownership     cvOwnershipProofScalar
}

type cvDealerReceiverWitnessScalar struct {
	ScalarDigits []uint64
	ScalarCoins  []fr.Element
	Blinding     fr.Element
	BlindingCoin fr.Element
}

// cvDealerSharedRandomnessScalar holds the Kurosawa multi-recipient ElGamal
// randomness shared across all receivers of one dealer's leaf, plus the
// precomputed g^r points so per-receiver encryption skips all base-G1 coins.
type cvDealerSharedRandomnessScalar struct {
	scalarCoins  []fr.Element
	blindingCoin fr.Element
	scalarR      []bls12381.G1Affine
	blindingR    bls12381.G1Affine
}

// cvLaneProofNoncesScalar holds per-receiver Schnorr nonces for P2P ownership
// proofs. These MUST be sampled freshly for every receiver even when ElGamal
// coins are shared.
type cvLaneProofNoncesScalar struct {
	coinNonces         []fr.Element
	digitNonces        []fr.Element
	blindingCoinNonce  fr.Element
	blindingShareNonce fr.Element
}

func cvGenerateDealerSharedRandomnessScalar(chunks int) (*cvDealerSharedRandomnessScalar, error) {
	if chunks <= 0 {
		return nil, fmt.Errorf("invalid CV V2 dealer shared randomness dimensions")
	}
	scalarCoins := make([]fr.Element, chunks)
	for chunk := 0; chunk < chunks; chunk++ {
		if _, err := scalarCoins[chunk].SetRandom(); err != nil {
			return nil, err
		}
	}
	var blindingCoin fr.Element
	if _, err := blindingCoin.SetRandom(); err != nil {
		return nil, err
	}
	scalars := make([]fr.Element, chunks+1)
	copy(scalars, scalarCoins)
	scalars[chunks] = blindingCoin
	points := bls12381.BatchScalarMultiplicationG1(&genG1, scalars)
	return &cvDealerSharedRandomnessScalar{
		scalarCoins:  scalarCoins,
		blindingCoin: blindingCoin,
		scalarR:      points[:chunks],
		blindingR:    points[chunks],
	}, nil
}

func cvGenerateFreshLaneNoncesScalar(chunks int) (*cvLaneProofNoncesScalar, error) {
	if chunks <= 0 {
		return nil, fmt.Errorf("invalid CV V2 lane proof nonce dimensions")
	}
	nonces := &cvLaneProofNoncesScalar{
		coinNonces:  make([]fr.Element, chunks),
		digitNonces: make([]fr.Element, chunks),
	}
	for chunk := 0; chunk < chunks; chunk++ {
		if _, err := nonces.coinNonces[chunk].SetRandom(); err != nil {
			return nil, err
		}
		if _, err := nonces.digitNonces[chunk].SetRandom(); err != nil {
			return nil, err
		}
	}
	if _, err := nonces.blindingCoinNonce.SetRandom(); err != nil {
		return nil, err
	}
	if _, err := nonces.blindingShareNonce.SetRandom(); err != nil {
		return nil, err
	}
	return nonces, nil
}

// cvReceiverLaneRandomnessScalar separates fresh randomness from the group math so
// both can be tested independently: generation order matches the historical
// unbatched path, and computation consumes the exact same scalars.
type cvReceiverLaneRandomnessScalar struct {
	scalarCoins        []fr.Element
	blindingCoin       fr.Element
	coinNonces         []fr.Element
	digitNonces        []fr.Element
	blindingCoinNonce  fr.Element
	blindingShareNonce fr.Element
}

func cvGenerateReceiverLaneRandomnessScalar(chunks int) (*cvReceiverLaneRandomnessScalar, error) {
	if chunks <= 0 {
		return nil, fmt.Errorf("invalid CV V2 receiver lane randomness dimensions")
	}
	randomness := &cvReceiverLaneRandomnessScalar{
		scalarCoins: make([]fr.Element, chunks),
		coinNonces:  make([]fr.Element, chunks),
		digitNonces: make([]fr.Element, chunks),
	}
	for chunk := 0; chunk < chunks; chunk++ {
		if _, err := randomness.scalarCoins[chunk].SetRandom(); err != nil {
			return nil, err
		}
	}
	if _, err := randomness.blindingCoin.SetRandom(); err != nil {
		return nil, err
	}
	for chunk := 0; chunk < chunks; chunk++ {
		if _, err := randomness.coinNonces[chunk].SetRandom(); err != nil {
			return nil, err
		}
		if _, err := randomness.digitNonces[chunk].SetRandom(); err != nil {
			return nil, err
		}
	}
	if _, err := randomness.blindingCoinNonce.SetRandom(); err != nil {
		return nil, err
	}
	if _, err := randomness.blindingShareNonce.SetRandom(); err != nil {
		return nil, err
	}
	return randomness, nil
}

func cvEncryptReceiverLanesScalar(
	context *cvLeafContextScalar, dealerID, receiverID, receiverIndex int,
	receiverPublicKey *bls12381.G1Affine, scalar, blinding fr.Element,
) (*cvReceiverLaneOfferScalar, *cvDealerReceiverWitnessScalar, error) {
	if err := cvValidateReceiverBindingScalar(context, receiverID, receiverIndex, receiverPublicKey); err != nil ||
		dealerID < 0 {
		return nil, nil, fmt.Errorf("invalid CV V2 receiver lane input")
	}
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		return nil, nil, err
	}
	shared, err := cvGenerateDealerSharedRandomnessScalar(chunks)
	if err != nil {
		return nil, nil, err
	}
	return cvEncryptReceiverLanesWithSharedRandomnessScalar(
		context, dealerID, receiverID, receiverIndex, receiverPublicKey, scalar, blinding, shared,
	)
}

func cvEncryptReceiverLanesWithSharedRandomnessScalar(
	context *cvLeafContextScalar, dealerID, receiverID, receiverIndex int,
	receiverPublicKey *bls12381.G1Affine, scalar, blinding fr.Element,
	shared *cvDealerSharedRandomnessScalar,
) (*cvReceiverLaneOfferScalar, *cvDealerReceiverWitnessScalar, error) {
	if err := cvValidateReceiverBindingScalar(context, receiverID, receiverIndex, receiverPublicKey); err != nil ||
		dealerID < 0 || shared == nil {
		return nil, nil, fmt.Errorf("invalid CV V2 receiver lane input")
	}
	scalarDigits, err := cvScalarDigits(scalar, context.Profile)
	if err != nil {
		return nil, nil, err
	}
	chunks := len(scalarDigits)
	if len(shared.scalarCoins) != chunks || len(shared.scalarR) != chunks {
		return nil, nil, fmt.Errorf("invalid CV V2 dealer shared randomness dimensions")
	}
	nonces, err := cvGenerateFreshLaneNoncesScalar(chunks)
	if err != nil {
		return nil, nil, err
	}
	h, err := cvPedersenBase()
	if err != nil {
		return nil, nil, err
	}
	var digitTable []bls12381.G1Affine
	if context.Profile.chunkBits == 16 {
		digitTable = cvGetBase16TableScalar().points
	} else {
		digitTable, err = cvDigitPointTable(context.Profile)
		if err != nil {
			return nil, nil, err
		}
	}
	weightedDigitNonce, err := cvWeightedScalarScalar(nonces.digitNonces, context.Profile.chunkBits)
	if err != nil {
		return nil, nil, err
	}
	// Generator batch skips shared ElGamal coin base-G1 multiplications.
	baseScalars := make([]fr.Element, 0, 2*chunks+3)
	baseScalars = append(baseScalars, nonces.coinNonces...)
	baseScalars = append(baseScalars, nonces.digitNonces...)
	baseScalars = append(baseScalars, nonces.blindingCoinNonce, weightedDigitNonce, scalar)
	// Receiver-key batch: chunk shared secrets, blinding shared secret, and
	// per-receiver ownership cipher commitments.
	keyScalars := make([]fr.Element, 0, 2*chunks+2)
	keyScalars = append(keyScalars, shared.scalarCoins...)
	keyScalars = append(keyScalars, shared.blindingCoin)
	keyScalars = append(keyScalars, nonces.coinNonces...)
	keyScalars = append(keyScalars, nonces.blindingCoinNonce)
	basePoints := bls12381.BatchScalarMultiplicationG1(&genG1, baseScalars)
	keyPoints := bls12381.BatchScalarMultiplicationG1(receiverPublicKey, keyScalars)
	offer := &cvReceiverLaneOfferScalar{
		ReceiverID: receiverID, ReceiverIndex: receiverIndex,
		ScalarChunks: make([]cvElGamalCiphertext, chunks),
	}
	witness := &cvDealerReceiverWitnessScalar{
		ScalarDigits: scalarDigits,
		ScalarCoins:  append([]fr.Element(nil), shared.scalarCoins...),
		Blinding:     blinding,
		BlindingCoin: shared.blindingCoin,
	}
	var digitInt big.Int
	for chunk, digit := range scalarDigits {
		var digitPoint bls12381.G1Affine
		if digitTable != nil {
			digitPoint = digitTable[digit]
		} else {
			digitInt.SetUint64(digit)
			digitPoint.ScalarMultiplication(&genG1, &digitInt)
		}
		offer.ScalarChunks[chunk].r = shared.scalarR[chunk]
		offer.ScalarChunks[chunk].c.Add(&keyPoints[chunk], &digitPoint)
	}
	hBlinding := cvPointTimes(&h, &blinding)
	offer.Blinding.r = shared.blindingR
	offer.Blinding.c.Add(&keyPoints[chunks], &hBlinding)
	offer.Evaluation.Add(&basePoints[2*chunks+2], &hBlinding)
	proof := &cvOwnershipProofScalar{
		ScalarCoinCommitments:   make([]bls12381.G1Affine, chunks),
		ScalarCipherCommitments: make([]bls12381.G1Affine, chunks),
		ScalarCoinResponses:     make([]fr.Element, chunks),
		ScalarDigitResponses:    make([]fr.Element, chunks),
	}
	for chunk := 0; chunk < chunks; chunk++ {
		proof.ScalarCoinCommitments[chunk] = basePoints[chunk]
		proof.ScalarCipherCommitments[chunk].Add(&basePoints[chunks+chunk], &keyPoints[chunks+1+chunk])
	}
	hShare := cvPointTimes(&h, &nonces.blindingShareNonce)
	proof.BlindingCoinCommitment = basePoints[2*chunks]
	proof.BlindingCipherCommitment.Add(&keyPoints[2*chunks+1], &hShare)
	proof.EvaluationCommitment.Add(&basePoints[2*chunks+1], &hShare)
	if err := cvFinishOwnershipProofScalar(
		context, dealerID, offer, receiverPublicKey, witness, proof,
		nonces.coinNonces, nonces.digitNonces,
		nonces.blindingCoinNonce, nonces.blindingShareNonce,
	); err != nil {
		return nil, nil, err
	}
	offer.Ownership = *proof
	return offer, witness, nil
}

// cvComputeReceiverLaneOfferScalar builds a lane offer using batched fixed-base multiplication.
func cvComputeReceiverLaneOfferScalar(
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
	chunks := len(scalarDigits)
	if len(randomness.scalarCoins) != chunks || len(randomness.coinNonces) != chunks ||
		len(randomness.digitNonces) != chunks {
		return nil, nil, fmt.Errorf("invalid CV V2 receiver lane randomness dimensions")
	}
	h, err := cvPedersenBase()
	if err != nil {
		return nil, nil, err
	}
	var digitTable []bls12381.G1Affine
	if context.Profile.chunkBits == 16 {
		digitTable = cvGetBase16TableScalar().points
	} else {
		digitTable, err = cvDigitPointTable(context.Profile)
		if err != nil {
			return nil, nil, err
		}
	}
	weightedDigitNonce, err := cvWeightedScalarScalar(randomness.digitNonces, context.Profile.chunkBits)
	if err != nil {
		return nil, nil, err
	}
	// Generator batch: chunk coins, blinding coin, ownership commitments,
	// weighted digit nonce, and the public evaluation commitment base.
	baseScalars := make([]fr.Element, 0, 3*chunks+4)
	baseScalars = append(baseScalars, randomness.scalarCoins...)
	baseScalars = append(baseScalars, randomness.blindingCoin)
	baseScalars = append(baseScalars, randomness.coinNonces...)
	baseScalars = append(baseScalars, randomness.digitNonces...)
	baseScalars = append(baseScalars, randomness.blindingCoinNonce, weightedDigitNonce, scalar)
	// Receiver-key batch: chunk shared secrets, blinding shared secret, and the
	// ownership cipher commitments.
	keyScalars := make([]fr.Element, 0, 2*chunks+2)
	keyScalars = append(keyScalars, randomness.scalarCoins...)
	keyScalars = append(keyScalars, randomness.blindingCoin)
	keyScalars = append(keyScalars, randomness.coinNonces...)
	keyScalars = append(keyScalars, randomness.blindingCoinNonce)
	basePoints := bls12381.BatchScalarMultiplicationG1(&genG1, baseScalars)
	keyPoints := bls12381.BatchScalarMultiplicationG1(receiverPublicKey, keyScalars)
	offer := &cvReceiverLaneOfferScalar{
		ReceiverID: receiverID, ReceiverIndex: receiverIndex,
		ScalarChunks: make([]cvElGamalCiphertext, chunks),
	}
	witness := &cvDealerReceiverWitnessScalar{
		ScalarDigits: scalarDigits, ScalarCoins: randomness.scalarCoins, Blinding: blinding,
		BlindingCoin: randomness.blindingCoin,
	}
	var digitInt big.Int
	for chunk, digit := range scalarDigits {
		var digitPoint bls12381.G1Affine
		if digitTable != nil {
			digitPoint = digitTable[digit]
		} else {
			digitInt.SetUint64(digit)
			digitPoint.ScalarMultiplication(&genG1, &digitInt)
		}
		offer.ScalarChunks[chunk].r = basePoints[chunk]
		offer.ScalarChunks[chunk].c.Add(&keyPoints[chunk], &digitPoint)
	}
	hBlinding := cvPointTimes(&h, &blinding)
	offer.Blinding.r = basePoints[chunks]
	offer.Blinding.c.Add(&keyPoints[chunks], &hBlinding)
	offer.Evaluation.Add(&basePoints[3*chunks+3], &hBlinding)
	proof := &cvOwnershipProofScalar{
		ScalarCoinCommitments:   make([]bls12381.G1Affine, chunks),
		ScalarCipherCommitments: make([]bls12381.G1Affine, chunks),
		ScalarCoinResponses:     make([]fr.Element, chunks), ScalarDigitResponses: make([]fr.Element, chunks),
	}
	for chunk := 0; chunk < chunks; chunk++ {
		proof.ScalarCoinCommitments[chunk] = basePoints[chunks+1+chunk]
		proof.ScalarCipherCommitments[chunk].Add(&basePoints[2*chunks+1+chunk], &keyPoints[chunks+1+chunk])
	}
	hShare := cvPointTimes(&h, &randomness.blindingShareNonce)
	proof.BlindingCoinCommitment = basePoints[3*chunks+1]
	proof.BlindingCipherCommitment.Add(&keyPoints[2*chunks+1], &hShare)
	proof.EvaluationCommitment.Add(&basePoints[3*chunks+2], &hShare)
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

func cvProveOwnershipScalar(
	context *cvLeafContextScalar, dealerID int, offer *cvReceiverLaneOfferScalar,
	receiverPublicKey *bls12381.G1Affine, witness *cvDealerReceiverWitnessScalar,
) (*cvOwnershipProofScalar, error) {
	return cvProveOwnershipModeScalar(context, dealerID, offer, receiverPublicKey, witness, true)
}

func cvProveOwnershipModeScalar(
	context *cvLeafContextScalar, dealerID int, offer *cvReceiverLaneOfferScalar,
	receiverPublicKey *bls12381.G1Affine, witness *cvDealerReceiverWitnessScalar, validateLane bool,
) (*cvOwnershipProofScalar, error) {
	var shapeErr error
	if validateLane {
		shapeErr = cvValidateLaneOfferShapeScalar(context, offer, receiverPublicKey)
	} else {
		shapeErr = cvValidateLaneOfferShapeAfterPointDecodingScalar(context, offer, receiverPublicKey)
	}
	if context == nil || shapeErr != nil || witness == nil {
		return nil, fmt.Errorf("invalid CV V2 ownership witness")
	}
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		return nil, err
	}
	proof := &cvOwnershipProofScalar{
		ScalarCoinCommitments:   make([]bls12381.G1Affine, chunks),
		ScalarCipherCommitments: make([]bls12381.G1Affine, chunks),
		ScalarCoinResponses:     make([]fr.Element, chunks), ScalarDigitResponses: make([]fr.Element, chunks),
	}
	coinNonces := make([]fr.Element, chunks)
	digitNonces := make([]fr.Element, chunks)
	var blindingCoinNonce, blindingShareNonce fr.Element
	h, err := cvPedersenBase()
	if err != nil {
		return nil, err
	}
	if len(witness.ScalarDigits) != chunks || len(witness.ScalarCoins) != chunks {
		return nil, fmt.Errorf("invalid CV V2 ownership witness dimensions")
	}
	for chunk := 0; chunk < chunks; chunk++ {
		if _, err := coinNonces[chunk].SetRandom(); err != nil {
			return nil, err
		}
		if _, err := digitNonces[chunk].SetRandom(); err != nil {
			return nil, err
		}
		proof.ScalarCoinCommitments[chunk] = cvPointTimes(&genG1, &coinNonces[chunk])
		proof.ScalarCipherCommitments[chunk] = cvPointBaseAndTimes(
			&digitNonces[chunk], receiverPublicKey, &coinNonces[chunk],
		)
	}
	if _, err := blindingCoinNonce.SetRandom(); err != nil {
		return nil, err
	}
	if _, err := blindingShareNonce.SetRandom(); err != nil {
		return nil, err
	}
	proof.BlindingCoinCommitment = cvPointTimes(&genG1, &blindingCoinNonce)
	proof.BlindingCipherCommitment = cvPointJointTimes(
		receiverPublicKey, &blindingCoinNonce, &h, &blindingShareNonce,
	)
	weightedDigitNonce, err := cvWeightedScalarScalar(digitNonces, context.Profile.chunkBits)
	if err != nil {
		return nil, err
	}
	proof.EvaluationCommitment = cvPointBaseAndTimes(&weightedDigitNonce, &h, &blindingShareNonce)
	if err := cvFinishOwnershipProofScalar(
		context, dealerID, offer, receiverPublicKey, witness, proof,
		coinNonces, digitNonces, blindingCoinNonce, blindingShareNonce,
	); err != nil {
		return nil, err
	}
	return proof, nil
}

// cvFinishOwnershipProofScalar completes the Fiat-Shamir ownership proof.
func cvFinishOwnershipProofScalar(
	context *cvLeafContextScalar, dealerID int, offer *cvReceiverLaneOfferScalar,
	receiverPublicKey *bls12381.G1Affine, witness *cvDealerReceiverWitnessScalar,
	proof *cvOwnershipProofScalar, coinNonces, digitNonces []fr.Element,
	blindingCoinNonce, blindingShareNonce fr.Element,
) error {
	chunks := len(coinNonces)
	if witness == nil || proof == nil || len(proof.ScalarCoinResponses) != chunks ||
		len(proof.ScalarDigitResponses) != chunks || len(digitNonces) != chunks {
		return fmt.Errorf("invalid CV V2 ownership proof completion input")
	}
	challenge, err := cvOwnershipChallengeScalarAfterValidationScalar(
		context, dealerID, offer, receiverPublicKey, proof,
	)
	if err != nil {
		return err
	}
	for chunk := 0; chunk < chunks; chunk++ {
		var digit fr.Element
		digit.SetUint64(witness.ScalarDigits[chunk])
		proof.ScalarCoinResponses[chunk].Mul(&challenge, &witness.ScalarCoins[chunk]).
			Add(&proof.ScalarCoinResponses[chunk], &coinNonces[chunk])
		proof.ScalarDigitResponses[chunk].Mul(&challenge, &digit).
			Add(&proof.ScalarDigitResponses[chunk], &digitNonces[chunk])
	}
	proof.BlindingCoinResponse.Mul(&challenge, &witness.BlindingCoin).
		Add(&proof.BlindingCoinResponse, &blindingCoinNonce)
	proof.BlindingShareResponse.Mul(&challenge, &witness.Blinding).
		Add(&proof.BlindingShareResponse, &blindingShareNonce)
	return nil
}

func cvEncryptPointAfterValidationScalar(
	receiverPublicKey, message *bls12381.G1Affine, coin fr.Element,
) cvElGamalCiphertext {
	var coinInt big.Int
	coin.BigInt(&coinInt)
	var ciphertext cvElGamalCiphertext
	ciphertext.r.ScalarMultiplication(&genG1, &coinInt)
	var shared bls12381.G1Affine
	shared.ScalarMultiplication(receiverPublicKey, &coinInt)
	ciphertext.c.Add(&shared, message)
	return ciphertext
}

func cvVerifyOwnershipScalar(
	context *cvLeafContextScalar, dealerID int, offer *cvReceiverLaneOfferScalar,
	receiverPublicKey *bls12381.G1Affine,
) error {
	return cvVerifyOwnershipModeScalar(context, dealerID, offer, receiverPublicKey, true)
}

func cvVerifyOwnershipModeScalar(
	context *cvLeafContextScalar, dealerID int, offer *cvReceiverLaneOfferScalar,
	receiverPublicKey *bls12381.G1Affine, validatePoints bool,
) error {
	if dealerID < 0 {
		return fmt.Errorf("invalid CV V2 ownership dealer")
	}
	var shapeErr error
	if validatePoints {
		shapeErr = cvValidateLaneOfferShapeScalar(context, offer, receiverPublicKey)
	} else {
		shapeErr = cvValidateLaneOfferShapeAfterPointDecodingScalar(context, offer, receiverPublicKey)
	}
	if context == nil || shapeErr != nil {
		return fmt.Errorf("invalid CV V2 ownership statement")
	}
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		return err
	}
	proof := &offer.Ownership
	if len(proof.ScalarCoinCommitments) != chunks || len(proof.ScalarCipherCommitments) != chunks ||
		len(proof.ScalarCoinResponses) != chunks || len(proof.ScalarDigitResponses) != chunks {
		return fmt.Errorf("invalid CV V2 ownership proof dimensions")
	}
	if validatePoints {
		for i := 0; i < chunks; i++ {
			if !cvValidG1(&proof.ScalarCoinCommitments[i], true) ||
				!cvValidG1(&proof.ScalarCipherCommitments[i], true) {
				return fmt.Errorf("invalid CV V2 ownership proof point")
			}
		}
		if !cvValidG1(&proof.BlindingCoinCommitment, true) ||
			!cvValidG1(&proof.BlindingCipherCommitment, true) ||
			!cvValidG1(&proof.EvaluationCommitment, true) {
			return fmt.Errorf("invalid CV V2 ownership proof point")
		}
	}
	challenge, err := cvOwnershipChallengeScalarAfterValidationScalar(
		context, dealerID, offer, receiverPublicKey, proof,
	)
	if err != nil {
		return err
	}
	h, err := cvPedersenBase()
	if err != nil {
		return err
	}
	for chunk := 0; chunk < chunks; chunk++ {
		ciphertext := &offer.ScalarChunks[chunk]
		leftCoin := cvPointTimes(&genG1, &proof.ScalarCoinResponses[chunk])
		rightCoin := cvPointSum(&proof.ScalarCoinCommitments[chunk],
			pointPtr(cvPointTimes(&ciphertext.r, &challenge)))
		if !leftCoin.Equal(&rightCoin) {
			return fmt.Errorf("invalid CV V2 ownership scalar coin equation")
		}
		leftCipher := cvPointBaseAndTimes(
			&proof.ScalarDigitResponses[chunk], receiverPublicKey, &proof.ScalarCoinResponses[chunk],
		)
		rightCipher := cvPointSum(&proof.ScalarCipherCommitments[chunk],
			pointPtr(cvPointTimes(&ciphertext.c, &challenge)))
		if !leftCipher.Equal(&rightCipher) {
			return fmt.Errorf("invalid CV V2 ownership scalar ciphertext equation")
		}
	}
	leftBlindingCoin := cvPointTimes(&genG1, &proof.BlindingCoinResponse)
	rightBlindingCoin := cvPointSum(&proof.BlindingCoinCommitment,
		pointPtr(cvPointTimes(&offer.Blinding.r, &challenge)))
	if !leftBlindingCoin.Equal(&rightBlindingCoin) {
		return fmt.Errorf("invalid CV V2 ownership blinding coin equation")
	}
	leftBlindingCipher := cvPointJointTimes(
		receiverPublicKey, &proof.BlindingCoinResponse, &h, &proof.BlindingShareResponse,
	)
	rightBlindingCipher := cvPointSum(&proof.BlindingCipherCommitment,
		pointPtr(cvPointTimes(&offer.Blinding.c, &challenge)))
	if !leftBlindingCipher.Equal(&rightBlindingCipher) {
		return fmt.Errorf("invalid CV V2 ownership blinding ciphertext equation")
	}
	weightedResponse, err := cvWeightedScalarScalar(proof.ScalarDigitResponses, context.Profile.chunkBits)
	if err != nil {
		return err
	}
	leftEvaluation := cvPointBaseAndTimes(&weightedResponse, &h, &proof.BlindingShareResponse)
	rightEvaluation := cvPointSum(&proof.EvaluationCommitment,
		pointPtr(cvPointTimes(&offer.Evaluation, &challenge)))
	if !leftEvaluation.Equal(&rightEvaluation) {
		return fmt.Errorf("invalid CV V2 ownership evaluation equation")
	}
	return nil
}

func cvVerifyAndDecryptReceiverLanesScalar(
	context *cvLeafContextScalar, dealerID int, offer *cvReceiverLaneOfferScalar,
	receiverPublicKey *bls12381.G1Affine, receiverSecret fr.Element,
) (fr.Element, bls12381.G1Affine, error) {
	return cvVerifyAndDecryptReceiverLanesModeScalar(
		context, dealerID, offer, receiverPublicKey, receiverSecret, true,
	)
}

func cvVerifyAndDecryptReceiverLanesAfterPointDecodingScalar(
	context *cvLeafContextScalar, dealerID int, offer *cvReceiverLaneOfferScalar,
	receiverPublicKey *bls12381.G1Affine, receiverSecret fr.Element,
) (fr.Element, bls12381.G1Affine, error) {
	return cvVerifyAndDecryptReceiverLanesModeScalar(
		context, dealerID, offer, receiverPublicKey, receiverSecret, false,
	)
}

func cvVerifyAndDecryptReceiverLanesModeScalar(
	context *cvLeafContextScalar, dealerID int, offer *cvReceiverLaneOfferScalar,
	receiverPublicKey *bls12381.G1Affine, receiverSecret fr.Element, validatePoints bool,
) (fr.Element, bls12381.G1Affine, error) {
	// Verify ownership before using the receiver secret.
	var ownershipErr error
	if validatePoints {
		ownershipErr = cvVerifyOwnershipBatchScalar(
			context, dealerID, []*cvReceiverLaneOfferScalar{offer},
			[]bls12381.G1Affine{*receiverPublicKey}, true,
		)
	} else {
		ownershipErr = cvVerifyOwnershipBatchScalar(
			context, dealerID, []*cvReceiverLaneOfferScalar{offer},
			[]bls12381.G1Affine{*receiverPublicKey}, false,
		)
	}
	if ownershipErr != nil {
		return fr.Element{}, bls12381.G1Affine{}, ownershipErr
	}
	expectedPublic, err := cvReceiverPublicKey(receiverSecret)
	if err != nil || !expectedPublic.Equal(receiverPublicKey) {
		return fr.Element{}, bls12381.G1Affine{}, fmt.Errorf("CV V2 receiver secret does not match registry key")
	}
	base, _, chunks, err := cvProfile(context.Profile)
	if err != nil {
		return fr.Element{}, bls12381.G1Affine{}, err
	}
	digits := make([]uint64, chunks)
	solver := cvNewBoundedDLogSolverForBaseScalar(&genG1, base-1)
	for chunk := 0; chunk < chunks; chunk++ {
		plaintext := cvDecryptGroupCiphertextScalar(&offer.ScalarChunks[chunk], receiverSecret)
		digit, ok := solver.solve(&plaintext)
		if !ok {
			return fr.Element{}, bls12381.G1Affine{}, fmt.Errorf("CV V2 scalar chunk %d digit is out of range", chunk)
		}
		digits[chunk] = digit
	}
	scalar, err := cvDigitsToScalarScalar(digits, context.Profile.chunkBits)
	if err != nil {
		return fr.Element{}, bls12381.G1Affine{}, err
	}
	blindingOpening := cvDecryptGroupCiphertextScalar(&offer.Blinding, receiverSecret)
	evaluation := cvPointSum(pointPtr(cvPointTimes(&genG1, &scalar)), &blindingOpening)
	if !evaluation.Equal(&offer.Evaluation) {
		return fr.Element{}, bls12381.G1Affine{}, fmt.Errorf("CV V2 decrypted ciphertexts do not open receiver evaluation")
	}
	return scalar, blindingOpening, nil
}

func cvDecryptGroupCiphertextScalar(ciphertext *cvElGamalCiphertext, secret fr.Element) bls12381.G1Affine {
	var shared, plaintext bls12381.G1Affine
	shared.ScalarMultiplication(&ciphertext.r, secret.BigInt(new(big.Int)))
	plaintext.Sub(&ciphertext.c, &shared)
	return plaintext
}

func cvValidateReceiverBindingScalar(
	context *cvLeafContextScalar, receiverID, receiverIndex int, receiverPublicKey *bls12381.G1Affine,
) error {
	if err := cvValidateLeafContextScalar(context); err != nil || receiverIndex <= 0 ||
		receiverIndex > len(context.NewRoster) || context.NewRoster[receiverIndex-1] != receiverID ||
		!cvValidG1(receiverPublicKey, false) {
		return fmt.Errorf("invalid CV V2 receiver binding")
	}
	return nil
}

func cvValidateLaneOfferShapeScalar(
	context *cvLeafContextScalar, offer *cvReceiverLaneOfferScalar, receiverPublicKey *bls12381.G1Affine,
) error {
	if offer == nil || cvValidateReceiverBindingScalar(context, offer.ReceiverID, offer.ReceiverIndex, receiverPublicKey) != nil ||
		!cvValidG1(&offer.Evaluation, true) {
		return fmt.Errorf("invalid CV V2 receiver lane offer")
	}
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		return err
	}
	if len(offer.ScalarChunks) != chunks || !cvValidCiphertext(&offer.Blinding) {
		return fmt.Errorf("invalid CV V2 receiver ciphertext shape")
	}
	for chunk := range offer.ScalarChunks {
		if !cvValidCiphertext(&offer.ScalarChunks[chunk]) {
			return fmt.Errorf("invalid CV V2 receiver scalar ciphertext")
		}
	}
	return nil
}

func cvValidateLaneOfferShapeAfterPointDecodingScalar(
	context *cvLeafContextScalar, offer *cvReceiverLaneOfferScalar, receiverPublicKey *bls12381.G1Affine,
) error {
	if err := cvValidateLeafContextScalar(context); err != nil || offer == nil || receiverPublicKey == nil ||
		offer.ReceiverIndex <= 0 || offer.ReceiverIndex > len(context.NewRoster) ||
		context.NewRoster[offer.ReceiverIndex-1] != offer.ReceiverID {
		return fmt.Errorf("invalid decoded CV V2 receiver lane offer")
	}
	chunks, err := cvChunkCount(context.Profile)
	if err != nil || len(offer.ScalarChunks) != chunks {
		return fmt.Errorf("invalid decoded CV V2 receiver ciphertext dimensions")
	}
	return nil
}

func cvOwnershipChallengeScalarAfterValidationScalar(
	context *cvLeafContextScalar, dealerID int, offer *cvReceiverLaneOfferScalar,
	receiverPublicKey *bls12381.G1Affine, proof *cvOwnershipProofScalar,
) (fr.Element, error) {
	if context == nil || dealerID < 0 || offer == nil || receiverPublicKey == nil || proof == nil {
		return fr.Element{}, fmt.Errorf("invalid verified CV V2 ownership challenge")
	}
	return cvOwnershipChallengeScalarModeScalar(context, dealerID, offer, receiverPublicKey, proof, false)
}

func cvOwnershipChallengeScalarModeScalar(
	context *cvLeafContextScalar, dealerID int, offer *cvReceiverLaneOfferScalar,
	receiverPublicKey *bls12381.G1Affine, proof *cvOwnershipProofScalar, validateProofPoints bool,
) (fr.Element, error) {
	contextDigest, err := cvLeafContextDigestScalar(context)
	if err != nil {
		return fr.Element{}, err
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, contextDigest)
	cvWriteUint64(&wire, uint64(dealerID))
	cvWriteUint64(&wire, uint64(offer.ReceiverID))
	cvWriteUint64(&wire, uint64(offer.ReceiverIndex))
	_ = cvWriteBytes(&wire, context.ReceiverRegistryDigest)
	cvWritePoint(&wire, receiverPublicKey)
	cvWritePoint(&wire, &offer.Evaluation)
	if err := cvWriteUint32(&wire, len(offer.ScalarChunks)); err != nil {
		return fr.Element{}, err
	}
	for chunk := range offer.ScalarChunks {
		cvWriteCiphertext(&wire, &offer.ScalarChunks[chunk])
	}
	cvWriteCiphertext(&wire, &offer.Blinding)
	if err := cvWritePointVectorMode(&wire, proof.ScalarCoinCommitments, validateProofPoints); err != nil {
		return fr.Element{}, err
	}
	if err := cvWritePointVectorMode(&wire, proof.ScalarCipherCommitments, validateProofPoints); err != nil {
		return fr.Element{}, err
	}
	cvWritePoint(&wire, &proof.BlindingCoinCommitment)
	cvWritePoint(&wire, &proof.BlindingCipherCommitment)
	cvWritePoint(&wire, &proof.EvaluationCommitment)
	return cvHashToFr(cvOwnershipProofChallengeScalar, wire.Bytes())
}

func cvWeightedScalarScalar(values []fr.Element, chunkBits uint) (fr.Element, error) {
	if len(values) == 0 || chunkBits == 0 || chunkBits > cvMaxChunkBits {
		return fr.Element{}, fmt.Errorf("invalid CV V2 weighted scalar input")
	}
	var base fr.Element
	base.SetUint64(uint64(1) << chunkBits)
	powers := cvFrPowers(base, len(values))
	var result fr.Element
	for i := range values {
		var term fr.Element
		term.Mul(&values[i], &powers[i])
		result.Add(&result, &term)
	}
	return result, nil
}

type cvBoundedDLogSolverScalar struct {
	bound         uint64
	width         uint64
	step          uint64
	maxGiant      uint64
	babies        map[[bls12381.SizeOfG1AffineCompressed]byte]uint64
	negativeGiant bls12381.G1Affine
}

func cvNewBoundedDLogSolverForBaseScalar(base *bls12381.G1Affine, bound uint64) *cvBoundedDLogSolverScalar {
	if base != nil && base.Equal(&genG1) && bound >= 255 {
		tbl := cvGetBase16TableScalar()
		step := uint64(cvBase16TableSizeScalar)
		maxGiant := bound / step
		return &cvBoundedDLogSolverScalar{
			bound:         bound,
			width:         maxGiant,
			step:          step,
			maxGiant:      maxGiant,
			babies:        tbl.babies,
			negativeGiant: tbl.negGiant,
		}
	}
	rangeSize := bound + 1
	width := uint64(math.Ceil(math.Sqrt(float64(rangeSize))))
	for width*width < rangeSize {
		width++
	}
	solver := &cvBoundedDLogSolverScalar{
		bound: bound, width: width, step: width, maxGiant: width,
		babies: make(map[[bls12381.SizeOfG1AffineCompressed]byte]uint64, width),
	}
	var current bls12381.G1Affine
	current.ScalarMultiplication(base, big.NewInt(0))
	for j := uint64(0); j < width; j++ {
		solver.babies[cvPointKey(&current)] = j
		current.Add(&current, base)
	}
	var giantStep bls12381.G1Affine
	giantStep.ScalarMultiplication(base, new(big.Int).SetUint64(width))
	solver.negativeGiant.Neg(&giantStep)
	return solver
}

func (solver *cvBoundedDLogSolverScalar) solve(target *bls12381.G1Affine) (uint64, bool) {
	if solver == nil || !cvValidG1(target, true) {
		return 0, false
	}
	var candidate bls12381.G1Affine
	candidate.Set(target)
	for i := uint64(0); i <= solver.maxGiant; i++ {
		if j, ok := solver.babies[cvPointKey(&candidate)]; ok {
			value := i*solver.step + j
			if value <= solver.bound {
				return value, true
			}
		}
		if i < solver.maxGiant {
			candidate.Add(&candidate, &solver.negativeGiant)
		}
	}
	return 0, false
}

func cvDigitsToScalarScalar(digits []uint64, chunkBits uint) (fr.Element, error) {
	if len(digits) == 0 || chunkBits == 0 || chunkBits > cvMaxChunkBits {
		return fr.Element{}, fmt.Errorf("invalid CV V2 digit reconstruction")
	}
	value := new(big.Int)
	for index, digit := range digits {
		if digit >= uint64(1)<<chunkBits {
			return fr.Element{}, fmt.Errorf("CV V2 digit exceeds chunk base")
		}
		term := new(big.Int).SetUint64(digit)
		term.Lsh(term, uint(index)*chunkBits)
		value.Add(value, term)
	}
	if value.Cmp(fr.Modulus()) >= 0 {
		return fr.Element{}, fmt.Errorf("CV V2 reconstructed scalar is non-canonical")
	}
	var scalar fr.Element
	scalar.SetBigInt(value)
	return scalar, nil
}
