package core

import (
	"bytes"
	"fmt"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	cvFallbackLinkWireDomainScalar      = "ARL-CV-sAPVSS/v2-scalar-group/fallback-link"
	cvFallbackLinkChallengeDomainScalar = "ARL-CV-sAPVSS/v2-scalar-group/fallback-link/challenge"
)

type cvFallbackLinkProofScalar struct {
	Challenge              fr.Element
	DigitCommitments       []bls12381.G1Affine
	ScalarCoinResponses    []fr.Element
	BlindingCoinResponse   fr.Element
	DigitResponses         []fr.Element
	DigitBlindResponses    []fr.Element
	BlindingShareResponses []fr.Element
}

// cvFallbackDigitWitnessScalar stays local and supplies the exact Pedersen
// blindings consumed by the aggregated scalar-digit range proof.
type cvFallbackDigitWitnessScalar struct {
	Blindings []fr.Element
}

func cvProveFallbackLinkScalar(
	context *cvLeafContextScalar, dealerID int, offers []*cvReceiverLaneOfferScalar,
	receiverPublicKeys []bls12381.G1Affine, witnesses []*cvDealerReceiverWitnessScalar,
) (*cvFallbackLinkProofScalar, *cvFallbackDigitWitnessScalar, error) {
	chunks, total, err := cvValidateFallbackLinkStatementScalar(context, dealerID, offers, receiverPublicKeys)
	if err != nil || len(witnesses) != len(offers) {
		return nil, nil, fmt.Errorf("invalid CV V2 fallback-link witness")
	}
	receivers := len(offers)
	sharedScalarR := make([]bls12381.G1Affine, chunks)
	for chunk := 0; chunk < chunks; chunk++ {
		sharedScalarR[chunk] = offers[0].ScalarChunks[chunk].r
	}
	sharedBlindingR := offers[0].Blinding.r
	for _, witness := range witnesses {
		if witness == nil || len(witness.ScalarDigits) != chunks || len(witness.ScalarCoins) != chunks {
			return nil, nil, fmt.Errorf("invalid CV V2 fallback-link witness dimensions")
		}
		if !witness.BlindingCoin.Equal(&witnesses[0].BlindingCoin) {
			return nil, nil, fmt.Errorf("CV V2 fallback-link witnesses do not share blinding coin")
		}
		for chunk := 0; chunk < chunks; chunk++ {
			if !witness.ScalarCoins[chunk].Equal(&witnesses[0].ScalarCoins[chunk]) {
				return nil, nil, fmt.Errorf("CV V2 fallback-link witnesses do not share scalar coin at chunk %d", chunk)
			}
		}
	}

	h, err := cvPedersenBase()
	if err != nil {
		return nil, nil, err
	}

	local := &cvFallbackDigitWitnessScalar{Blindings: make([]fr.Element, total)}
	digitCommitments := make([]bls12381.G1Affine, total)
	digitOpeningCommitments := make([]bls12381.G1Affine, total)
	scalarCoinCommitments := make([]bls12381.G1Affine, chunks)
	scalarCipherCommitments := make([]bls12381.G1Affine, total)
	blindingCipherCommitments := make([]bls12381.G1Affine, receivers)
	evaluationCommitments := make([]bls12381.G1Affine, receivers)

	scalarCoinNonces := make([]fr.Element, chunks)
	var blindingCoinNonce fr.Element
	digitNonces := make([]fr.Element, total)
	digitBlindNonces := make([]fr.Element, total)
	blindingShareNonces := make([]fr.Element, receivers)

	for chunk := 0; chunk < chunks; chunk++ {
		if _, err := scalarCoinNonces[chunk].SetRandom(); err != nil {
			return nil, nil, err
		}
		scalarCoinCommitments[chunk] = cvPointTimes(&genG1, &scalarCoinNonces[chunk])
	}
	if _, err := blindingCoinNonce.SetRandom(); err != nil {
		return nil, nil, err
	}
	blindingCoinCommitment := cvPointTimes(&genG1, &blindingCoinNonce)

	for receiver, witness := range witnesses {
		for chunk := 0; chunk < chunks; chunk++ {
			position := cvFallbackLinkPositionScalar(receiver, chunk, chunks)
			for _, nonce := range []*fr.Element{
				&local.Blindings[position], &digitNonces[position], &digitBlindNonces[position],
			} {
				if _, err := nonce.SetRandom(); err != nil {
					return nil, nil, err
				}
			}
			var digit fr.Element
			digit.SetUint64(witness.ScalarDigits[chunk])
			digitCommitments[position] = cvPointBaseAndTimes(
				&digit, &h, &local.Blindings[position],
			)
			digitOpeningCommitments[position] = cvPointBaseAndTimes(
				&digitNonces[position], &h, &digitBlindNonces[position],
			)
			scalarCipherCommitments[position] = cvPointBaseAndTimes(
				&digitNonces[position], &receiverPublicKeys[receiver], &scalarCoinNonces[chunk],
			)
		}
		if _, err := blindingShareNonces[receiver].SetRandom(); err != nil {
			return nil, nil, err
		}
		blindingCipherCommitments[receiver] = cvPointJointTimes(
			&receiverPublicKeys[receiver], &blindingCoinNonce, &h, &blindingShareNonces[receiver],
		)
		weighted, err := cvFallbackWeightedNoncesScalar(receiver, chunks, context.Profile.chunkBits, digitNonces)
		if err != nil {
			return nil, nil, err
		}
		evaluationCommitments[receiver] = cvPointBaseAndTimes(
			&weighted, &h, &blindingShareNonces[receiver],
		)
	}
	challenge, err := cvFallbackLinkChallengeScalar(
		context, dealerID, offers, receiverPublicKeys,
		sharedScalarR, sharedBlindingR, digitCommitments,
		digitOpeningCommitments, scalarCoinCommitments, scalarCipherCommitments,
		blindingCoinCommitment, blindingCipherCommitments, evaluationCommitments,
	)
	if err != nil {
		return nil, nil, err
	}
	proof := &cvFallbackLinkProofScalar{
		Challenge:              challenge,
		DigitCommitments:       digitCommitments,
		ScalarCoinResponses:    make([]fr.Element, chunks),
		DigitResponses:         make([]fr.Element, total),
		DigitBlindResponses:    make([]fr.Element, total),
		BlindingShareResponses: make([]fr.Element, receivers),
	}
	for chunk := 0; chunk < chunks; chunk++ {
		proof.ScalarCoinResponses[chunk].Mul(&challenge, &witnesses[0].ScalarCoins[chunk]).
			Add(&proof.ScalarCoinResponses[chunk], &scalarCoinNonces[chunk])
	}
	proof.BlindingCoinResponse.Mul(&challenge, &witnesses[0].BlindingCoin).
		Add(&proof.BlindingCoinResponse, &blindingCoinNonce)
	for receiver, witness := range witnesses {
		for chunk := 0; chunk < chunks; chunk++ {
			position := cvFallbackLinkPositionScalar(receiver, chunk, chunks)
			var digit fr.Element
			digit.SetUint64(witness.ScalarDigits[chunk])
			proof.DigitResponses[position].Mul(&challenge, &digit).Add(&proof.DigitResponses[position], &digitNonces[position])
			proof.DigitBlindResponses[position].Mul(&challenge, &local.Blindings[position]).Add(&proof.DigitBlindResponses[position], &digitBlindNonces[position])
		}
		proof.BlindingShareResponses[receiver].Mul(&challenge, &witness.Blinding).Add(&proof.BlindingShareResponses[receiver], &blindingShareNonces[receiver])
	}
	return proof, local, nil
}

func cvVerifyFallbackLinkScalar(
	context *cvLeafContextScalar, dealerID int, offers []*cvReceiverLaneOfferScalar,
	receiverPublicKeys []bls12381.G1Affine, proof *cvFallbackLinkProofScalar,
) error {
	return cvVerifyFallbackLinkModeScalar(context, dealerID, offers, receiverPublicKeys, proof, true)
}

func cvVerifyFallbackLinkAfterPointDecodingScalar(
	context *cvLeafContextScalar, dealerID int, offers []*cvReceiverLaneOfferScalar,
	receiverPublicKeys []bls12381.G1Affine, proof *cvFallbackLinkProofScalar,
) error {
	return cvVerifyFallbackLinkModeScalar(context, dealerID, offers, receiverPublicKeys, proof, false)
}

func cvVerifyFallbackLinkModeScalar(
	context *cvLeafContextScalar, dealerID int, offers []*cvReceiverLaneOfferScalar,
	receiverPublicKeys []bls12381.G1Affine, proof *cvFallbackLinkProofScalar, validatePoints bool,
) error {
	var chunks, total int
	var err error
	if validatePoints {
		chunks, total, err = cvValidateFallbackLinkStatementScalar(context, dealerID, offers, receiverPublicKeys)
	} else {
		chunks, total, err = cvValidateFallbackLinkStatementAfterPointDecodingScalar(
			context, dealerID, offers, receiverPublicKeys,
		)
	}
	if err != nil || !cvValidFallbackLinkProofShapeModeScalar(proof, total, len(offers), validatePoints) {
		return fmt.Errorf("invalid CV V2 fallback-link proof")
	}
	h, err := cvPedersenBase()
	if err != nil {
		return err
	}
	receivers := len(offers)
	sharedScalarR := make([]bls12381.G1Affine, chunks)
	for chunk := 0; chunk < chunks; chunk++ {
		sharedScalarR[chunk] = offers[0].ScalarChunks[chunk].r
	}
	sharedBlindingR := offers[0].Blinding.r

	var negChallenge fr.Element
	negChallenge.Neg(&proof.Challenge)

	scalarCoinCommitments := make([]bls12381.G1Affine, chunks)
	for chunk := 0; chunk < chunks; chunk++ {
		scalarCoinCommitments[chunk] = cvPointBaseAndTimes(
			&proof.ScalarCoinResponses[chunk], &sharedScalarR[chunk], &negChallenge,
		)
	}
	blindingCoinCommitment := cvPointBaseAndTimes(
		&proof.BlindingCoinResponse, &sharedBlindingR, &negChallenge,
	)

	digitOpeningCommitments := make([]bls12381.G1Affine, total)
	scalarCipherCommitments := make([]bls12381.G1Affine, total)
	blindingCipherCommitments := make([]bls12381.G1Affine, receivers)
	evaluationCommitments := make([]bls12381.G1Affine, receivers)

	for receiver, offer := range offers {
		for chunk := 0; chunk < chunks; chunk++ {
			position := cvFallbackLinkPositionScalar(receiver, chunk, chunks)
			ciphertext := &offer.ScalarChunks[chunk]

			lhs := cvPointBaseAndTimes(
				&proof.DigitResponses[position], &h, &proof.DigitBlindResponses[position],
			)
			rhs := cvPointTimes(&proof.DigitCommitments[position], &negChallenge)
			digitOpeningCommitments[position].Add(&lhs, &rhs)

			lhs = cvPointBaseAndTimes(
				&proof.DigitResponses[position], &receiverPublicKeys[receiver], &proof.ScalarCoinResponses[chunk],
			)
			rhs = cvPointTimes(&ciphertext.c, &negChallenge)
			scalarCipherCommitments[position].Add(&lhs, &rhs)
		}
		lhsBlindingCipher := cvPointJointTimes(
			&receiverPublicKeys[receiver], &proof.BlindingCoinResponse,
			&h, &proof.BlindingShareResponses[receiver],
		)
		rhsBlindingCipher := cvPointTimes(&offer.Blinding.c, &negChallenge)
		blindingCipherCommitments[receiver].Add(&lhsBlindingCipher, &rhsBlindingCipher)

		responses := proof.DigitResponses[receiver*chunks : (receiver+1)*chunks]
		weighted, err := cvWeightedScalarScalar(responses, context.Profile.chunkBits)
		if err != nil {
			return err
		}
		lhsEvaluation := cvPointBaseAndTimes(
			&weighted, &h, &proof.BlindingShareResponses[receiver],
		)
		rhsEvaluation := cvPointTimes(&offer.Evaluation, &negChallenge)
		evaluationCommitments[receiver].Add(&lhsEvaluation, &rhsEvaluation)
	}

	wantChallenge, err := cvFallbackLinkChallengeScalar(
		context, dealerID, offers, receiverPublicKeys,
		sharedScalarR, sharedBlindingR, proof.DigitCommitments,
		digitOpeningCommitments, scalarCoinCommitments, scalarCipherCommitments,
		blindingCoinCommitment, blindingCipherCommitments, evaluationCommitments,
	)
	if err != nil || !wantChallenge.Equal(&proof.Challenge) {
		return fmt.Errorf("invalid CV V2 fallback-link proof")
	}
	return nil
}

func cvValidateFallbackOffersSharedRScalar(offers []*cvReceiverLaneOfferScalar, chunks int) error {
	for i := 1; i < len(offers); i++ {
		if !offers[i].Blinding.r.Equal(&offers[0].Blinding.r) {
			return fmt.Errorf("CV V2 fallback-link offer %d has mismatched blinding R", i)
		}
		for chunk := 0; chunk < chunks; chunk++ {
			if !offers[i].ScalarChunks[chunk].r.Equal(&offers[0].ScalarChunks[chunk].r) {
				return fmt.Errorf("CV V2 fallback-link offer %d has mismatched scalar R at chunk %d", i, chunk)
			}
		}
	}
	return nil
}

func cvValidateFallbackLinkStatementAfterPointDecodingScalar(
	context *cvLeafContextScalar, dealerID int, offers []*cvReceiverLaneOfferScalar,
	receiverPublicKeys []bls12381.G1Affine,
) (int, int, error) {
	if err := cvValidateLeafContextScalar(context); err != nil || dealerID < 0 ||
		!cvMemberInRosterScalar(dealerID, context.OldRoster) || len(offers) == 0 ||
		len(offers) != len(receiverPublicKeys) || len(offers) > cvNewFaultBoundFromContextScalar(context) {
		return 0, 0, fmt.Errorf("invalid decoded CV V2 fallback-link statement")
	}
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		return 0, 0, err
	}
	previous := 0
	for i, offer := range offers {
		if offer == nil || receiverPublicKeys[i].IsInfinity() || offer.ReceiverIndex <= previous ||
			cvValidateLaneOfferShapeAfterPointDecodingScalar(context, offer, &receiverPublicKeys[i]) != nil {
			return 0, 0, fmt.Errorf("invalid decoded CV V2 fallback-link receiver order")
		}
		previous = offer.ReceiverIndex
	}
	if err := cvValidateFallbackOffersSharedRScalar(offers, chunks); err != nil {
		return 0, 0, err
	}
	return chunks, len(offers) * chunks, nil
}

func cvFallbackLinkChallengeScalar(
	context *cvLeafContextScalar, dealerID int, offers []*cvReceiverLaneOfferScalar,
	receiverPublicKeys []bls12381.G1Affine,
	sharedScalarR []bls12381.G1Affine, sharedBlindingR bls12381.G1Affine,
	digitCommitments, digitOpeningCommitments, scalarCoinCommitments, scalarCipherCommitments []bls12381.G1Affine,
	blindingCoinCommitment bls12381.G1Affine,
	blindingCipherCommitments, evaluationCommitments []bls12381.G1Affine,
) (fr.Element, error) {
	if context == nil || dealerID < 0 || len(offers) == 0 || len(offers) != len(receiverPublicKeys) {
		return fr.Element{}, fmt.Errorf("invalid verified CV V2 fallback-link challenge")
	}
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		return fr.Element{}, err
	}
	receivers := len(offers)
	total := receivers * chunks
	if len(sharedScalarR) != chunks || len(digitCommitments) != total ||
		len(digitOpeningCommitments) != total || len(scalarCoinCommitments) != chunks ||
		len(scalarCipherCommitments) != total || len(blindingCipherCommitments) != receivers ||
		len(evaluationCommitments) != receivers {
		return fr.Element{}, fmt.Errorf("invalid CV V2 fallback-link challenge dimensions")
	}
	contextWire, err := cvLeafContextScalarCanonicalBytes(context)
	if err != nil {
		return fr.Element{}, err
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, contextWire)
	cvWriteUint64(&wire, uint64(dealerID))
	if err := cvWritePointVectorMode(&wire, sharedScalarR, false); err != nil {
		return fr.Element{}, err
	}
	cvWritePoint(&wire, &sharedBlindingR)
	_ = cvWriteUint32(&wire, len(offers))
	for i, offer := range offers {
		if offer == nil || len(offer.ScalarChunks) != chunks {
			return fr.Element{}, fmt.Errorf("invalid CV V2 fallback-link challenge offer")
		}
		cvWriteUint64(&wire, uint64(offer.ReceiverID))
		cvWriteUint64(&wire, uint64(offer.ReceiverIndex))
		cvWritePoint(&wire, &receiverPublicKeys[i])
		cvWritePoint(&wire, &offer.Evaluation)
		_ = cvWriteUint32(&wire, len(offer.ScalarChunks))
		for chunk := range offer.ScalarChunks {
			cvWriteCiphertext(&wire, &offer.ScalarChunks[chunk])
		}
		cvWriteCiphertext(&wire, &offer.Blinding)
	}
	for _, points := range [][]bls12381.G1Affine{
		digitCommitments, digitOpeningCommitments, scalarCoinCommitments, scalarCipherCommitments,
	} {
		if err := cvWritePointVectorMode(&wire, points, false); err != nil {
			return fr.Element{}, err
		}
	}
	cvWritePoint(&wire, &blindingCoinCommitment)
	for _, points := range [][]bls12381.G1Affine{
		blindingCipherCommitments, evaluationCommitments,
	} {
		if err := cvWritePointVectorMode(&wire, points, false); err != nil {
			return fr.Element{}, err
		}
	}
	return cvHashToFr(cvFallbackLinkChallengeDomainScalar, wire.Bytes())
}

func cvValidateFallbackLinkStatementScalar(
	context *cvLeafContextScalar, dealerID int, offers []*cvReceiverLaneOfferScalar,
	receiverPublicKeys []bls12381.G1Affine,
) (int, int, error) {
	if err := cvValidateLeafContextScalar(context); err != nil || dealerID < 0 ||
		!cvMemberInRosterScalar(dealerID, context.OldRoster) || len(offers) == 0 ||
		len(offers) != len(receiverPublicKeys) || len(offers) > cvNewFaultBoundFromContextScalar(context) {
		return 0, 0, fmt.Errorf("invalid CV V2 fallback-link statement")
	}
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		return 0, 0, err
	}
	previous := 0
	for i, offer := range offers {
		if offer == nil || offer.ReceiverIndex <= previous ||
			cvValidateLaneOfferShapeScalar(context, offer, &receiverPublicKeys[i]) != nil {
			return 0, 0, fmt.Errorf("invalid CV V2 fallback-link receiver order")
		}
		previous = offer.ReceiverIndex
	}
	if err := cvValidateFallbackOffersSharedRScalar(offers, chunks); err != nil {
		return 0, 0, err
	}
	return chunks, len(offers) * chunks, nil
}

func cvFallbackWeightedNoncesScalar(receiver, chunks int, chunkBits uint, nonces []fr.Element) (fr.Element, error) {
	start := receiver * chunks
	if receiver < 0 || chunks <= 0 || start+chunks > len(nonces) {
		return fr.Element{}, fmt.Errorf("invalid CV V2 fallback nonce dimensions")
	}
	return cvWeightedScalarScalar(nonces[start:start+chunks], chunkBits)
}

func cvFallbackLinkPositionScalar(receiver, chunk, chunks int) int {
	return receiver*chunks + chunk
}

func cvValidFallbackLinkProofShapeScalar(proof *cvFallbackLinkProofScalar, total, receivers int) bool {
	return cvValidFallbackLinkProofShapeModeScalar(proof, total, receivers, true)
}

func cvValidFallbackLinkProofShapeAfterValidationScalar(proof *cvFallbackLinkProofScalar, total, receivers int) bool {
	return cvValidFallbackLinkProofShapeModeScalar(proof, total, receivers, false)
}

func cvValidFallbackLinkProofShapeModeScalar(
	proof *cvFallbackLinkProofScalar, total, receivers int, validatePoints bool,
) bool {
	if proof == nil || total <= 0 || receivers <= 0 || total%receivers != 0 {
		return false
	}
	chunks := total / receivers
	if len(proof.DigitCommitments) != total ||
		len(proof.ScalarCoinResponses) != chunks ||
		len(proof.DigitResponses) != total ||
		len(proof.DigitBlindResponses) != total ||
		len(proof.BlindingShareResponses) != receivers {
		return false
	}
	if validatePoints {
		for i := range proof.DigitCommitments {
			if !cvValidG1(&proof.DigitCommitments[i], true) {
				return false
			}
		}
	}
	return true
}

func cvFallbackLinkProofScalarCanonicalBytes(
	proof *cvFallbackLinkProofScalar, context *cvLeafContextScalar, fallbackCount int,
) ([]byte, error) {
	return cvFallbackLinkProofScalarCanonicalBytesMode(proof, context, fallbackCount, true)
}

func cvFallbackLinkProofScalarCanonicalBytesAfterValidation(
	proof *cvFallbackLinkProofScalar, context *cvLeafContextScalar, fallbackCount int,
) ([]byte, error) {
	return cvFallbackLinkProofScalarCanonicalBytesMode(proof, context, fallbackCount, false)
}

func cvFallbackLinkProofScalarCanonicalBytesMode(
	proof *cvFallbackLinkProofScalar, context *cvLeafContextScalar, fallbackCount int, validatePoints bool,
) ([]byte, error) {
	if context == nil {
		return nil, fmt.Errorf("nil CV V2 fallback-link context")
	}
	chunks, err := cvChunkCount(context.Profile)
	if err != nil {
		return nil, err
	}
	total := fallbackCount * chunks
	if fallbackCount <= 0 || !cvValidFallbackLinkProofShapeModeScalar(proof, total, fallbackCount, validatePoints) {
		return nil, fmt.Errorf("invalid CV V2 fallback-link wire")
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvFallbackLinkWireDomainScalar))
	cvWriteScalar(&wire, &proof.Challenge)
	if err := cvWritePointVectorMode(&wire, proof.DigitCommitments, validatePoints); err != nil {
		return nil, err
	}
	if err := cvWriteScalarVector(&wire, proof.ScalarCoinResponses); err != nil {
		return nil, err
	}
	cvWriteScalar(&wire, &proof.BlindingCoinResponse)
	for _, scalars := range [][]fr.Element{
		proof.DigitResponses, proof.DigitBlindResponses, proof.BlindingShareResponses,
	} {
		if err := cvWriteScalarVector(&wire, scalars); err != nil {
			return nil, err
		}
	}
	return wire.Bytes(), nil
}

func cvDecodeFallbackLinkProofScalar(
	wire []byte, context *cvLeafContextScalar, fallbackCount int,
) (*cvFallbackLinkProofScalar, error) {
	if context == nil {
		return nil, fmt.Errorf("nil CV V2 fallback-link context")
	}
	chunks, err := cvChunkCount(context.Profile)
	if err != nil || fallbackCount <= 0 || fallbackCount > cvNewFaultBoundFromContextScalar(context) {
		return nil, fmt.Errorf("invalid CV V2 fallback-link decode parameters")
	}
	total := fallbackCount * chunks
	r := newCVWireReader(wire)
	domain, err := r.bytes(len(cvFallbackLinkWireDomainScalar))
	if err != nil || !bytes.Equal(domain, []byte(cvFallbackLinkWireDomainScalar)) {
		return nil, fmt.Errorf("invalid CV V2 fallback-link domain")
	}
	challenge, err := r.scalar()
	if err != nil {
		return nil, fmt.Errorf("invalid CV V2 fallback-link challenge")
	}
	digitCommitments, err := cvReadExactPointVector(r, total, "V2 fallback-link points")
	if err != nil {
		return nil, err
	}
	scalarCoinResponses, err := cvReadExactScalarVectorScalar(r, chunks)
	if err != nil {
		return nil, err
	}
	blindingCoinResponse, err := r.scalar()
	if err != nil {
		return nil, fmt.Errorf("invalid CV V2 fallback-link blinding coin response")
	}
	digitResponses, err := cvReadExactScalarVectorScalar(r, total)
	if err != nil {
		return nil, err
	}
	digitBlindResponses, err := cvReadExactScalarVectorScalar(r, total)
	if err != nil {
		return nil, err
	}
	blindingShareResponses, err := cvReadExactScalarVectorScalar(r, fallbackCount)
	if err != nil {
		return nil, err
	}
	if r.reader.Len() != 0 {
		return nil, fmt.Errorf("trailing CV V2 fallback-link bytes")
	}
	proof := &cvFallbackLinkProofScalar{
		Challenge:              challenge,
		DigitCommitments:       digitCommitments,
		ScalarCoinResponses:    scalarCoinResponses,
		BlindingCoinResponse:   blindingCoinResponse,
		DigitResponses:         digitResponses,
		DigitBlindResponses:    digitBlindResponses,
		BlindingShareResponses: blindingShareResponses,
	}
	canonical, err := cvFallbackLinkProofScalarCanonicalBytesAfterValidation(proof, context, fallbackCount)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical CV V2 fallback-link proof")
	}
	return proof, nil
}
