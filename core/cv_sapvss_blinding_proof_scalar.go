package core

import (
	"bytes"
	"fmt"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	cvBlindingProofWireDomainScalar      = "ARL-CV-sAPVSS/v2-scalar-group/blinding-proof"
	cvBlindingProofChallengeDomainScalar = "ARL-CV-sAPVSS/v2-scalar-group/blinding-proof/challenge"
)

// cvBlindingProofScalar is the compact public Schnorr proof pi_i^bl proving
// that every ACK-lane blinding ciphertext (R_tilde, W_tilde) encrypts a scalar
// opening h^{s^1_{i,u}} under ek_u with no g^Delta factor (closing [S1]).
type cvBlindingProofScalar struct {
	Challenge              fr.Element
	BlindingCoinResponses  []fr.Element
	BlindingShareResponses []fr.Element
}

func cvCloneBlindingProofScalar(proof *cvBlindingProofScalar) cvBlindingProofScalar {
	if proof == nil {
		return cvBlindingProofScalar{}
	}
	return cvBlindingProofScalar{
		Challenge:              proof.Challenge,
		BlindingCoinResponses:  append([]fr.Element(nil), proof.BlindingCoinResponses...),
		BlindingShareResponses: append([]fr.Element(nil), proof.BlindingShareResponses...),
	}
}

func cvBlindingProofWireSizeScalar(ackCount int) int {
	return cvFramedWireSizeScalar(len(cvBlindingProofWireDomainScalar)) + fr.Bytes +
		2*cvScalarVectorWireSizeScalar(ackCount)
}

func cvBlindingProofChallengeScalar(
	context *cvLeafContextScalar, dealerID int, offers []*cvReceiverLaneOfferScalar,
	receiverPublicKeys []bls12381.G1Affine, coinCommitments, cipherCommitments []bls12381.G1Affine,
) (fr.Element, error) {
	if context == nil || dealerID < 0 || len(offers) == 0 ||
		len(receiverPublicKeys) != len(offers) ||
		len(coinCommitments) != len(offers) ||
		len(cipherCommitments) != len(offers) {
		return fr.Element{}, fmt.Errorf("invalid CV V2 blinding proof challenge input")
	}
	contextDigest, err := cvLeafContextDigestScalar(context)
	if err != nil {
		return fr.Element{}, err
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvBlindingProofChallengeDomainScalar))
	_ = cvWriteBytes(&wire, contextDigest)
	cvWriteUint64(&wire, uint64(dealerID))
	if err := cvWriteUint32(&wire, len(offers)); err != nil {
		return fr.Element{}, err
	}
	prevIndex := 0
	for k, offer := range offers {
		if offer == nil || offer.ReceiverIndex <= prevIndex {
			return fr.Element{}, fmt.Errorf("invalid CV V2 blinding proof receiver order")
		}
		prevIndex = offer.ReceiverIndex
		cvWriteUint64(&wire, uint64(offer.ReceiverID))
		if err := cvWriteUint32(&wire, offer.ReceiverIndex); err != nil {
			return fr.Element{}, err
		}
		cvWritePoint(&wire, &receiverPublicKeys[k])
		cvWriteCiphertext(&wire, &offer.Blinding)
		cvWritePoint(&wire, &coinCommitments[k])
		cvWritePoint(&wire, &cipherCommitments[k])
	}
	return cvHashToFr(cvBlindingProofChallengeDomainScalar, wire.Bytes())
}

func cvProveBlindingScalar(
	context *cvLeafContextScalar, dealerID int, offers []*cvReceiverLaneOfferScalar,
	receiverPublicKeys []bls12381.G1Affine, witnesses []*cvDealerReceiverWitnessScalar,
) (*cvBlindingProofScalar, error) {
	if context == nil || dealerID < 0 || len(offers) == 0 ||
		len(receiverPublicKeys) != len(offers) || len(witnesses) != len(offers) {
		return nil, fmt.Errorf("invalid CV V2 blinding proof witness")
	}
	h, err := cvPedersenBase()
	if err != nil {
		return nil, err
	}
	count := len(offers)
	coinNonces := make([]fr.Element, count)
	shareNonces := make([]fr.Element, count)
	coinCommitments := make([]bls12381.G1Affine, count)
	cipherCommitments := make([]bls12381.G1Affine, count)
	for k := 0; k < count; k++ {
		if witnesses[k] == nil || cvValidateLaneOfferShapeScalar(context, offers[k], &receiverPublicKeys[k]) != nil {
			return nil, fmt.Errorf("invalid CV V2 blinding proof lane input at %d", k)
		}
		if _, err := coinNonces[k].SetRandom(); err != nil {
			return nil, err
		}
		if _, err := shareNonces[k].SetRandom(); err != nil {
			return nil, err
		}
		coinCommitments[k] = cvPointTimes(&genG1, &coinNonces[k])
		cipherCommitments[k] = cvPointJointTimes(
			&receiverPublicKeys[k], &coinNonces[k], &h, &shareNonces[k],
		)
	}
	challenge, err := cvBlindingProofChallengeScalar(
		context, dealerID, offers, receiverPublicKeys, coinCommitments, cipherCommitments,
	)
	if err != nil {
		return nil, err
	}
	coinResponses := make([]fr.Element, count)
	shareResponses := make([]fr.Element, count)
	for k := 0; k < count; k++ {
		var term fr.Element
		term.Mul(&challenge, &witnesses[k].BlindingCoin)
		coinResponses[k].Add(&coinNonces[k], &term)
		term.Mul(&challenge, &witnesses[k].Blinding)
		shareResponses[k].Add(&shareNonces[k], &term)
	}
	return &cvBlindingProofScalar{
		Challenge:              challenge,
		BlindingCoinResponses:  coinResponses,
		BlindingShareResponses: shareResponses,
	}, nil
}

func cvVerifyBlindingScalar(
	context *cvLeafContextScalar, dealerID int, offers []*cvReceiverLaneOfferScalar,
	receiverPublicKeys []bls12381.G1Affine, proof *cvBlindingProofScalar,
) error {
	return cvVerifyBlindingModeScalar(context, dealerID, offers, receiverPublicKeys, proof, true)
}

func cvVerifyBlindingAfterPointDecodingScalar(
	context *cvLeafContextScalar, dealerID int, offers []*cvReceiverLaneOfferScalar,
	receiverPublicKeys []bls12381.G1Affine, proof *cvBlindingProofScalar,
) error {
	return cvVerifyBlindingModeScalar(context, dealerID, offers, receiverPublicKeys, proof, false)
}

func cvVerifyBlindingModeScalar(
	context *cvLeafContextScalar, dealerID int, offers []*cvReceiverLaneOfferScalar,
	receiverPublicKeys []bls12381.G1Affine, proof *cvBlindingProofScalar, validatePoints bool,
) error {
	if context == nil || dealerID < 0 || proof == nil || len(offers) == 0 ||
		len(receiverPublicKeys) != len(offers) ||
		len(proof.BlindingCoinResponses) != len(offers) ||
		len(proof.BlindingShareResponses) != len(offers) {
		return fmt.Errorf("invalid CV V2 blinding proof input")
	}
	h, err := cvPedersenBase()
	if err != nil {
		return err
	}
	count := len(offers)
	coinCommitments := make([]bls12381.G1Affine, count)
	cipherCommitments := make([]bls12381.G1Affine, count)
	var negChallenge fr.Element
	negChallenge.Neg(&proof.Challenge)
	for k := 0; k < count; k++ {
		var shapeErr error
		if validatePoints {
			shapeErr = cvValidateLaneOfferShapeScalar(context, offers[k], &receiverPublicKeys[k])
		} else {
			shapeErr = cvValidateLaneOfferShapeAfterPointDecodingScalar(context, offers[k], &receiverPublicKeys[k])
		}
		if shapeErr != nil {
			return fmt.Errorf("invalid CV V2 blinding proof lane %d: %w", k, shapeErr)
		}
		coinCommitments[k] = cvPointBaseAndTimes(
			&proof.BlindingCoinResponses[k], &offers[k].Blinding.r, &negChallenge,
		)
		lhs := cvPointJointTimes(
			&receiverPublicKeys[k], &proof.BlindingCoinResponses[k], &h, &proof.BlindingShareResponses[k],
		)
		rhs := cvPointTimes(&offers[k].Blinding.c, &negChallenge)
		cipherCommitments[k].Add(&lhs, &rhs)
	}
	wantChallenge, err := cvBlindingProofChallengeScalar(
		context, dealerID, offers, receiverPublicKeys, coinCommitments, cipherCommitments,
	)
	if err != nil || !wantChallenge.Equal(&proof.Challenge) {
		return fmt.Errorf("invalid CV V2 blinding proof")
	}
	return nil
}

func cvBlindingProofScalarCanonicalBytes(proof *cvBlindingProofScalar, ackCount int) ([]byte, error) {
	if proof == nil || ackCount <= 0 ||
		len(proof.BlindingCoinResponses) != ackCount ||
		len(proof.BlindingShareResponses) != ackCount {
		return nil, fmt.Errorf("invalid CV V2 blinding proof dimensions")
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvBlindingProofWireDomainScalar))
	cvWriteScalar(&wire, &proof.Challenge)
	if err := cvWriteScalarVector(&wire, proof.BlindingCoinResponses); err != nil {
		return nil, err
	}
	if err := cvWriteScalarVector(&wire, proof.BlindingShareResponses); err != nil {
		return nil, err
	}
	return wire.Bytes(), nil
}

func cvDecodeBlindingProofScalar(wire []byte, ackCount int) (*cvBlindingProofScalar, error) {
	if ackCount <= 0 {
		return nil, fmt.Errorf("invalid CV V2 blinding proof ACK count")
	}
	r := newCVWireReader(wire)
	domain, err := r.bytes(len(cvBlindingProofWireDomainScalar))
	if err != nil || !bytes.Equal(domain, []byte(cvBlindingProofWireDomainScalar)) {
		return nil, fmt.Errorf("invalid CV V2 blinding proof domain")
	}
	challenge, err := r.scalar()
	if err != nil {
		return nil, fmt.Errorf("invalid CV V2 blinding proof challenge")
	}
	coinResponses, err := cvReadExactScalarVectorScalar(r, ackCount)
	if err != nil {
		return nil, fmt.Errorf("invalid CV V2 blinding coin responses")
	}
	shareResponses, err := cvReadExactScalarVectorScalar(r, ackCount)
	if err != nil || r.reader.Len() != 0 {
		return nil, fmt.Errorf("invalid CV V2 blinding share responses")
	}
	proof := &cvBlindingProofScalar{
		Challenge:              challenge,
		BlindingCoinResponses:  coinResponses,
		BlindingShareResponses: shareResponses,
	}
	canonical, err := cvBlindingProofScalarCanonicalBytes(proof, ackCount)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical CV V2 blinding proof")
	}
	return proof, nil
}
