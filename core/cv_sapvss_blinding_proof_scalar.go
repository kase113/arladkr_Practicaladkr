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

// cvBlindingProofScalar is the compact shared-R Schnorr proof pi_i^bl proving
// that every ACK-lane blinding ciphertext (R_tilde, W_{tilde,u}) shares the
// common R_tilde = g^{r_tilde} and encrypts a scalar opening h^{s^1_{i,u}} under
// ek_u with no g^Delta factor (closing [S1]).
type cvBlindingProofScalar struct {
	Challenge              fr.Element
	BlindingCoinResponse   fr.Element
	BlindingShareResponses []fr.Element
}

func cvCloneBlindingProofScalar(proof *cvBlindingProofScalar) cvBlindingProofScalar {
	if proof == nil {
		return cvBlindingProofScalar{}
	}
	return cvBlindingProofScalar{
		Challenge:              proof.Challenge,
		BlindingCoinResponse:   proof.BlindingCoinResponse,
		BlindingShareResponses: append([]fr.Element(nil), proof.BlindingShareResponses...),
	}
}

func cvBlindingProofWireSizeScalar(ackCount int) int {
	return cvFramedWireSizeScalar(len(cvBlindingProofWireDomainScalar)) + 2*fr.Bytes +
		cvScalarVectorWireSizeScalar(ackCount)
}

func cvBlindingProofChallengeScalar(
	context *cvLeafContextScalar, dealerID int, sharedBlindingR bls12381.G1Affine,
	offers []*cvReceiverLaneOfferScalar, receiverPublicKeys []bls12381.G1Affine,
	coinCommitment bls12381.G1Affine, cipherCommitments []bls12381.G1Affine,
) (fr.Element, error) {
	if context == nil || dealerID < 0 || len(offers) == 0 ||
		len(receiverPublicKeys) != len(offers) ||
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
	cvWritePoint(&wire, &sharedBlindingR)
	cvWritePoint(&wire, &coinCommitment)
	if err := cvWriteUint32(&wire, len(offers)); err != nil {
		return fr.Element{}, err
	}
	prevIndex := 0
	for k, offer := range offers {
		if offer == nil || offer.ReceiverIndex <= prevIndex || !offer.Blinding.r.Equal(&sharedBlindingR) {
			return fr.Element{}, fmt.Errorf("invalid CV V2 blinding proof receiver order or shared R")
		}
		prevIndex = offer.ReceiverIndex
		cvWriteUint64(&wire, uint64(offer.ReceiverID))
		if err := cvWriteUint32(&wire, offer.ReceiverIndex); err != nil {
			return fr.Element{}, err
		}
		cvWritePoint(&wire, &receiverPublicKeys[k])
		cvWritePoint(&wire, &offer.Blinding.c)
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
	for k := 0; k < count; k++ {
		if witnesses[k] == nil || cvValidateLaneOfferShapeScalar(context, offers[k], &receiverPublicKeys[k]) != nil {
			return nil, fmt.Errorf("invalid CV V2 blinding proof lane input at %d", k)
		}
		if !offers[k].Blinding.r.Equal(&offers[0].Blinding.r) ||
			!witnesses[k].BlindingCoin.Equal(&witnesses[0].BlindingCoin) {
			return nil, fmt.Errorf("CV V2 blinding proof lane %d does not share blinding randomness", k)
		}
	}
	var coinNonce fr.Element
	if _, err := coinNonce.SetRandom(); err != nil {
		return nil, err
	}
	coinCommitment := cvPointTimes(&genG1, &coinNonce)
	shareNonces := make([]fr.Element, count)
	cipherCommitments := make([]bls12381.G1Affine, count)
	for k := 0; k < count; k++ {
		if _, err := shareNonces[k].SetRandom(); err != nil {
			return nil, err
		}
		cipherCommitments[k] = cvPointJointTimes(
			&receiverPublicKeys[k], &coinNonce, &h, &shareNonces[k],
		)
	}
	sharedBlindingR := offers[0].Blinding.r
	challenge, err := cvBlindingProofChallengeScalar(
		context, dealerID, sharedBlindingR, offers, receiverPublicKeys, coinCommitment, cipherCommitments,
	)
	if err != nil {
		return nil, err
	}
	var coinResponse, term fr.Element
	term.Mul(&challenge, &witnesses[0].BlindingCoin)
	coinResponse.Add(&coinNonce, &term)
	shareResponses := make([]fr.Element, count)
	for k := 0; k < count; k++ {
		term.Mul(&challenge, &witnesses[k].Blinding)
		shareResponses[k].Add(&shareNonces[k], &term)
	}
	return &cvBlindingProofScalar{
		Challenge:              challenge,
		BlindingCoinResponse:   coinResponse,
		BlindingShareResponses: shareResponses,
	}, nil
}

func cvVerifyBlindingScalar(
	context *cvLeafContextScalar, dealerID int, offers []*cvReceiverLaneOfferScalar,
	receiverPublicKeys []bls12381.G1Affine, proof *cvBlindingProofScalar,
) error {
	return cvVerifyBlindingModeScalar(context, dealerID, offers, receiverPublicKeys, proof, true)
}

func cvVerifyBlindingModeScalar(
	context *cvLeafContextScalar, dealerID int, offers []*cvReceiverLaneOfferScalar,
	receiverPublicKeys []bls12381.G1Affine, proof *cvBlindingProofScalar, validatePoints bool,
) error {
	if context == nil || dealerID < 0 || proof == nil || len(offers) == 0 ||
		len(receiverPublicKeys) != len(offers) ||
		len(proof.BlindingShareResponses) != len(offers) {
		return fmt.Errorf("invalid CV V2 blinding proof input")
	}
	h, err := cvPedersenBase()
	if err != nil {
		return err
	}
	count := len(offers)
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
		if !offers[k].Blinding.r.Equal(&offers[0].Blinding.r) {
			return fmt.Errorf("CV V2 blinding proof lane %d has mismatched shared Blinding.r", k)
		}
	}
	sharedBlindingR := offers[0].Blinding.r
	var negChallenge fr.Element
	negChallenge.Neg(&proof.Challenge)
	coinCommitment := cvPointBaseAndTimes(
		&proof.BlindingCoinResponse, &sharedBlindingR, &negChallenge,
	)
	cipherCommitments := make([]bls12381.G1Affine, count)
	for k := 0; k < count; k++ {
		lhs := cvPointJointTimes(
			&receiverPublicKeys[k], &proof.BlindingCoinResponse, &h, &proof.BlindingShareResponses[k],
		)
		rhs := cvPointTimes(&offers[k].Blinding.c, &negChallenge)
		cipherCommitments[k].Add(&lhs, &rhs)
	}
	wantChallenge, err := cvBlindingProofChallengeScalar(
		context, dealerID, sharedBlindingR, offers, receiverPublicKeys, coinCommitment, cipherCommitments,
	)
	if err != nil || !wantChallenge.Equal(&proof.Challenge) {
		return fmt.Errorf("invalid CV V2 blinding proof")
	}
	return nil
}

func cvBlindingProofScalarCanonicalBytes(proof *cvBlindingProofScalar, ackCount int) ([]byte, error) {
	if proof == nil || ackCount <= 0 || len(proof.BlindingShareResponses) != ackCount {
		return nil, fmt.Errorf("invalid CV V2 blinding proof dimensions")
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvBlindingProofWireDomainScalar))
	cvWriteScalar(&wire, &proof.Challenge)
	cvWriteScalar(&wire, &proof.BlindingCoinResponse)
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
	coinResponse, err := r.scalar()
	if err != nil {
		return nil, fmt.Errorf("invalid CV V2 blinding coin response")
	}
	shareResponses, err := cvReadExactScalarVectorScalar(r, ackCount)
	if err != nil || r.reader.Len() != 0 {
		return nil, fmt.Errorf("invalid CV V2 blinding share responses")
	}
	proof := &cvBlindingProofScalar{
		Challenge:              challenge,
		BlindingCoinResponse:   coinResponse,
		BlindingShareResponses: shareResponses,
	}
	canonical, err := cvBlindingProofScalarCanonicalBytes(proof, ackCount)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical CV V2 blinding proof")
	}
	return proof, nil
}
