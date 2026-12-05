package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

const (
	cvDirACompLockDomain         = "ARL-CV-sAPVSS/v3-dir-a/comp-lock"
	cvDirAPullLocksDomain        = "ARL-CV-sAPVSS/v3-dir-a/pull-locks"
	cvDirAPushLocksDomain        = "ARL-CV-sAPVSS/v3-dir-a/push-locks"
	cvDirAPoolDigestDomain       = "ARL-CV-sAPVSS/v3-dir-a/pool-digest"
	cvDirAPoolLockDomain         = "ARL-CV-sAPVSS/v3-dir-a/pool-lock"
	cvDirAPoolLockReqDomain      = "ARL-CV-sAPVSS/v3-dir-a/pool-lock-req"
	cvDirAPoolLockShareDomain    = "ARL-CV-sAPVSS/v3-dir-a/pool-lock-share"
	cvDirAPoolCertDomain         = "ARL-CV-sAPVSS/v3-dir-a/pool-cert"
	cvDirAPoolCertReqDomain      = "ARL-CV-sAPVSS/v3-dir-a/pool-cert-req"
	cvDirAPoolCertShareDomain    = "ARL-CV-sAPVSS/v3-dir-a/pool-cert-share"
	cvDirAFreezeEchoDomain       = "ARL-CV-sAPVSS/v3-dir-a/freeze-echo"
	cvDirAPermCoinDomain         = "ARL-CV-sAPVSS/v3-dir-a/perm-coin"
	cvDirAPermCoinShareDomain    = "ARL-CV-sAPVSS/v3-dir-a/perm-coin-share"
	cvDirAPermShuffleDomain      = "ARL-CV-sAPVSS/v3-dir-a/perm-shuffle"
	cvDirASelectedDealersDomain  = "ARL-CV-sAPVSS/v3-dir-a/selected-dealers"
	cvDirASelectionDigestDomain  = "ARL-CV-sAPVSS/v3-dir-a/selection-digest"
	cvDirAAggReqDomain           = "ARL-CV-sAPVSS/v3-dir-a/agg-req"
	cvDirAAggShareDomain         = "ARL-CV-sAPVSS/v3-dir-a/agg-share"
	cvDirAAgreementObjectDomain  = "ARL-CV-sAPVSS/v3-dir-a/agreement-object"
	cvDirAMVBAInstanceScalar     = "cv-v3-dir-a-scalar-agreement"
	cvDirAMaxPoolCertBytes       = 4096
	cvDirAMaxPermCoinShareBytes  = 4096
	cvDirAMaxAggObjectBytes      = 64 << 10
)

func cvDirAEncodePoolBitmap(oldRoster []int, dealers []int) ([]byte, error) {
	if len(oldRoster) == 0 || !equalInts(oldRoster, sortedUnique(oldRoster)) {
		return nil, fmt.Errorf("invalid Direction A old roster for bitmap")
	}
	indexByID := make(map[int]int, len(oldRoster))
	for i, id := range oldRoster {
		indexByID[id] = i
	}
	bitmap := make([]byte, (len(oldRoster)+7)/8)
	seen := make(map[int]struct{}, len(dealers))
	for _, id := range dealers {
		idx, ok := indexByID[id]
		if !ok {
			return nil, fmt.Errorf("Direction A bitmap dealer %d outside old roster", id)
		}
		if _, dup := seen[id]; dup {
			return nil, fmt.Errorf("duplicate Direction A dealer %d in bitmap", id)
		}
		seen[id] = struct{}{}
		bitmap[idx/8] |= 1 << uint(idx%8)
	}
	return bitmap, nil
}

func cvDirAValidatePoolBitmap(oldRoster []int, bitmap []byte, wantCount int) ([]int, error) {
	if len(oldRoster) == 0 || len(bitmap) != (len(oldRoster)+7)/8 {
		return nil, fmt.Errorf("invalid Direction A bitmap length")
	}
	if rem := len(oldRoster) % 8; rem != 0 {
		mask := byte((1 << uint(rem)) - 1)
		if bitmap[len(bitmap)-1]&^mask != 0 {
			return nil, fmt.Errorf("Direction A bitmap has non-zero trailing bits")
		}
	}
	dealers := make([]int, 0, wantCount)
	for i, id := range oldRoster {
		if (bitmap[i/8] & (1 << uint(i%8))) != 0 {
			dealers = append(dealers, id)
		}
	}
	if wantCount >= 0 && len(dealers) != wantCount {
		return nil, fmt.Errorf("Direction A bitmap count=%d want=%d", len(dealers), wantCount)
	}
	return dealers, nil
}

func cvDirABitmapContains(oldRoster []int, bitmap []byte, dealerID int) bool {
	if len(bitmap) != (len(oldRoster)+7)/8 {
		return false
	}
	for i, id := range oldRoster {
		if id == dealerID {
			return (bitmap[i/8] & (1 << uint(i%8))) != 0
		}
	}
	return false
}

// cvDirACompLockScalar omits external PayloadDigest ([C1] fix); canonical digest d_j
// is computed deterministically after APDB.RC from Decode(T_j).
type cvDirACompLockScalar struct {
	ContextDigest []byte
	DealerID      int
	Lock          cvAPDBLockScalar
}

func cvDirACompLockScalarCanonicalBytes(cl *cvDirACompLockScalar) ([]byte, error) {
	if cl == nil || len(cl.ContextDigest) != 32 || cl.DealerID < 0 {
		return nil, fmt.Errorf("invalid Direction A comp lock")
	}
	wantInstance, err := cvComponentInstanceDigestScalar(cl.ContextDigest, cl.DealerID)
	if err != nil || !bytes.Equal(wantInstance, cl.Lock.InstanceDigest) {
		return nil, fmt.Errorf("Direction A comp lock instance mismatch")
	}
	lockWire, err := cvAPDBLockScalarCanonicalBytes(&cl.Lock)
	if err != nil {
		return nil, err
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirACompLockDomain))
	_ = cvWriteBytes(&wire, cl.ContextDigest)
	cvWriteUint64(&wire, uint64(cl.DealerID))
	_ = cvWriteBytes(&wire, lockWire)
	return wire.Bytes(), nil
}

func cvDirADecodeCompLockScalar(wire []byte) (*cvDirACompLockScalar, error) {
	r := newCVWireReader(wire)
	domain, err := r.bytes(len(cvDirACompLockDomain))
	if err != nil || !bytes.Equal(domain, []byte(cvDirACompLockDomain)) {
		return nil, fmt.Errorf("invalid Direction A comp lock domain")
	}
	ctxDigest, err := r.bytes(32)
	if err != nil || len(ctxDigest) != 32 {
		return nil, fmt.Errorf("invalid Direction A comp lock context")
	}
	dealer, err := r.uint64()
	if err != nil || dealer > uint64(^uint(0)>>1) {
		return nil, fmt.Errorf("invalid Direction A comp lock dealer")
	}
	lockWire, err := r.bytes(cvMaxComponentSignatureBytes + 256)
	if err != nil || r.reader.Len() != 0 {
		return nil, fmt.Errorf("invalid Direction A comp lock body")
	}
	lock, err := cvDecodeAPDBLockScalar(lockWire)
	if err != nil {
		return nil, err
	}
	out := &cvDirACompLockScalar{ContextDigest: ctxDigest, DealerID: int(dealer), Lock: *lock}
	canonical, err := cvDirACompLockScalarCanonicalBytes(out)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical Direction A comp lock")
	}
	return out, nil
}

func cvDirAVerifyCompLockScalar(cl *cvDirACompLockScalar, expectedCtx []byte, oldRoster []int, apdbSigner *tblsThresholdSigner) error {
	if cl == nil || len(expectedCtx) != 32 || !bytes.Equal(cl.ContextDigest, expectedCtx) ||
		!cvMemberInRosterScalar(cl.DealerID, oldRoster) {
		return fmt.Errorf("Direction A comp lock context/roster mismatch")
	}
	if _, err := cvDirACompLockScalarCanonicalBytes(cl); err != nil {
		return err
	}
	return cvVerifyAPDBLockScalar(&cl.Lock, apdbSigner)
}

type cvDirAPullLocksScalar struct {
	ContextDigest []byte
	DealerIDs     []int
}

func cvDirAPullLocksCanonicalBytes(req *cvDirAPullLocksScalar) ([]byte, error) {
	if req == nil || len(req.ContextDigest) != 32 || len(req.DealerIDs) == 0 || !equalInts(req.DealerIDs, sortedUnique(req.DealerIDs)) {
		return nil, fmt.Errorf("invalid Direction A pull-locks request")
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirAPullLocksDomain))
	_ = cvWriteBytes(&wire, req.ContextDigest)
	_ = cvWriteUint32(&wire, len(req.DealerIDs))
	for _, id := range req.DealerIDs {
		if id < 0 {
			return nil, fmt.Errorf("invalid Direction A pull-locks dealer ID")
		}
		cvWriteUint64(&wire, uint64(id))
	}
	return wire.Bytes(), nil
}

func cvDirADecodePullLocks(wire []byte, maxDealers int) (*cvDirAPullLocksScalar, error) {
	r := newCVWireReader(wire)
	domain, err := r.bytes(len(cvDirAPullLocksDomain))
	if err != nil || !bytes.Equal(domain, []byte(cvDirAPullLocksDomain)) {
		return nil, fmt.Errorf("invalid Direction A pull-locks domain")
	}
	ctxDigest, err := r.bytes(32)
	if err != nil || len(ctxDigest) != 32 {
		return nil, fmt.Errorf("invalid Direction A pull-locks context")
	}
	count, err := r.uint32()
	if err != nil || count <= 0 || count > maxDealers {
		return nil, fmt.Errorf("invalid Direction A pull-locks count")
	}
	ids := make([]int, count)
	for i := 0; i < count; i++ {
		v, err := r.uint64()
		if err != nil || v > uint64(^uint(0)>>1) {
			return nil, fmt.Errorf("invalid Direction A pull-locks dealer")
		}
		ids[i] = int(v)
	}
	if r.reader.Len() != 0 {
		return nil, fmt.Errorf("trailing Direction A pull-locks bytes")
	}
	out := &cvDirAPullLocksScalar{ContextDigest: ctxDigest, DealerIDs: ids}
	canonical, err := cvDirAPullLocksCanonicalBytes(out)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical Direction A pull-locks")
	}
	return out, nil
}

type cvDirAPushLocksScalar struct {
	ContextDigest []byte
	Locks         []cvDirACompLockScalar
}

func cvDirAPushLocksCanonicalBytes(resp *cvDirAPushLocksScalar) ([]byte, error) {
	if resp == nil || len(resp.ContextDigest) != 32 || len(resp.Locks) == 0 {
		return nil, fmt.Errorf("invalid Direction A push-locks response")
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirAPushLocksDomain))
	_ = cvWriteBytes(&wire, resp.ContextDigest)
	_ = cvWriteUint32(&wire, len(resp.Locks))
	last := -1
	for i := range resp.Locks {
		if resp.Locks[i].DealerID <= last || !bytes.Equal(resp.Locks[i].ContextDigest, resp.ContextDigest) {
			return nil, fmt.Errorf("unsorted or mismatched Direction A push-locks entry")
		}
		last = resp.Locks[i].DealerID
		b, err := cvDirACompLockScalarCanonicalBytes(&resp.Locks[i])
		if err != nil {
			return nil, err
		}
		_ = cvWriteBytes(&wire, b)
	}
	return wire.Bytes(), nil
}

func cvDirADecodePushLocks(wire []byte, maxLocks int) (*cvDirAPushLocksScalar, error) {
	r := newCVWireReader(wire)
	domain, err := r.bytes(len(cvDirAPushLocksDomain))
	if err != nil || !bytes.Equal(domain, []byte(cvDirAPushLocksDomain)) {
		return nil, fmt.Errorf("invalid Direction A push-locks domain")
	}
	ctxDigest, err := r.bytes(32)
	if err != nil || len(ctxDigest) != 32 {
		return nil, fmt.Errorf("invalid Direction A push-locks context")
	}
	count, err := r.uint32()
	if err != nil || count <= 0 || count > maxLocks {
		return nil, fmt.Errorf("invalid Direction A push-locks count")
	}
	locks := make([]cvDirACompLockScalar, count)
	for i := 0; i < count; i++ {
		lw, err := r.bytes(cvMaxComponentSignatureBytes + 512)
		if err != nil {
			return nil, err
		}
		cl, err := cvDirADecodeCompLockScalar(lw)
		if err != nil {
			return nil, err
		}
		locks[i] = *cl
	}
	if r.reader.Len() != 0 {
		return nil, fmt.Errorf("trailing Direction A push-locks bytes")
	}
	out := &cvDirAPushLocksScalar{ContextDigest: ctxDigest, Locks: locks}
	canonical, err := cvDirAPushLocksCanonicalBytes(out)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical Direction A push-locks")
	}
	return out, nil
}

func cvDirAPoolDigestScalar(ctxDigest []byte, proposerID int, bitmap []byte) []byte {
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirAPoolDigestDomain))
	_ = cvWriteBytes(&wire, ctxDigest)
	cvWriteUint64(&wire, uint64(proposerID))
	_ = cvWriteBytes(&wire, bitmap)
	return hashBytes([]byte(cvDirAPoolDigestDomain), wire.Bytes())
}

func cvDirAPoolLockStatementScalar(ctxDigest []byte, proposerID int, poolDigest []byte) []byte {
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirAPoolLockDomain))
	_ = cvWriteBytes(&wire, ctxDigest)
	cvWriteUint64(&wire, uint64(proposerID))
	_ = cvWriteBytes(&wire, poolDigest)
	return hashBytes([]byte(cvDirAPoolLockDomain), wire.Bytes())
}

func cvDirAPoolCertStatementScalar(ctxDigest []byte, proposerID int, poolDigest, poolLock []byte) []byte {
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirAPoolCertDomain))
	_ = cvWriteBytes(&wire, ctxDigest)
	cvWriteUint64(&wire, uint64(proposerID))
	_ = cvWriteBytes(&wire, poolDigest)
	_ = cvWriteBytes(&wire, poolLock)
	return hashBytes([]byte(cvDirAPoolCertDomain), wire.Bytes())
}

type cvDirAPoolLockReqScalar struct {
	ContextDigest []byte
	ProposerID    int
	Bitmap        []byte
}

func cvDirAPoolLockReqCanonicalBytes(req *cvDirAPoolLockReqScalar) ([]byte, error) {
	if req == nil || len(req.ContextDigest) != 32 || req.ProposerID < 0 || len(req.Bitmap) == 0 {
		return nil, fmt.Errorf("invalid Direction A pool-lock req")
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirAPoolLockReqDomain))
	_ = cvWriteBytes(&wire, req.ContextDigest)
	cvWriteUint64(&wire, uint64(req.ProposerID))
	_ = cvWriteBytes(&wire, req.Bitmap)
	return wire.Bytes(), nil
}

func cvDirADecodePoolLockReq(wire []byte, oldRoster []int, wantCount int) (*cvDirAPoolLockReqScalar, error) {
	r := newCVWireReader(wire)
	domain, err := r.bytes(len(cvDirAPoolLockReqDomain))
	if err != nil || !bytes.Equal(domain, []byte(cvDirAPoolLockReqDomain)) {
		return nil, fmt.Errorf("invalid Direction A pool-lock req domain")
	}
	ctxDigest, err := r.bytes(32)
	if err != nil || len(ctxDigest) != 32 {
		return nil, fmt.Errorf("invalid Direction A pool-lock req context")
	}
	proposer, err := r.uint64()
	if err != nil || proposer > uint64(^uint(0)>>1) {
		return nil, fmt.Errorf("invalid Direction A pool-lock req proposer")
	}
	bitmap, err := r.bytes(4096)
	if err != nil || r.reader.Len() != 0 {
		return nil, fmt.Errorf("invalid Direction A pool-lock req bitmap")
	}
	if !cvMemberInRosterScalar(int(proposer), oldRoster) {
		return nil, fmt.Errorf("Direction A pool-lock proposer outside old roster")
	}
	if _, err := cvDirAValidatePoolBitmap(oldRoster, bitmap, wantCount); err != nil {
		return nil, err
	}
	out := &cvDirAPoolLockReqScalar{ContextDigest: ctxDigest, ProposerID: int(proposer), Bitmap: bitmap}
	canonical, err := cvDirAPoolLockReqCanonicalBytes(out)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical Direction A pool-lock req")
	}
	return out, nil
}

type cvDirAPoolLockShareScalar struct {
	ProposerID int
	PoolDigest []byte
	Signature  []byte
}

func cvDirAPoolLockShareCanonicalBytes(s *cvDirAPoolLockShareScalar) ([]byte, error) {
	if s == nil || s.ProposerID < 0 || len(s.PoolDigest) != 32 || len(s.Signature) == 0 || len(s.Signature) > cvDirAMaxPoolCertBytes {
		return nil, fmt.Errorf("invalid Direction A pool-lock share")
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirAPoolLockShareDomain))
	cvWriteUint64(&wire, uint64(s.ProposerID))
	_ = cvWriteBytes(&wire, s.PoolDigest)
	_ = cvWriteBytes(&wire, s.Signature)
	return wire.Bytes(), nil
}

func cvDirADecodePoolLockShare(wire []byte) (*cvDirAPoolLockShareScalar, error) {
	r := newCVWireReader(wire)
	domain, err := r.bytes(len(cvDirAPoolLockShareDomain))
	if err != nil || !bytes.Equal(domain, []byte(cvDirAPoolLockShareDomain)) {
		return nil, fmt.Errorf("invalid Direction A pool-lock share domain")
	}
	proposer, err := r.uint64()
	if err != nil || proposer > uint64(^uint(0)>>1) {
		return nil, fmt.Errorf("invalid Direction A pool-lock share proposer")
	}
	digest, err := r.bytes(32)
	if err != nil || len(digest) != 32 {
		return nil, fmt.Errorf("invalid Direction A pool-lock share digest")
	}
	sig, err := r.bytes(cvDirAMaxPoolCertBytes)
	if err != nil || len(sig) == 0 || r.reader.Len() != 0 {
		return nil, fmt.Errorf("invalid Direction A pool-lock share signature")
	}
	out := &cvDirAPoolLockShareScalar{ProposerID: int(proposer), PoolDigest: digest, Signature: sig}
	canonical, err := cvDirAPoolLockShareCanonicalBytes(out)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical Direction A pool-lock share")
	}
	return out, nil
}

type cvDirAPoolCertReqScalar struct {
	ContextDigest []byte
	ProposerID    int
	PoolDigest    []byte
	PoolLock      []byte
}

func cvDirAPoolCertReqCanonicalBytes(req *cvDirAPoolCertReqScalar) ([]byte, error) {
	if req == nil || len(req.ContextDigest) != 32 || req.ProposerID < 0 || len(req.PoolDigest) != 32 ||
		len(req.PoolLock) == 0 || len(req.PoolLock) > cvDirAMaxPoolCertBytes {
		return nil, fmt.Errorf("invalid Direction A pool-cert req")
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirAPoolCertReqDomain))
	_ = cvWriteBytes(&wire, req.ContextDigest)
	cvWriteUint64(&wire, uint64(req.ProposerID))
	_ = cvWriteBytes(&wire, req.PoolDigest)
	_ = cvWriteBytes(&wire, req.PoolLock)
	return wire.Bytes(), nil
}

func cvDirADecodePoolCertReq(wire []byte, oldRoster []int) (*cvDirAPoolCertReqScalar, error) {
	r := newCVWireReader(wire)
	domain, err := r.bytes(len(cvDirAPoolCertReqDomain))
	if err != nil || !bytes.Equal(domain, []byte(cvDirAPoolCertReqDomain)) {
		return nil, fmt.Errorf("invalid Direction A pool-cert req domain")
	}
	ctxDigest, err := r.bytes(32)
	if err != nil || len(ctxDigest) != 32 {
		return nil, fmt.Errorf("invalid Direction A pool-cert req context")
	}
	proposer, err := r.uint64()
	if err != nil || proposer > uint64(^uint(0)>>1) {
		return nil, fmt.Errorf("invalid Direction A pool-cert req proposer")
	}
	poolDigest, err := r.bytes(32)
	if err != nil || len(poolDigest) != 32 {
		return nil, fmt.Errorf("invalid Direction A pool-cert req digest")
	}
	poolLock, err := r.bytes(cvDirAMaxPoolCertBytes)
	if err != nil || len(poolLock) == 0 || r.reader.Len() != 0 {
		return nil, fmt.Errorf("invalid Direction A pool-cert req lock")
	}
	if !cvMemberInRosterScalar(int(proposer), oldRoster) {
		return nil, fmt.Errorf("Direction A pool-cert proposer outside old roster")
	}
	out := &cvDirAPoolCertReqScalar{
		ContextDigest: ctxDigest, ProposerID: int(proposer), PoolDigest: poolDigest, PoolLock: poolLock,
	}
	canonical, err := cvDirAPoolCertReqCanonicalBytes(out)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical Direction A pool-cert req")
	}
	return out, nil
}

type cvDirAPoolCertShareScalar struct {
	ProposerID int
	PoolDigest []byte
	Signature  []byte
}

func cvDirAPoolCertShareCanonicalBytes(s *cvDirAPoolCertShareScalar) ([]byte, error) {
	if s == nil || s.ProposerID < 0 || len(s.PoolDigest) != 32 || len(s.Signature) == 0 || len(s.Signature) > cvDirAMaxPoolCertBytes {
		return nil, fmt.Errorf("invalid Direction A pool-cert share")
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirAPoolCertShareDomain))
	cvWriteUint64(&wire, uint64(s.ProposerID))
	_ = cvWriteBytes(&wire, s.PoolDigest)
	_ = cvWriteBytes(&wire, s.Signature)
	return wire.Bytes(), nil
}

func cvDirADecodePoolCertShare(wire []byte) (*cvDirAPoolCertShareScalar, error) {
	r := newCVWireReader(wire)
	domain, err := r.bytes(len(cvDirAPoolCertShareDomain))
	if err != nil || !bytes.Equal(domain, []byte(cvDirAPoolCertShareDomain)) {
		return nil, fmt.Errorf("invalid Direction A pool-cert share domain")
	}
	proposer, err := r.uint64()
	if err != nil || proposer > uint64(^uint(0)>>1) {
		return nil, fmt.Errorf("invalid Direction A pool-cert share proposer")
	}
	digest, err := r.bytes(32)
	if err != nil || len(digest) != 32 {
		return nil, fmt.Errorf("invalid Direction A pool-cert share digest")
	}
	sig, err := r.bytes(cvDirAMaxPoolCertBytes)
	if err != nil || len(sig) == 0 || r.reader.Len() != 0 {
		return nil, fmt.Errorf("invalid Direction A pool-cert share sig")
	}
	out := &cvDirAPoolCertShareScalar{ProposerID: int(proposer), PoolDigest: digest, Signature: sig}
	canonical, err := cvDirAPoolCertShareCanonicalBytes(out)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical Direction A pool-cert share")
	}
	return out, nil
}

type cvDirAFreezeEchoScalar struct {
	ContextDigest []byte
	ProposerID    int
	Bitmap        []byte
	PoolLock      []byte
	PoolCert      []byte
}

func cvDirAFreezeEchoCanonicalBytes(e *cvDirAFreezeEchoScalar) ([]byte, error) {
	if e == nil || len(e.ContextDigest) != 32 || e.ProposerID < 0 || len(e.Bitmap) == 0 ||
		len(e.PoolLock) == 0 || len(e.PoolLock) > cvDirAMaxPoolCertBytes ||
		len(e.PoolCert) == 0 || len(e.PoolCert) > cvDirAMaxPoolCertBytes {
		return nil, fmt.Errorf("invalid Direction A freeze echo")
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirAFreezeEchoDomain))
	_ = cvWriteBytes(&wire, e.ContextDigest)
	cvWriteUint64(&wire, uint64(e.ProposerID))
	_ = cvWriteBytes(&wire, e.Bitmap)
	_ = cvWriteBytes(&wire, e.PoolLock)
	_ = cvWriteBytes(&wire, e.PoolCert)
	return wire.Bytes(), nil
}

func cvDirADecodeFreezeEcho(wire []byte, oldRoster []int, wantCount int) (*cvDirAFreezeEchoScalar, error) {
	r := newCVWireReader(wire)
	domain, err := r.bytes(len(cvDirAFreezeEchoDomain))
	if err != nil || !bytes.Equal(domain, []byte(cvDirAFreezeEchoDomain)) {
		return nil, fmt.Errorf("invalid Direction A freeze echo domain")
	}
	ctxDigest, err := r.bytes(32)
	if err != nil || len(ctxDigest) != 32 {
		return nil, fmt.Errorf("invalid Direction A freeze echo context")
	}
	proposer, err := r.uint64()
	if err != nil || proposer > uint64(^uint(0)>>1) {
		return nil, fmt.Errorf("invalid Direction A freeze echo proposer")
	}
	bitmap, err := r.bytes(4096)
	if err != nil {
		return nil, fmt.Errorf("invalid Direction A freeze echo bitmap")
	}
	poolLock, err := r.bytes(cvDirAMaxPoolCertBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid Direction A freeze echo lock")
	}
	poolCert, err := r.bytes(cvDirAMaxPoolCertBytes)
	if err != nil || r.reader.Len() != 0 {
		return nil, fmt.Errorf("invalid Direction A freeze echo cert")
	}
	if !cvMemberInRosterScalar(int(proposer), oldRoster) {
		return nil, fmt.Errorf("Direction A freeze echo proposer outside old roster")
	}
	if _, err := cvDirAValidatePoolBitmap(oldRoster, bitmap, wantCount); err != nil {
		return nil, err
	}
	out := &cvDirAFreezeEchoScalar{
		ContextDigest: ctxDigest, ProposerID: int(proposer), Bitmap: bitmap, PoolLock: poolLock, PoolCert: poolCert,
	}
	canonical, err := cvDirAFreezeEchoCanonicalBytes(out)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical Direction A freeze echo")
	}
	return out, nil
}

func cvDirAVerifyPoolLockAndCertScalar(
	ctxDigest []byte, proposerID int, bitmap, poolLock, poolCert []byte,
	oldRoster []int, params cvScalarParams, controlSigner *tblsThresholdSigner,
) error {
	if len(ctxDigest) != 32 || !cvMemberInRosterScalar(proposerID, oldRoster) ||
		!cvScalarSignerHasRole(controlSigner, cvScalarRoleControl) ||
		controlSigner.Threshold() != params.decisionThreshold {
		return fmt.Errorf("invalid Direction A pool-cert verifier input")
	}
	if _, err := cvDirAValidatePoolBitmap(oldRoster, bitmap, params.poolSize); err != nil {
		return err
	}
	poolDigest := cvDirAPoolDigestScalar(ctxDigest, proposerID, bitmap)
	lockStmt := cvDirAPoolLockStatementScalar(ctxDigest, proposerID, poolDigest)
	if !controlSigner.VerifyRecovered(cvDirAPoolLockDomain, lockStmt, poolLock) {
		return fmt.Errorf("invalid Direction A PoolLock")
	}
	certStmt := cvDirAPoolCertStatementScalar(ctxDigest, proposerID, poolDigest, poolLock)
	if !controlSigner.VerifyRecovered(cvDirAPoolCertDomain, certStmt, poolCert) {
		return fmt.Errorf("invalid Direction A PoolCert")
	}
	return nil
}

func cvDirAVerifyFreezeEchoScalar(
	echo *cvDirAFreezeEchoScalar, expectedCtx []byte, oldRoster []int, params cvScalarParams, controlSigner *tblsThresholdSigner,
) error {
	if echo == nil || len(expectedCtx) != 32 || !bytes.Equal(echo.ContextDigest, expectedCtx) {
		return fmt.Errorf("invalid Direction A freeze echo context")
	}
	return cvDirAVerifyPoolLockAndCertScalar(
		echo.ContextDigest, echo.ProposerID, echo.Bitmap, echo.PoolLock, echo.PoolCert,
		oldRoster, params, controlSigner,
	)
}

// High-threshold n_o - f_o permutation coin pi ([C4] fix: MUST use controlSigner, NEVER coinSigner).
func cvDirAPermCoinStatementScalar(ctxDigest []byte) []byte {
	return hashBytes([]byte(cvDirAPermCoinDomain), ctxDigest)
}

func cvDirASignPermCoinShareScalar(ctxDigest []byte, signer int, controlSigner *tblsThresholdSigner, params cvScalarParams) ([]byte, error) {
	if len(ctxDigest) != 32 || !cvScalarSignerHasRole(controlSigner, cvScalarRoleControl) ||
		controlSigner.Threshold() != params.decisionThreshold {
		return nil, fmt.Errorf("Direction A perm coin requires high-threshold controlSigner (n_o - f_o)")
	}
	stmt := cvDirAPermCoinStatementScalar(ctxDigest)
	return controlSigner.SignShare(signer, cvDirAPermCoinDomain, stmt)
}

func cvDirAVerifyPermCoinShareScalar(ctxDigest []byte, signer int, share []byte, controlSigner *tblsThresholdSigner, params cvScalarParams) bool {
	if len(ctxDigest) != 32 || !cvScalarSignerHasRole(controlSigner, cvScalarRoleControl) ||
		controlSigner.Threshold() != params.decisionThreshold {
		return false
	}
	stmt := cvDirAPermCoinStatementScalar(ctxDigest)
	return controlSigner.VerifyShare(signer, cvDirAPermCoinDomain, stmt, share)
}

func cvDirARecoverPermCoinScalar(ctxDigest []byte, shares map[int][]byte, controlSigner *tblsThresholdSigner, params cvScalarParams) ([]byte, error) {
	if len(ctxDigest) != 32 || !cvScalarSignerHasRole(controlSigner, cvScalarRoleControl) ||
		controlSigner.Threshold() != params.decisionThreshold {
		return nil, fmt.Errorf("Direction A perm coin recovery requires high-threshold controlSigner")
	}
	stmt := cvDirAPermCoinStatementScalar(ctxDigest)
	sig, err := controlSigner.Recover(cvDirAPermCoinDomain, stmt, shares)
	if err != nil {
		return nil, err
	}
	if !controlSigner.VerifyRecovered(cvDirAPermCoinDomain, stmt, sig) {
		return nil, fmt.Errorf("invalid Direction A recovered perm coin")
	}
	return sig, nil
}

type cvDirAPermCoinShareMsgScalar struct {
	ContextDigest []byte
	Signature     []byte
}

func cvDirAPermCoinShareMsgCanonicalBytes(m *cvDirAPermCoinShareMsgScalar) ([]byte, error) {
	if m == nil || len(m.ContextDigest) != 32 || len(m.Signature) == 0 || len(m.Signature) > cvDirAMaxPermCoinShareBytes {
		return nil, fmt.Errorf("invalid Direction A perm coin share message")
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirAPermCoinShareDomain))
	_ = cvWriteBytes(&wire, m.ContextDigest)
	_ = cvWriteBytes(&wire, m.Signature)
	return wire.Bytes(), nil
}

func cvDirADecodePermCoinShareMsg(wire []byte) (*cvDirAPermCoinShareMsgScalar, error) {
	r := newCVWireReader(wire)
	domain, err := r.bytes(len(cvDirAPermCoinShareDomain))
	if err != nil || !bytes.Equal(domain, []byte(cvDirAPermCoinShareDomain)) {
		return nil, fmt.Errorf("invalid Direction A perm coin share domain")
	}
	ctxDigest, err := r.bytes(32)
	if err != nil || len(ctxDigest) != 32 {
		return nil, fmt.Errorf("invalid Direction A perm coin share context")
	}
	sig, err := r.bytes(cvDirAMaxPermCoinShareBytes)
	if err != nil || len(sig) == 0 || r.reader.Len() != 0 {
		return nil, fmt.Errorf("invalid Direction A perm coin share body")
	}
	out := &cvDirAPermCoinShareMsgScalar{ContextDigest: ctxDigest, Signature: sig}
	canonical, err := cvDirAPermCoinShareMsgCanonicalBytes(out)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical Direction A perm coin share message")
	}
	return out, nil
}

func cvDirAPermutationFromCoinScalar(oldRoster []int, coinSig []byte) ([]int, map[int]int, error) {
	if len(oldRoster) == 0 || !equalInts(oldRoster, sortedUnique(oldRoster)) || len(coinSig) == 0 {
		return nil, nil, fmt.Errorf("invalid Direction A permutation input")
	}
	order := append([]int(nil), oldRoster...)
	for i := len(order) - 1; i > 0; i-- {
		var step [4]byte
		binary.BigEndian.PutUint32(step[:], uint32(i))
		h := sha256.New()
		h.Write([]byte(cvDirAPermShuffleDomain))
		h.Write(coinSig)
		h.Write(step[:])
		sum := h.Sum(nil)
		j := int(binary.BigEndian.Uint64(sum[:8]) % uint64(i+1))
		order[i], order[j] = order[j], order[i]
	}
	rank := make(map[int]int, len(order))
	for idx, id := range order {
		rank[id] = idx
	}
	return order, rank, nil
}

type cvDirAAggReqScalar struct {
	ContextDigest []byte
	ProposerID    int
	Bitmap        []byte
	PoolLock      []byte
	PoolCert      []byte
}

func cvDirAAggReqCanonicalBytes(req *cvDirAAggReqScalar) ([]byte, error) {
	if req == nil || len(req.ContextDigest) != 32 || req.ProposerID < 0 || len(req.Bitmap) == 0 ||
		len(req.PoolLock) == 0 || len(req.PoolCert) == 0 {
		return nil, fmt.Errorf("invalid Direction A agg req")
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirAAggReqDomain))
	_ = cvWriteBytes(&wire, req.ContextDigest)
	cvWriteUint64(&wire, uint64(req.ProposerID))
	_ = cvWriteBytes(&wire, req.Bitmap)
	_ = cvWriteBytes(&wire, req.PoolLock)
	_ = cvWriteBytes(&wire, req.PoolCert)
	return wire.Bytes(), nil
}

func cvDirADecodeAggReq(wire []byte, oldRoster []int, wantCount int) (*cvDirAAggReqScalar, error) {
	r := newCVWireReader(wire)
	domain, err := r.bytes(len(cvDirAAggReqDomain))
	if err != nil || !bytes.Equal(domain, []byte(cvDirAAggReqDomain)) {
		return nil, fmt.Errorf("invalid Direction A agg req domain")
	}
	ctxDigest, err := r.bytes(32)
	if err != nil || len(ctxDigest) != 32 {
		return nil, fmt.Errorf("invalid Direction A agg req context")
	}
	proposer, err := r.uint64()
	if err != nil || proposer > uint64(^uint(0)>>1) {
		return nil, fmt.Errorf("invalid Direction A agg req proposer")
	}
	bitmap, err := r.bytes(4096)
	if err != nil {
		return nil, fmt.Errorf("invalid Direction A agg req bitmap")
	}
	poolLock, err := r.bytes(cvDirAMaxPoolCertBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid Direction A agg req lock")
	}
	poolCert, err := r.bytes(cvDirAMaxPoolCertBytes)
	if err != nil || r.reader.Len() != 0 {
		return nil, fmt.Errorf("invalid Direction A agg req cert")
	}
	if !cvMemberInRosterScalar(int(proposer), oldRoster) {
		return nil, fmt.Errorf("Direction A agg req proposer outside old roster")
	}
	if _, err := cvDirAValidatePoolBitmap(oldRoster, bitmap, wantCount); err != nil {
		return nil, err
	}
	out := &cvDirAAggReqScalar{
		ContextDigest: ctxDigest, ProposerID: int(proposer), Bitmap: bitmap, PoolLock: poolLock, PoolCert: poolCert,
	}
	canonical, err := cvDirAAggReqCanonicalBytes(out)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical Direction A agg req")
	}
	return out, nil
}

type cvDirAAggShareScalar struct {
	Header                cvAggregateHeaderScalar
	SelectedDealersDigest []byte
	Share                 []byte
}

func cvDirAAggShareCanonicalBytes(s *cvDirAAggShareScalar) ([]byte, error) {
	if s == nil || len(s.SelectedDealersDigest) != 32 || len(s.Share) == 0 || len(s.Share) > cvMaxComponentSignatureBytes {
		return nil, fmt.Errorf("invalid Direction A agg share")
	}
	headerWire, err := cvAggregateHeaderScalarCanonicalBytes(&s.Header)
	if err != nil {
		return nil, err
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirAAggShareDomain))
	_ = cvWriteBytes(&wire, headerWire)
	_ = cvWriteBytes(&wire, s.SelectedDealersDigest)
	_ = cvWriteBytes(&wire, s.Share)
	return wire.Bytes(), nil
}

func cvDirADecodeAggShare(wire []byte) (*cvDirAAggShareScalar, error) {
	r := newCVWireReader(wire)
	domain, err := r.bytes(len(cvDirAAggShareDomain))
	if err != nil || !bytes.Equal(domain, []byte(cvDirAAggShareDomain)) {
		return nil, fmt.Errorf("invalid Direction A agg share domain")
	}
	headerWire, err := r.bytes(1 << 12)
	if err != nil {
		return nil, fmt.Errorf("invalid Direction A agg share header")
	}
	header, err := cvDecodeAggregateHeaderScalar(headerWire)
	if err != nil {
		return nil, err
	}
	selDealersDigest, err := r.bytes(32)
	if err != nil || len(selDealersDigest) != 32 {
		return nil, fmt.Errorf("invalid Direction A agg share selected-dealers digest")
	}
	share, err := r.bytes(cvMaxComponentSignatureBytes)
	if err != nil || len(share) == 0 || r.reader.Len() != 0 {
		return nil, fmt.Errorf("invalid Direction A agg share sig")
	}
	out := &cvDirAAggShareScalar{
		Header: *header, SelectedDealersDigest: selDealersDigest, Share: share,
	}
	canonical, err := cvDirAAggShareCanonicalBytes(out)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical Direction A agg share")
	}
	return out, nil
}

func cvDirASelectedDealersDigestScalar(selectedDealers []int) []byte {
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirASelectedDealersDomain))
	_ = cvWriteUint32(&wire, len(selectedDealers))
	for _, d := range selectedDealers {
		cvWriteUint64(&wire, uint64(d))
	}
	return hashBytes([]byte(cvDirASelectedDealersDomain), wire.Bytes())
}

func cvDirASelectionDigestScalar(selectedDealersDigest, aggregateDigest, payloadDigest []byte) ([]byte, error) {
	if len(selectedDealersDigest) != 32 || len(aggregateDigest) != 32 || len(payloadDigest) != 32 {
		return nil, fmt.Errorf("invalid Direction A selection digest inputs")
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirASelectionDigestDomain))
	_ = cvWriteBytes(&wire, selectedDealersDigest)
	_ = cvWriteBytes(&wire, aggregateDigest)
	_ = cvWriteBytes(&wire, payloadDigest)
	return hashBytes([]byte(cvDirASelectionDigestDomain), wire.Bytes()), nil
}

type cvDirAAgreementObjectScalar struct {
	Header                cvAggregateHeaderScalar
	SelectedDealersDigest []byte
	PoolBitmap            []byte
	PoolLock              []byte
	PoolCert              []byte
	AggCert               cvAPDBLockScalar
}

func cvDirAAgreementObjectCanonicalBytes(obj *cvDirAAgreementObjectScalar) ([]byte, error) {
	if obj == nil || len(obj.SelectedDealersDigest) != 32 ||
		len(obj.PoolBitmap) == 0 || len(obj.PoolLock) == 0 || len(obj.PoolCert) == 0 {
		return nil, fmt.Errorf("invalid Direction A agreement object")
	}
	headerWire, err := cvAggregateHeaderScalarCanonicalBytes(&obj.Header)
	if err != nil {
		return nil, err
	}
	aggCertWire, err := cvAPDBLockScalarCanonicalBytes(&obj.AggCert)
	if err != nil {
		return nil, err
	}
	var wire bytes.Buffer
	_ = cvWriteBytes(&wire, []byte(cvDirAAgreementObjectDomain))
	_ = cvWriteBytes(&wire, headerWire)
	_ = cvWriteBytes(&wire, obj.SelectedDealersDigest)
	_ = cvWriteBytes(&wire, obj.PoolBitmap)
	_ = cvWriteBytes(&wire, obj.PoolLock)
	_ = cvWriteBytes(&wire, obj.PoolCert)
	_ = cvWriteBytes(&wire, aggCertWire)
	if wire.Len() > cvDirAMaxAggObjectBytes {
		return nil, fmt.Errorf("Direction A agreement object exceeds wire cap")
	}
	return wire.Bytes(), nil
}

func cvDirADecodeAgreementObject(wire []byte, oldRoster []int, wantCount int) (*cvDirAAgreementObjectScalar, error) {
	if len(wire) == 0 || len(wire) > cvDirAMaxAggObjectBytes {
		return nil, fmt.Errorf("invalid Direction A agreement object wire size")
	}
	r := newCVWireReader(wire)
	domain, err := r.bytes(len(cvDirAAgreementObjectDomain))
	if err != nil || !bytes.Equal(domain, []byte(cvDirAAgreementObjectDomain)) {
		return nil, fmt.Errorf("invalid Direction A agreement object domain")
	}
	headerWire, err := r.bytes(1 << 12)
	if err != nil {
		return nil, fmt.Errorf("invalid Direction A agreement object header")
	}
	header, err := cvDecodeAggregateHeaderScalar(headerWire)
	if err != nil {
		return nil, err
	}
	selDealersDigest, err := r.bytes(32)
	if err != nil || len(selDealersDigest) != 32 {
		return nil, fmt.Errorf("invalid Direction A agreement object selected-dealers digest")
	}
	bitmap, err := r.bytes(4096)
	if err != nil {
		return nil, fmt.Errorf("invalid Direction A agreement object bitmap")
	}
	poolLock, err := r.bytes(cvDirAMaxPoolCertBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid Direction A agreement object pool lock")
	}
	poolCert, err := r.bytes(cvDirAMaxPoolCertBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid Direction A agreement object pool cert")
	}
	aggCertWire, err := r.bytes(cvMaxComponentSignatureBytes + 256)
	if err != nil || r.reader.Len() != 0 {
		return nil, fmt.Errorf("invalid Direction A agreement object agg cert")
	}
	aggCert, err := cvDecodeAPDBLockScalar(aggCertWire)
	if err != nil {
		return nil, err
	}
	if _, err := cvDirAValidatePoolBitmap(oldRoster, bitmap, wantCount); err != nil {
		return nil, err
	}
	obj := &cvDirAAgreementObjectScalar{
		Header: *header, SelectedDealersDigest: selDealersDigest,
		PoolBitmap: bitmap, PoolLock: poolLock, PoolCert: poolCert, AggCert: *aggCert,
	}
	canonical, err := cvDirAAgreementObjectCanonicalBytes(obj)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, fmt.Errorf("non-canonical Direction A agreement object")
	}
	return obj, nil
}

// cvDirAVerifyAgreementObjectScalar is the 5-check ExternalValidityQ(A) MVBA predicate.
func cvDirAVerifyAgreementObjectScalar(
	obj *cvDirAAgreementObjectScalar, expectedCtx []byte, oldRoster []int, params cvScalarParams,
	apdbSigner, controlSigner *tblsThresholdSigner,
) error {
	if obj == nil || len(expectedCtx) != 32 || !bytes.Equal(obj.Header.ContextDigest, expectedCtx) ||
		len(obj.SelectedDealersDigest) != 32 {
		return fmt.Errorf("invalid Direction A agreement context")
	}
	if !cvMemberInRosterScalar(obj.Header.ProposerID, oldRoster) {
		return fmt.Errorf("Direction A agreement proposer outside old roster")
	}
	if _, err := cvDirAValidatePoolBitmap(oldRoster, obj.PoolBitmap, params.poolSize); err != nil {
		return err
	}
	wantPoolDigest := cvDirAPoolDigestScalar(obj.Header.ContextDigest, obj.Header.ProposerID, obj.PoolBitmap)
	if !bytes.Equal(obj.Header.PoolDigest, wantPoolDigest) {
		return fmt.Errorf("Direction A agreement pool digest mismatch")
	}
	if err := cvDirAVerifyPoolLockAndCertScalar(
		obj.Header.ContextDigest, obj.Header.ProposerID, obj.PoolBitmap, obj.PoolLock, obj.PoolCert,
		oldRoster, params, controlSigner,
	); err != nil {
		return err
	}
	wantSelectionDigest, err := cvDirASelectionDigestScalar(
		obj.SelectedDealersDigest, obj.Header.AggregateDigest, obj.Header.PayloadDigest,
	)
	if err != nil || !bytes.Equal(obj.Header.SelectionDigest, wantSelectionDigest) {
		return fmt.Errorf("Direction A agreement SelectionDigest binding mismatch")
	}
	wantInstance, err := cvAggregateInstanceDigestScalar(
		obj.Header.ContextDigest, obj.Header.ProposerID, obj.Header.PoolDigest, obj.Header.SelectionDigest,
	)
	if err != nil || !bytes.Equal(obj.Header.APDBInstance, wantInstance) {
		return fmt.Errorf("Direction A agreement APDBInstance binding mismatch")
	}
	if !bytes.Equal(obj.AggCert.InstanceDigest, obj.Header.APDBInstance) ||
		!bytes.Equal(obj.AggCert.Root, obj.Header.APDBRoot) {
		return fmt.Errorf("Direction A agreement AggCert header mismatch")
	}
	return cvVerifyAPDBLockScalar(&obj.AggCert, apdbSigner)
}
