package core

import (
	"bytes"
	"container/heap"
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"
)

const (
	cvDirAMaterializeWorkers = 2
	cvDirAPrefixBatchCap     = 16
	cvDirAPullLocksCooldown  = 1000 * time.Millisecond
)

type cvDirACompCacheEntry struct {
	valid  bool
	leaf   *cvLeafScalar
	digest []byte
}

type cvDirACompInFlight struct {
	ready chan struct{}
	entry *cvDirACompCacheEntry
}

type cvDirAMatResult struct {
	header                *cvAggregateHeaderScalar
	selectedDealersDigest []byte
	share                 []byte
	err                   error
}

type cvDirAMatInFlight struct {
	ready  chan struct{}
	result *cvDirAMatResult
}

type cvDirAAggQueueItem struct {
	req        cvDirAAggReqScalar
	poolDigest string
	rank       int
	requesters map[int]struct{}
	index      int
}

type cvDirAAggHeap []*cvDirAAggQueueItem

func (h cvDirAAggHeap) Len() int { return len(h) }
func (h cvDirAAggHeap) Less(i, j int) bool {
	if h[i].rank != h[j].rank {
		return h[i].rank < h[j].rank
	}
	return h[i].req.ProposerID < h[j].req.ProposerID
}
func (h cvDirAAggHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *cvDirAAggHeap) Push(x any) {
	item := x.(*cvDirAAggQueueItem)
	item.index = len(*h)
	*h = append(*h, item)
}
func (h *cvDirAAggHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*h = old[:n-1]
	return item
}

type cvDirAServiceScalar struct {
	ctx        context.Context
	cancel     context.CancelFunc
	oldService *cvAPDBNetworkServiceScalar
	leafCtx    *cvLeafContextScalar
	ctxDigest  []byte
	params     cvScalarParams

	mu                  sync.Mutex
	compLocks           map[int]cvDirACompLockScalar
	compLockNotify      chan struct{}
	lastPullAt          map[int]time.Time
	pendingPoolLockReqs map[int]cvDirAPoolLockReqScalar

	frozen            bool
	freezeNotify      chan struct{}
	poolLockReserved  map[int]string
	poolLockSigned    map[int]cvDirAPoolLockShareScalar
	poolCertReserved  map[int]string
	poolCertSigned    map[int]cvDirAPoolCertShareScalar
	ownPoolBitmap     []byte
	ownPoolDigest     []byte
	ownPoolLockShares map[int][]byte
	ownPoolLock       []byte
	ownPoolCertShares map[int][]byte
	certifiedPools    map[int]cvDirAFreezeEchoScalar
	firstFreezeSent   bool

	permCoinShare   []byte
	permCoinShares  map[int][]byte
	permCoinReplied map[int]struct{}
	permCoinSig     []byte
	permOrder       []int
	permRank        map[int]int
	permReady       chan struct{}
	permClosed      bool

	compCache    map[string]*cvDirACompCacheEntry
	compInFlight map[string]*cvDirACompInFlight

	prePermAggReqs map[string]*cvDirAAggQueueItem
	aggQueue       cvDirAAggHeap
	aggQueueByPool map[string]*cvDirAAggQueueItem
	aggWakeCh      chan struct{}
	aggMatCache    map[string]*cvDirAMatResult
	aggMatInFlight map[string]*cvDirAMatInFlight
	aggSharesByKey map[string]map[int][]byte

	aggDone        *cvDirAAgreementObjectScalar
	aggDoneWire    []byte
	aggDoneReady   chan struct{}
	aggDoneClosed  bool
	aggDoneReplied map[int]struct{}

	wg sync.WaitGroup
}

func newCVDirAServiceScalar(
	parentCtx context.Context, oldService *cvAPDBNetworkServiceScalar,
) *cvDirAServiceScalar {
	ctx, cancel := context.WithCancel(parentCtx)
	s := &cvDirAServiceScalar{
		ctx:                 ctx,
		cancel:              cancel,
		oldService:          oldService,
		leafCtx:             oldService.cfg.LeafContext,
		ctxDigest:           append([]byte(nil), oldService.cfg.ExpectedContext...),
		params:              oldService.cfg.Params,
		compLocks:           make(map[int]cvDirACompLockScalar, len(oldService.cfg.OldRoster)),
		compLockNotify:      make(chan struct{}),
		lastPullAt:          make(map[int]time.Time, len(oldService.cfg.OldRoster)),
		pendingPoolLockReqs: make(map[int]cvDirAPoolLockReqScalar, len(oldService.cfg.OldRoster)),
		freezeNotify:        make(chan struct{}),
		poolLockReserved:    make(map[int]string, len(oldService.cfg.OldRoster)),
		poolLockSigned:      make(map[int]cvDirAPoolLockShareScalar, len(oldService.cfg.OldRoster)),
		poolCertReserved:    make(map[int]string, len(oldService.cfg.OldRoster)),
		poolCertSigned:      make(map[int]cvDirAPoolCertShareScalar, len(oldService.cfg.OldRoster)),
		ownPoolLockShares:   make(map[int][]byte, len(oldService.cfg.OldRoster)),
		ownPoolCertShares:   make(map[int][]byte, len(oldService.cfg.OldRoster)),
		certifiedPools:      make(map[int]cvDirAFreezeEchoScalar, len(oldService.cfg.OldRoster)),
		permCoinShares:      make(map[int][]byte, len(oldService.cfg.OldRoster)),
		permCoinReplied:     make(map[int]struct{}, len(oldService.cfg.OldRoster)),
		permReady:           make(chan struct{}),
		compCache:           make(map[string]*cvDirACompCacheEntry, len(oldService.cfg.OldRoster)),
		compInFlight:        make(map[string]*cvDirACompInFlight, len(oldService.cfg.OldRoster)),
		prePermAggReqs:      make(map[string]*cvDirAAggQueueItem, len(oldService.cfg.OldRoster)),
		aggQueueByPool:      make(map[string]*cvDirAAggQueueItem, len(oldService.cfg.OldRoster)),
		aggWakeCh:           make(chan struct{}, 1),
		aggMatCache:         make(map[string]*cvDirAMatResult, 8),
		aggMatInFlight:      make(map[string]*cvDirAMatInFlight, 8),
		aggSharesByKey:      make(map[string]map[int][]byte, 8),
		aggDoneReady:        make(chan struct{}),
		aggDoneReplied:      make(map[int]struct{}, len(oldService.cfg.OldRoster)),
	}
	heap.Init(&s.aggQueue)
	for w := 0; w < cvDirAMaterializeWorkers; w++ {
		s.wg.Add(1)
		go s.runMaterializeWorker()
	}
	return s
}

func (s *cvDirAServiceScalar) Close() {
	if s == nil {
		return
	}
	s.cancel()
	s.wakeAggWorkers()
	s.wg.Wait()
}

func (s *cvDirAServiceScalar) wakeAggWorkers() {
	select {
	case s.aggWakeCh <- struct{}{}:
	default:
	}
}

func (s *cvDirAServiceScalar) notifyCompLocksLocked() {
	close(s.compLockNotify)
	s.compLockNotify = make(chan struct{})
}

func (s *cvDirAServiceScalar) notifyFreezeLocked() {
	close(s.freezeNotify)
	s.freezeNotify = make(chan struct{})
}

func cvDirACompCacheKey(dealerID int, root []byte) string {
	return fmt.Sprintf("%d:%s", dealerID, hex.EncodeToString(root))
}

func (s *cvDirAServiceScalar) DisperseOwnComponent(ctx context.Context, material *cvBuiltLeafMaterialScalar) error {
	if s == nil || ctx == nil || material == nil || material.leaf == nil || len(material.wire) == 0 {
		return fmt.Errorf("invalid Direction A own component dispersal input")
	}
	localNode := s.oldService.cfg.LocalNode
	instance, err := cvComponentInstanceDigestScalar(s.ctxDigest, localNode)
	if err != nil {
		return err
	}
	s.oldService.mu.Lock()
	shardBytes := s.oldService.cfg.ShardBytes
	s.oldService.mu.Unlock()
	encoded, err := cvAPDBEncodeSizedScalar(
		instance, material.wire, s.oldService.cfg.DataShards, s.oldService.cfg.TotalShards, shardBytes, s.oldService.cfg.MaximumPayload,
	)
	if err != nil {
		return err
	}
	lock, err := s.oldService.Lock(ctx, encoded)
	if err != nil {
		return err
	}
	s.oldService.cacheDealerPayloadScalar(instance, material.wire)

	cl := cvDirACompLockScalar{
		ContextDigest: append([]byte(nil), s.ctxDigest...),
		DealerID:      localNode,
		Lock:          *lock,
	}
	wire, err := cvDirACompLockScalarCanonicalBytes(&cl)
	if err != nil {
		return err
	}

	s.mu.Lock()
	key := cvDirACompCacheKey(localNode, lock.Root)
	s.compCache[key] = &cvDirACompCacheEntry{
		valid:  true,
		leaf:   material.leaf,
		digest: append([]byte(nil), material.leaf.Digest...),
	}
	if _, exists := s.compLocks[localNode]; !exists {
		s.compLocks[localNode] = cl
		s.notifyCompLocksLocked()
	}
	s.mu.Unlock()

	for _, member := range s.oldService.cfg.OldRoster {
		if member != localNode {
			_ = s.oldService.send(member, cvTagDirACompLockScalar, wire)
		}
	}
	return nil
}

func (s *cvDirAServiceScalar) handleMessage(msg Message) {
	switch msg.Tag {
	case cvTagDirACompLockScalar:
		s.handleCompLock(msg)
	case cvTagDirAPullLocksScalar:
		s.handlePullLocks(msg)
	case cvTagDirAPushLocksScalar:
		s.handlePushLocks(msg)
	case cvTagDirAPoolLockReqScalar:
		s.handlePoolLockReq(msg)
	case cvTagDirAPoolLockShareScalar:
		s.handlePoolLockShare(msg)
	case cvTagDirAPoolCertReqScalar:
		s.handlePoolCertReq(msg)
	case cvTagDirAPoolCertShareScalar:
		s.handlePoolCertShare(msg)
	case cvTagDirAFreezeEchoScalar:
		s.handleFreezeEcho(msg)
	case cvTagDirAPermCoinShareScalar:
		s.handlePermCoinShare(msg)
	case cvTagDirAAggReqScalar:
		s.handleAggReq(msg)
	case cvTagDirAAggShareScalar:
		s.handleAggShare(msg)
	case cvTagDirAAggDoneScalar:
		s.handleAggDone(msg)
	}
}

func (s *cvDirAServiceScalar) ingestCompLocks(locks []cvDirACompLockScalar) {
	var added bool
	var toProcess []cvDirAPoolLockReqScalar
	s.mu.Lock()
	for _, cl := range locks {
		if _, exists := s.compLocks[cl.DealerID]; !exists {
			s.compLocks[cl.DealerID] = cl
			added = true
		}
	}
	if added {
		s.notifyCompLocksLocked()
		for proposer, req := range s.pendingPoolLockReqs {
			if len(s.missingLocksForBitmapLocked(req.Bitmap)) == 0 {
				toProcess = append(toProcess, req)
				delete(s.pendingPoolLockReqs, proposer)
			}
		}
	}
	s.mu.Unlock()
	for _, req := range toProcess {
		s.processPoolLockReq(req.ProposerID, &req)
	}
}

func (s *cvDirAServiceScalar) missingLocksForBitmapLocked(bitmap []byte) []int {
	var missing []int
	for _, id := range s.oldService.cfg.OldRoster {
		if cvDirABitmapContains(s.oldService.cfg.OldRoster, bitmap, id) {
			if _, ok := s.compLocks[id]; !ok {
				missing = append(missing, id)
			}
		}
	}
	return missing
}

func (s *cvDirAServiceScalar) broadcastPullLocks(dealers []int) {
	if len(dealers) == 0 {
		return
	}
	now := time.Now()
	s.mu.Lock()
	var reqDealers []int
	for _, id := range sortedUnique(dealers) {
		if _, have := s.compLocks[id]; have {
			continue
		}
		if last, ok := s.lastPullAt[id]; ok && now.Sub(last) < cvDirAPullLocksCooldown {
			continue
		}
		s.lastPullAt[id] = now
		reqDealers = append(reqDealers, id)
	}
	s.mu.Unlock()
	if len(reqDealers) == 0 {
		return
	}
	wire, err := cvDirAPullLocksCanonicalBytes(&cvDirAPullLocksScalar{
		ContextDigest: s.ctxDigest, DealerIDs: reqDealers,
	})
	if err != nil {
		return
	}
	for _, member := range s.oldService.cfg.OldRoster {
		if member != s.oldService.cfg.LocalNode {
			_ = s.oldService.sendPriorityAsync(member, cvTagDirAPullLocksScalar, wire, nil)
		}
	}
}

func (s *cvDirAServiceScalar) handleCompLock(msg Message) {
	cl, err := cvDirADecodeCompLockScalar(msg.Body)
	if err != nil || cvDirAVerifyCompLockScalar(cl, s.ctxDigest, s.oldService.cfg.OldRoster, s.oldService.apdbSigner) != nil {
		return
	}
	s.ingestCompLocks([]cvDirACompLockScalar{*cl})
}

func (s *cvDirAServiceScalar) handlePullLocks(msg Message) {
	req, err := cvDirADecodePullLocks(msg.Body, len(s.oldService.cfg.OldRoster))
	if err != nil || !bytes.Equal(req.ContextDigest, s.ctxDigest) {
		return
	}
	s.mu.Lock()
	var reply []cvDirACompLockScalar
	for _, id := range req.DealerIDs {
		if cl, ok := s.compLocks[id]; ok {
			reply = append(reply, cl)
		}
	}
	s.mu.Unlock()
	if len(reply) == 0 {
		return
	}
	sort.Slice(reply, func(i, j int) bool { return reply[i].DealerID < reply[j].DealerID })
	wire, err := cvDirAPushLocksCanonicalBytes(&cvDirAPushLocksScalar{ContextDigest: s.ctxDigest, Locks: reply})
	if err == nil {
		_ = s.oldService.sendPriorityAsync(msg.From, cvTagDirAPushLocksScalar, wire, nil)
	}
}

func (s *cvDirAServiceScalar) handlePushLocks(msg Message) {
	resp, err := cvDirADecodePushLocks(msg.Body, len(s.oldService.cfg.OldRoster))
	if err != nil || !bytes.Equal(resp.ContextDigest, s.ctxDigest) {
		return
	}
	var valid []cvDirACompLockScalar
	for i := range resp.Locks {
		if cvDirAVerifyCompLockScalar(&resp.Locks[i], s.ctxDigest, s.oldService.cfg.OldRoster, s.oldService.apdbSigner) == nil {
			valid = append(valid, resp.Locks[i])
		}
	}
	if len(valid) > 0 {
		s.ingestCompLocks(valid)
	}
}

func (s *cvDirAServiceScalar) handlePoolLockReq(msg Message) {
	req, err := cvDirADecodePoolLockReq(msg.Body, s.oldService.cfg.OldRoster, s.params.poolSize)
	if err != nil || !bytes.Equal(req.ContextDigest, s.ctxDigest) || req.ProposerID != msg.From {
		return
	}
	s.processPoolLockReq(msg.From, req)
}

func (s *cvDirAServiceScalar) processPoolLockReq(replyTo int, req *cvDirAPoolLockReqScalar) {
	poolDigest := cvDirAPoolDigestScalar(s.ctxDigest, req.ProposerID, req.Bitmap)
	poolKey := string(poolDigest)

	s.mu.Lock()
	if existing, signed := s.poolLockSigned[req.ProposerID]; signed {
		var replyWire []byte
		if bytes.Equal(existing.PoolDigest, poolDigest) {
			replyWire, _ = cvDirAPoolLockShareCanonicalBytes(&existing)
		}
		s.mu.Unlock()
		if len(replyWire) != 0 && replyTo != s.oldService.cfg.LocalNode {
			_ = s.oldService.sendPriorityAsync(replyTo, cvTagDirAPoolLockShareScalar, replyWire, nil)
		}
		return
	}
	if reservedKey, reserved := s.poolLockReserved[req.ProposerID]; reserved && reservedKey != poolKey {
		s.mu.Unlock()
		return
	}
	missing := s.missingLocksForBitmapLocked(req.Bitmap)
	if len(missing) > 0 {
		if _, queued := s.pendingPoolLockReqs[req.ProposerID]; !queued {
			s.pendingPoolLockReqs[req.ProposerID] = *req
		}
		s.mu.Unlock()
		s.broadcastPullLocks(missing)
		return
	}
	if _, reserved := s.poolLockReserved[req.ProposerID]; reserved {
		s.mu.Unlock()
		return
	}
	s.poolLockReserved[req.ProposerID] = poolKey
	s.mu.Unlock()

	stmt := cvDirAPoolLockStatementScalar(s.ctxDigest, req.ProposerID, poolDigest)
	sig, err := s.oldService.controlSigner.SignShare(s.oldService.cfg.LocalNode, cvDirAPoolLockDomain, stmt)
	if err != nil {
		return
	}
	share := cvDirAPoolLockShareScalar{ProposerID: req.ProposerID, PoolDigest: poolDigest, Signature: sig}
	wire, err := cvDirAPoolLockShareCanonicalBytes(&share)
	if err != nil {
		return
	}

	s.mu.Lock()
	s.poolLockSigned[req.ProposerID] = share
	if req.ProposerID == s.oldService.cfg.LocalNode && bytes.Equal(s.ownPoolDigest, poolDigest) {
		s.ownPoolLockShares[s.oldService.cfg.LocalNode] = append([]byte(nil), sig...)
	}
	s.mu.Unlock()

	if replyTo != s.oldService.cfg.LocalNode {
		_ = s.oldService.sendPriorityAsync(replyTo, cvTagDirAPoolLockShareScalar, wire, nil)
	}
}

func (s *cvDirAServiceScalar) handlePoolLockShare(msg Message) {
	share, err := cvDirADecodePoolLockShare(msg.Body)
	if err != nil || share.ProposerID != s.oldService.cfg.LocalNode {
		return
	}
	s.mu.Lock()
	ownDigest := append([]byte(nil), s.ownPoolDigest...)
	alreadyHas := len(s.ownPoolLockShares[msg.From]) != 0 || len(s.ownPoolLock) != 0
	s.mu.Unlock()
	if len(ownDigest) != 32 || !bytes.Equal(share.PoolDigest, ownDigest) || alreadyHas {
		return
	}
	stmt := cvDirAPoolLockStatementScalar(s.ctxDigest, s.oldService.cfg.LocalNode, ownDigest)
	if !s.oldService.controlSigner.VerifyShare(msg.From, cvDirAPoolLockDomain, stmt, share.Signature) {
		return
	}
	s.mu.Lock()
	if bytes.Equal(s.ownPoolDigest, ownDigest) {
		if _, exists := s.ownPoolLockShares[msg.From]; !exists {
			s.ownPoolLockShares[msg.From] = append([]byte(nil), share.Signature...)
		}
		if len(s.ownPoolLock) == 0 && len(s.ownPoolLockShares) >= s.oldService.controlSigner.Threshold() {
			s.notifyFreezeLocked()
		}
	}
	s.mu.Unlock()
}

func (s *cvDirAServiceScalar) handlePoolCertReq(msg Message) {
	req, err := cvDirADecodePoolCertReq(msg.Body, s.oldService.cfg.OldRoster)
	if err != nil || !bytes.Equal(req.ContextDigest, s.ctxDigest) || req.ProposerID != msg.From {
		return
	}
	lockStmt := cvDirAPoolLockStatementScalar(s.ctxDigest, req.ProposerID, req.PoolDigest)
	if !s.oldService.controlSigner.VerifyRecovered(cvDirAPoolLockDomain, lockStmt, req.PoolLock) {
		return
	}
	poolKey := string(req.PoolDigest)

	s.mu.Lock()
	if existing, signed := s.poolCertSigned[req.ProposerID]; signed {
		var replyWire []byte
		if bytes.Equal(existing.PoolDigest, req.PoolDigest) {
			replyWire, _ = cvDirAPoolCertShareCanonicalBytes(&existing)
		}
		s.mu.Unlock()
		if len(replyWire) != 0 && msg.From != s.oldService.cfg.LocalNode {
			_ = s.oldService.sendPriorityAsync(msg.From, cvTagDirAPoolCertShareScalar, replyWire, nil)
		}
		return
	}
	// Critical [PoolFreeze] invariant: NEVER sign any PoolCert share once frozen == true.
	if s.frozen {
		s.mu.Unlock()
		return
	}
	if _, reserved := s.poolCertReserved[req.ProposerID]; reserved {
		s.mu.Unlock()
		return
	}
	s.poolCertReserved[req.ProposerID] = poolKey
	s.mu.Unlock()

	certStmt := cvDirAPoolCertStatementScalar(s.ctxDigest, req.ProposerID, req.PoolDigest, req.PoolLock)
	sig, err := s.oldService.controlSigner.SignShare(s.oldService.cfg.LocalNode, cvDirAPoolCertDomain, certStmt)
	if err != nil {
		return
	}
	share := cvDirAPoolCertShareScalar{ProposerID: req.ProposerID, PoolDigest: req.PoolDigest, Signature: sig}
	wire, err := cvDirAPoolCertShareCanonicalBytes(&share)
	if err != nil {
		return
	}

	s.mu.Lock()
	s.poolCertSigned[req.ProposerID] = share
	if req.ProposerID == s.oldService.cfg.LocalNode && bytes.Equal(s.ownPoolDigest, req.PoolDigest) {
		s.ownPoolCertShares[s.oldService.cfg.LocalNode] = append([]byte(nil), sig...)
	}
	s.mu.Unlock()

	if msg.From != s.oldService.cfg.LocalNode {
		_ = s.oldService.sendPriorityAsync(msg.From, cvTagDirAPoolCertShareScalar, wire, nil)
	}
}

func (s *cvDirAServiceScalar) handlePoolCertShare(msg Message) {
	share, err := cvDirADecodePoolCertShare(msg.Body)
	if err != nil || share.ProposerID != s.oldService.cfg.LocalNode {
		return
	}
	s.mu.Lock()
	ownDigest := append([]byte(nil), s.ownPoolDigest...)
	ownLock := append([]byte(nil), s.ownPoolLock...)
	alreadyHas := len(s.ownPoolCertShares[msg.From]) != 0 || s.frozen
	s.mu.Unlock()
	if len(ownDigest) != 32 || len(ownLock) == 0 || !bytes.Equal(share.PoolDigest, ownDigest) || alreadyHas {
		return
	}
	certStmt := cvDirAPoolCertStatementScalar(s.ctxDigest, s.oldService.cfg.LocalNode, ownDigest, ownLock)
	if !s.oldService.controlSigner.VerifyShare(msg.From, cvDirAPoolCertDomain, certStmt, share.Signature) {
		return
	}
	s.mu.Lock()
	if bytes.Equal(s.ownPoolDigest, ownDigest) && !s.frozen {
		if _, exists := s.ownPoolCertShares[msg.From]; !exists {
			s.ownPoolCertShares[msg.From] = append([]byte(nil), share.Signature...)
		}
		if len(s.ownPoolCertShares) >= s.oldService.controlSigner.Threshold() {
			s.notifyFreezeLocked()
		}
	}
	s.mu.Unlock()
}

func (s *cvDirAServiceScalar) recordFreezeAndBroadcastEcho(echo cvDirAFreezeEchoScalar) {
	var echoWire []byte
	s.mu.Lock()
	if _, exists := s.certifiedPools[echo.ProposerID]; !exists {
		s.certifiedPools[echo.ProposerID] = echo
	}
	if !s.frozen {
		s.frozen = true
		s.notifyFreezeLocked()
	}
	shouldSendEcho := !s.firstFreezeSent
	if shouldSendEcho {
		s.firstFreezeSent = true
		echoWire, _ = cvDirAFreezeEchoCanonicalBytes(&echo)
	}
	s.mu.Unlock()

	if len(echoWire) != 0 {
		for _, member := range s.oldService.cfg.OldRoster {
			if member != s.oldService.cfg.LocalNode {
				_ = s.oldService.sendPriorityAsync(member, cvTagDirAFreezeEchoScalar, echoWire, nil)
			}
		}
	}
}

func (s *cvDirAServiceScalar) handleFreezeEcho(msg Message) {
	echo, err := cvDirADecodeFreezeEcho(msg.Body, s.oldService.cfg.OldRoster, s.params.poolSize)
	if err != nil {
		return
	}
	if cvDirAVerifyFreezeEchoScalar(echo, s.ctxDigest, s.oldService.cfg.OldRoster, s.params, s.oldService.controlSigner) != nil {
		return
	}
	s.recordFreezeAndBroadcastEcho(*echo)
}

func (s *cvDirAServiceScalar) handlePermCoinShare(msg Message) {
	parsed, err := cvDirADecodePermCoinShareMsg(msg.Body)
	if err != nil || !bytes.Equal(parsed.ContextDigest, s.ctxDigest) {
		return
	}
	s.mu.Lock()
	_, alreadyHad := s.permCoinShares[msg.From]
	if alreadyHad {
		var replyShare []byte
		if msg.From != s.oldService.cfg.LocalNode && len(s.permCoinShare) != 0 {
			if _, replied := s.permCoinReplied[msg.From]; !replied {
				s.permCoinReplied[msg.From] = struct{}{}
				replyShare = append([]byte(nil), s.permCoinShare...)
			}
		}
		s.mu.Unlock()
		if len(replyShare) != 0 {
			if wire, wErr := cvDirAPermCoinShareMsgCanonicalBytes(&cvDirAPermCoinShareMsgScalar{
				ContextDigest: s.ctxDigest, Signature: replyShare,
			}); wErr == nil {
				_ = s.oldService.sendPriorityAsync(msg.From, cvTagDirAPermCoinShareScalar, wire, nil)
			}
		}
		return
	}
	s.mu.Unlock()

	if !cvDirAVerifyPermCoinShareScalar(s.ctxDigest, msg.From, parsed.Signature, s.oldService.controlSigner, s.params) {
		return
	}

	s.mu.Lock()
	if _, alreadyHad = s.permCoinShares[msg.From]; !alreadyHad {
		s.permCoinShares[msg.From] = append([]byte(nil), parsed.Signature...)
	}
	canRecover := len(s.permCoinSig) == 0 && len(s.permCoinShares) >= s.oldService.controlSigner.Threshold()
	var shareSnapshot map[int][]byte
	if canRecover {
		shareSnapshot = make(map[int][]byte, len(s.permCoinShares))
		for k, v := range s.permCoinShares {
			shareSnapshot[k] = append([]byte(nil), v...)
		}
	}
	s.mu.Unlock()

	if canRecover {
		recoveredSig, err := cvDirARecoverPermCoinScalar(s.ctxDigest, shareSnapshot, s.oldService.controlSigner, s.params)
		if err == nil {
			order, rank, pErr := cvDirAPermutationFromCoinScalar(s.oldService.cfg.OldRoster, recoveredSig)
			if pErr == nil {
				s.setPermutation(recoveredSig, order, rank)
			}
		}
	}
}

func (s *cvDirAServiceScalar) setPermutation(sig []byte, order []int, rank map[int]int) {
	s.mu.Lock()
	if len(s.permCoinSig) == 0 {
		s.permCoinSig = append([]byte(nil), sig...)
		s.permOrder = append([]int(nil), order...)
		s.permRank = rank
		if !s.permClosed {
			s.permClosed = true
			close(s.permReady)
		}
		for poolKey, item := range s.prePermAggReqs {
			r := s.permRank[item.req.ProposerID]
			item.rank = r
			if existing, ok := s.aggQueueByPool[poolKey]; ok {
				for from := range item.requesters {
					existing.requesters[from] = struct{}{}
				}
			} else {
				s.aggQueueByPool[poolKey] = item
				heap.Push(&s.aggQueue, item)
			}
			delete(s.prePermAggReqs, poolKey)
		}
		s.notifyFreezeLocked()
	}
	s.mu.Unlock()
	s.wakeAggWorkers()
}

func (s *cvDirAServiceScalar) setAggDone(obj *cvDirAAgreementObjectScalar, wire []byte) {
	s.mu.Lock()
	if s.aggDone == nil {
		s.aggDone = obj
		s.aggDoneWire = append([]byte(nil), wire...)
		if !s.aggDoneClosed {
			s.aggDoneClosed = true
			close(s.aggDoneReady)
		}
		for s.aggQueue.Len() > 0 {
			_ = heap.Pop(&s.aggQueue)
		}
		s.aggQueueByPool = make(map[string]*cvDirAAggQueueItem)
		s.prePermAggReqs = make(map[string]*cvDirAAggQueueItem)
	}
	s.mu.Unlock()
	s.wakeAggWorkers()
}

func (s *cvDirAServiceScalar) getAggDoneWire() ([]byte, *cvDirAAgreementObjectScalar) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.aggDoneWire, s.aggDone
}

func (s *cvDirAServiceScalar) enqueueAggRequest(from int, req cvDirAAggReqScalar) {
	poolDigest := cvDirAPoolDigestScalar(s.ctxDigest, req.ProposerID, req.Bitmap)
	poolKey := string(poolDigest)
	echo := cvDirAFreezeEchoScalar{
		ContextDigest: req.ContextDigest, ProposerID: req.ProposerID,
		Bitmap: req.Bitmap, PoolLock: req.PoolLock, PoolCert: req.PoolCert,
	}

	s.mu.Lock()
	if s.aggDone != nil {
		var doneWire []byte
		if from >= 0 && from != s.oldService.cfg.LocalNode && len(s.aggDoneWire) != 0 {
			if _, replied := s.aggDoneReplied[from]; !replied {
				s.aggDoneReplied[from] = struct{}{}
				doneWire = append([]byte(nil), s.aggDoneWire...)
			}
		}
		s.mu.Unlock()
		if len(doneWire) != 0 {
			_ = s.oldService.sendPriorityAsync(from, cvTagDirAAggDoneScalar, doneWire, nil)
		}
		return
	}
	if _, exists := s.certifiedPools[req.ProposerID]; !exists {
		s.certifiedPools[req.ProposerID] = echo
	}
	if cached, ok := s.aggMatCache[poolKey]; ok && cached != nil {
		header, selDigest, share, cacheErr := cached.header, cached.selectedDealersDigest, cached.share, cached.err
		s.mu.Unlock()
		if cacheErr == nil && from >= 0 && from != s.oldService.cfg.LocalNode {
			if wire, wErr := cvDirAAggShareCanonicalBytes(&cvDirAAggShareScalar{
				Header: *header, SelectedDealersDigest: selDigest, Share: share,
			}); wErr == nil {
				_ = s.oldService.sendPriorityAsync(from, cvTagDirAAggShareScalar, wire, nil)
			}
		}
		return
	}
	if s.permRank == nil {
		item, ok := s.prePermAggReqs[poolKey]
		if !ok {
			item = &cvDirAAggQueueItem{req: req, poolDigest: poolKey, requesters: make(map[int]struct{})}
			s.prePermAggReqs[poolKey] = item
		}
		if from >= 0 {
			item.requesters[from] = struct{}{}
		}
		s.mu.Unlock()
		return
	}
	if item, ok := s.aggQueueByPool[poolKey]; ok {
		if from >= 0 {
			item.requesters[from] = struct{}{}
		}
		s.mu.Unlock()
		return
	}
	item := &cvDirAAggQueueItem{
		req:        req,
		poolDigest: poolKey,
		rank:       s.permRank[req.ProposerID],
		requesters: make(map[int]struct{}),
	}
	if from >= 0 {
		item.requesters[from] = struct{}{}
	}
	s.aggQueueByPool[poolKey] = item
	heap.Push(&s.aggQueue, item)
	s.mu.Unlock()
	s.wakeAggWorkers()
}

func (s *cvDirAServiceScalar) handleAggReq(msg Message) {
	req, err := cvDirADecodeAggReq(msg.Body, s.oldService.cfg.OldRoster, s.params.poolSize)
	if err != nil || !bytes.Equal(req.ContextDigest, s.ctxDigest) {
		return
	}
	if cvDirAVerifyPoolLockAndCertScalar(
		req.ContextDigest, req.ProposerID, req.Bitmap, req.PoolLock, req.PoolCert,
		s.oldService.cfg.OldRoster, s.params, s.oldService.controlSigner,
	) != nil {
		return
	}
	s.enqueueAggRequest(msg.From, *req)
}

func (s *cvDirAServiceScalar) runMaterializeWorker() {
	defer s.wg.Done()
	for {
		var item *cvDirAAggQueueItem
		s.mu.Lock()
		for {
			if s.ctx.Err() != nil {
				s.mu.Unlock()
				return
			}
			if s.aggDone != nil {
				s.mu.Unlock()
				return
			}
			if s.permRank != nil && s.aggQueue.Len() > 0 {
				item = heap.Pop(&s.aggQueue).(*cvDirAAggQueueItem)
				delete(s.aggQueueByPool, item.poolDigest)
				break
			}
			s.mu.Unlock()
			select {
			case <-s.ctx.Done():
				return
			case <-s.aggDoneReady:
				return
			case <-s.aggWakeCh:
			}
			s.mu.Lock()
		}
		s.mu.Unlock()

		// Double-check AGG_DONE immediately before starting heavy RS/Merkle work ([M1]).
		if dw, obj := s.getAggDoneWire(); obj != nil && len(dw) != 0 {
			for peer := range item.requesters {
				if peer != s.oldService.cfg.LocalNode {
					_ = s.oldService.sendPriorityAsync(peer, cvTagDirAAggDoneScalar, dw, nil)
				}
			}
			return
		}

		header, selDealersDigest, share, err := s.materializeAndSign(s.ctx, &item.req)
		if err != nil {
			continue
		}
		if dw, obj := s.getAggDoneWire(); obj != nil && len(dw) != 0 {
			for peer := range item.requesters {
				if peer != s.oldService.cfg.LocalNode {
					_ = s.oldService.sendPriorityAsync(peer, cvTagDirAAggDoneScalar, dw, nil)
				}
			}
			return
		}
		shareMsg := cvDirAAggShareScalar{Header: *header, SelectedDealersDigest: selDealersDigest, Share: share}
		shareWire, err := cvDirAAggShareCanonicalBytes(&shareMsg)
		if err != nil {
			continue
		}
		// Always deliver to proposer & all requesters (if localNode is proposer, ingest directly).
		targets := make(map[int]struct{}, len(item.requesters)+1)
		targets[item.req.ProposerID] = struct{}{}
		for peer := range item.requesters {
			targets[peer] = struct{}{}
		}
		for peer := range targets {
			if peer == s.oldService.cfg.LocalNode {
				s.ingestAggShare(s.oldService.cfg.LocalNode, shareMsg)
			} else {
				_ = s.oldService.sendPriorityAsync(peer, cvTagDirAAggShareScalar, shareWire, nil)
			}
		}
	}
}

func (s *cvDirAServiceScalar) recoverAndVerifyComponentCached(
	ctx context.Context, dealerID int,
) (*cvDirACompCacheEntry, error) {
	// Wait until compLocks[dealerID] is present, firing broadcast PULL_LOCKS if needed ([C2]).
	var lock cvDirACompLockScalar
	for {
		s.mu.Lock()
		cl, ok := s.compLocks[dealerID]
		notify := s.compLockNotify
		s.mu.Unlock()
		if ok {
			lock = cl
			break
		}
		s.broadcastPullLocks([]int{dealerID})
		timer := time.NewTimer(cvDirAPullLocksCooldown)
		select {
		case <-ctx.Done():
			_ = timer.Stop()
			return nil, ctx.Err()
		case <-s.ctx.Done():
			_ = timer.Stop()
			return nil, s.ctx.Err()
		case <-notify:
			_ = timer.Stop()
		case <-timer.C:
		}
	}

	key := cvDirACompCacheKey(dealerID, lock.Lock.Root)
	s.mu.Lock()
	if cached, ok := s.compCache[key]; ok {
		s.mu.Unlock()
		return cached, nil
	}
	if inFlight, ok := s.compInFlight[key]; ok {
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.ctx.Done():
			return nil, s.ctx.Err()
		case <-inFlight.ready:
			return inFlight.entry, nil
		}
	}
	inFlight := &cvDirACompInFlight{ready: make(chan struct{})}
	s.compInFlight[key] = inFlight
	s.mu.Unlock()

	payload, hints, recErr := s.oldService.recoverComponentBalancedForPurpose(
		ctx, &lock.Lock, nil, cvRecoveryProposerCatalogScalar, dealerID,
	)
	if ctx.Err() != nil || s.ctx.Err() != nil {
		// Transient cancellation: do not poison CompCache.
		s.mu.Lock()
		delete(s.compInFlight, key)
		close(inFlight.ready)
		s.mu.Unlock()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, s.ctx.Err()
	}

	var entry *cvDirACompCacheEntry
	if recErr != nil {
		// Deterministic APDB recovery failure (e.g. [C3] codeword mismatch).
		entry = &cvDirACompCacheEntry{valid: false}
	} else {
		leaf, decErr := cvDecodeLeafScalarWithHints(
			payload, hints, s.leafCtx, s.oldService.cfg.Receivers, s.oldService.cfg.Validators,
		)
		if decErr != nil || leaf == nil || leaf.DealerID != dealerID {
			entry = &cvDirACompCacheEntry{valid: false}
		} else {
			entry = &cvDirACompCacheEntry{
				valid:  true,
				leaf:   leaf,
				digest: append([]byte(nil), leaf.Digest...),
			}
		}
	}

	s.mu.Lock()
	s.compCache[key] = entry
	inFlight.entry = entry
	delete(s.compInFlight, key)
	close(inFlight.ready)
	s.mu.Unlock()
	return entry, nil
}

func (s *cvDirAServiceScalar) recoverAndVerifyBatchCached(
	ctx context.Context, dealers []int,
) ([]*cvDirACompCacheEntry, error) {
	results := make([]*cvDirACompCacheEntry, len(dealers))
	if len(dealers) == 0 {
		return results, nil
	}

	// Step 1: Collect CompLocks for the wave with one batched PULL_LOCKS call.
	locks := make([]cvDirACompLockScalar, len(dealers))
	for {
		var missing []int
		s.mu.Lock()
		for i, dealerID := range dealers {
			if cl, ok := s.compLocks[dealerID]; ok {
				locks[i] = cl
			} else {
				missing = append(missing, dealerID)
			}
		}
		notify := s.compLockNotify
		s.mu.Unlock()
		if len(missing) == 0 {
			break
		}
		s.broadcastPullLocks(missing)
		timer := time.NewTimer(cvDirAPullLocksCooldown)
		select {
		case <-ctx.Done():
			_ = timer.Stop()
			return nil, ctx.Err()
		case <-s.ctx.Done():
			_ = timer.Stop()
			return nil, s.ctx.Err()
		case <-notify:
			_ = timer.Stop()
		case <-timer.C:
		}
	}

	// Step 2: Partition into CompCache hits, in-flight waiters, and new claims.
	type waitJob struct {
		idx      int
		dealer   int
		inFlight *cvDirACompInFlight
	}
	type claimJob struct {
		idx          int
		dealer       int
		key          string
		inFlight     *cvDirACompInFlight
		leaf         *cvLeafScalar
		pendingRange *apvssCompactRangeVerifyInput
		entry        *cvDirACompCacheEntry
		canceled     bool
	}
	var waiters []waitJob
	var claims []*claimJob

	s.mu.Lock()
	for i, dealerID := range dealers {
		key := cvDirACompCacheKey(dealerID, locks[i].Lock.Root)
		if cached, ok := s.compCache[key]; ok {
			results[i] = cached
			continue
		}
		if inFlight, ok := s.compInFlight[key]; ok {
			waiters = append(waiters, waitJob{idx: i, dealer: dealerID, inFlight: inFlight})
			continue
		}
		inFlight := &cvDirACompInFlight{ready: make(chan struct{})}
		s.compInFlight[key] = inFlight
		claims = append(claims, &claimJob{
			idx: i, dealer: dealerID, key: key, inFlight: inFlight,
		})
	}
	s.mu.Unlock()

	committed := false
	defer func() {
		if committed || len(claims) == 0 {
			return
		}
		s.mu.Lock()
		for _, c := range claims {
			if s.compInFlight[c.key] == c.inFlight {
				delete(s.compInFlight, c.key)
				close(c.inFlight.ready)
			}
		}
		s.mu.Unlock()
	}()

	// Step 3: Parallel Stage 1 (APDB recovery + non-range leaf verification) + waiters.
	var wg sync.WaitGroup
	var waitErrMu sync.Mutex
	var firstWaitErr error
	recordWaitErr := func(err error) {
		if err == nil {
			return
		}
		waitErrMu.Lock()
		if firstWaitErr == nil {
			firstWaitErr = err
		}
		waitErrMu.Unlock()
	}
	for _, w := range waiters {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-ctx.Done():
				recordWaitErr(ctx.Err())
				return
			case <-s.ctx.Done():
				recordWaitErr(s.ctx.Err())
				return
			case <-w.inFlight.ready:
			}
			if w.inFlight.entry != nil {
				results[w.idx] = w.inFlight.entry
				return
			}
			entry, err := s.recoverAndVerifyComponentCached(ctx, w.dealer)
			if err != nil {
				recordWaitErr(err)
				return
			}
			results[w.idx] = entry
		}()
	}

	if len(claims) > 0 {
		ioSem := make(chan struct{}, cvComponentRecoveryWorkers(len(claims)))
		cpuSem := make(chan struct{}, cvLeafVerifyWorkers(len(claims)))
		for _, c := range claims {
			c := c
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case ioSem <- struct{}{}:
				case <-ctx.Done():
					c.canceled = true
					return
				case <-s.ctx.Done():
					c.canceled = true
					return
				}
				payload, hints, recErr := s.oldService.recoverComponentBalancedForPurpose(
					ctx, &locks[c.idx].Lock, nil, cvRecoveryProposerCatalogScalar, c.dealer,
				)
				<-ioSem
				if ctx.Err() != nil || s.ctx.Err() != nil {
					c.canceled = true
					return
				}
				if recErr != nil {
					c.entry = &cvDirACompCacheEntry{valid: false}
					return
				}
				select {
				case cpuSem <- struct{}{}:
				case <-ctx.Done():
					c.canceled = true
					return
				case <-s.ctx.Done():
					c.canceled = true
					return
				}
				leaf, pendingRange, decErr := cvDecodeLeafScalarDeferRangeWithHints(
					payload, hints, s.leafCtx, s.oldService.cfg.Receivers, s.oldService.cfg.Validators,
				)
				<-cpuSem
				if decErr != nil || leaf == nil || leaf.DealerID != c.dealer {
					c.entry = &cvDirACompCacheEntry{valid: false}
					return
				}
				c.leaf = leaf
				c.pendingRange = pendingRange
				if pendingRange == nil {
					c.entry = &cvDirACompCacheEntry{
						valid:  true,
						leaf:   leaf,
						digest: append([]byte(nil), leaf.Digest...),
					}
				}
			}()
		}
	}
	wg.Wait()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if s.ctx.Err() != nil {
		return nil, s.ctx.Err()
	}
	if firstWaitErr != nil {
		return nil, firstWaitErr
	}

	// Step 4: Stage 2 batched Bulletproof range verification across fallback leaves.
	var rangeClaims []*claimJob
	for _, c := range claims {
		if c.canceled {
			return nil, context.Canceled
		}
		if c.entry == nil && c.pendingRange != nil {
			rangeClaims = append(rangeClaims, c)
		}
	}
	if len(rangeClaims) == 1 {
		c := rangeClaims[0]
		in := c.pendingRange
		if err := apvssVerifyCompactRange(in.Statement, in.Commitments, in.Proof, in.Bits); err != nil {
			c.entry = &cvDirACompCacheEntry{valid: false}
		} else {
			c.entry = &cvDirACompCacheEntry{
				valid:  true,
				leaf:   c.leaf,
				digest: append([]byte(nil), c.leaf.Digest...),
			}
		}
	} else if len(rangeClaims) >= 2 {
		batchInputs := make([]apvssCompactRangeVerifyInput, len(rangeClaims))
		for i, c := range rangeClaims {
			batchInputs[i] = *c.pendingRange
		}
		batchErrs := apvssBatchVerifyCompactRanges(batchInputs)
		for i, c := range rangeClaims {
			if batchErrs[i] != nil {
				c.entry = &cvDirACompCacheEntry{valid: false}
			} else {
				c.entry = &cvDirACompCacheEntry{
					valid:  true,
					leaf:   c.leaf,
					digest: append([]byte(nil), c.leaf.Digest...),
				}
			}
		}
	}

	// Step 5: Commit claimed entries to CompCache and release in-flight waiters.
	s.mu.Lock()
	for _, c := range claims {
		if c.entry == nil {
			c.entry = &cvDirACompCacheEntry{valid: false}
		}
		s.compCache[c.key] = c.entry
		c.inFlight.entry = c.entry
		if s.compInFlight[c.key] == c.inFlight {
			delete(s.compInFlight, c.key)
			close(c.inFlight.ready)
		}
		results[c.idx] = c.entry
	}
	committed = true
	s.mu.Unlock()
	return results, nil
}

func (s *cvDirAServiceScalar) SelectPrefix(ctx context.Context, bitmap []byte) ([]*cvLeafScalar, []int, error) {
	s.mu.Lock()
	order := append([]int(nil), s.permOrder...)
	s.mu.Unlock()
	if len(order) == 0 {
		return nil, nil, fmt.Errorf("Direction A SelectPrefix called before permOrder ready")
	}
	ordered := make([]int, 0, s.params.poolSize)
	for _, id := range order {
		if cvDirABitmapContains(s.oldService.cfg.OldRoster, bitmap, id) {
			ordered = append(ordered, id)
		}
	}
	if len(ordered) < s.params.componentCount {
		return nil, nil, fmt.Errorf("Direction A pool has %d dealers, need %d", len(ordered), s.params.componentCount)
	}

	selectedLeaves := make([]*cvLeafScalar, 0, s.params.componentCount)
	selectedDealers := make([]int, 0, s.params.componentCount)
	for pos := 0; pos < len(ordered); {
		remainingNeeded := s.params.componentCount - len(selectedLeaves)
		waveSize := remainingNeeded
		if waveSize > cvDirAPrefixBatchCap {
			waveSize = cvDirAPrefixBatchCap
		}
		if pos+waveSize > len(ordered) {
			waveSize = len(ordered) - pos
		}
		wave := ordered[pos : pos+waveSize]
		entries, err := s.recoverAndVerifyBatchCached(ctx, wave)
		if err != nil {
			return nil, nil, err
		}
		for j, entry := range entries {
			if entry != nil && entry.valid && entry.leaf != nil {
				selectedLeaves = append(selectedLeaves, entry.leaf)
				selectedDealers = append(selectedDealers, wave[j])
				if len(selectedLeaves) == s.params.componentCount {
					return selectedLeaves, selectedDealers, nil
				}
			}
		}
		pos += waveSize
	}
	return nil, nil, fmt.Errorf("Direction A SelectPrefix found only %d valid components, need %d",
		len(selectedLeaves), s.params.componentCount)
}

func (s *cvDirAServiceScalar) materializeAndSign(
	ctx context.Context, req *cvDirAAggReqScalar,
) (*cvAggregateHeaderScalar, []byte, []byte, error) {
	poolDigest := cvDirAPoolDigestScalar(s.ctxDigest, req.ProposerID, req.Bitmap)
	poolKey := string(poolDigest)

	s.mu.Lock()
	if cached, ok := s.aggMatCache[poolKey]; ok && cached != nil {
		s.mu.Unlock()
		return cached.header, cached.selectedDealersDigest, cached.share, cached.err
	}
	if inFlight, ok := s.aggMatInFlight[poolKey]; ok {
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, nil, nil, ctx.Err()
		case <-s.ctx.Done():
			return nil, nil, nil, s.ctx.Err()
		case <-inFlight.ready:
			return inFlight.result.header, inFlight.result.selectedDealersDigest, inFlight.result.share, inFlight.result.err
		}
	}
	inFlight := &cvDirAMatInFlight{ready: make(chan struct{})}
	s.aggMatInFlight[poolKey] = inFlight
	s.mu.Unlock()

	finish := func(res *cvDirAMatResult) (*cvAggregateHeaderScalar, []byte, []byte, error) {
		s.mu.Lock()
		if res.err == nil {
			s.aggMatCache[poolKey] = res
		}
		inFlight.result = res
		delete(s.aggMatInFlight, poolKey)
		close(inFlight.ready)
		s.mu.Unlock()
		return res.header, res.selectedDealersDigest, res.share, res.err
	}

	leaves, selectedDealers, err := s.SelectPrefix(ctx, req.Bitmap)
	if err != nil {
		return finish(&cvDirAMatResult{err: err})
	}
	agg, err := cvAggVerifiedScalar(leaves, s.leafCtx, s.params)
	if err != nil {
		return finish(&cvDirAMatResult{err: err})
	}
	aggWire, err := cvAggregateScalarCanonicalBytesAfterValidation(agg, s.leafCtx, s.params)
	if err != nil {
		return finish(&cvDirAMatResult{err: err})
	}
	payloadDigest, err := cvAggregatePayloadDigestScalar(aggWire)
	if err != nil {
		return finish(&cvDirAMatResult{err: err})
	}
	selectedDealersDigest := cvDirASelectedDealersDigestScalar(selectedDealers)
	selectionDigest, err := cvDirASelectionDigestScalar(selectedDealersDigest, agg.Digest, payloadDigest)
	if err != nil {
		return finish(&cvDirAMatResult{err: err})
	}
	apdbInstance, err := cvAggregateInstanceDigestScalar(s.ctxDigest, req.ProposerID, poolDigest, selectionDigest)
	if err != nil {
		return finish(&cvDirAMatResult{err: err})
	}
	s.oldService.mu.Lock()
	shardBytes := s.oldService.cfg.ShardBytes
	s.oldService.mu.Unlock()
	encoded, err := cvAPDBEncodeSizedScalar(
		apdbInstance, aggWire, s.oldService.cfg.DataShards, s.oldService.cfg.TotalShards, shardBytes, s.oldService.cfg.MaximumPayload,
	)
	if err != nil {
		return finish(&cvDirAMatResult{err: err})
	}
	holderIndex := -1
	for i, member := range s.oldService.cfg.OldRoster {
		if member == s.oldService.cfg.LocalNode {
			holderIndex = i
			break
		}
	}
	if holderIndex < 0 {
		return finish(&cvDirAMatResult{err: fmt.Errorf("local node outside old roster")})
	}
	share, err := s.oldService.holderStore.StoreAndSignOnce(
		s.oldService.cfg.SID, s.oldService.cfg.Epoch, s.oldService.cfg.LocalNode,
		s.oldService.cfg.OldRoster, &encoded.stores[holderIndex],
		s.oldService.cfg.TotalShards, shardBytes, s.oldService.apdbSigner,
	)
	if err != nil {
		return finish(&cvDirAMatResult{err: err})
	}
	_ = s.oldService.rememberVerifiedAggregatePayloadScalar(apdbInstance, encoded.root, aggWire)

	header := &cvAggregateHeaderScalar{
		ContextDigest:   append([]byte(nil), s.ctxDigest...),
		ProposerID:      req.ProposerID,
		PoolDigest:      append([]byte(nil), poolDigest...),
		SelectionDigest: selectionDigest,
		AggregateDigest: append([]byte(nil), agg.Digest...),
		PayloadDigest:   payloadDigest,
		APDBInstance:    apdbInstance,
		APDBRoot:        append([]byte(nil), encoded.root...),
	}
	return finish(&cvDirAMatResult{
		header:                header,
		selectedDealersDigest: selectedDealersDigest,
		share:                 share,
	})
}

func (s *cvDirAServiceScalar) handleAggShare(msg Message) {
	parsed, err := cvDirADecodeAggShare(msg.Body)
	if err != nil {
		return
	}
	s.ingestAggShare(msg.From, *parsed)
}

func (s *cvDirAServiceScalar) ingestAggShare(from int, shareMsg cvDirAAggShareScalar) {
	if !bytes.Equal(shareMsg.Header.ContextDigest, s.ctxDigest) || len(shareMsg.SelectedDealersDigest) != 32 {
		return
	}
	wantSel, err := cvDirASelectionDigestScalar(
		shareMsg.SelectedDealersDigest, shareMsg.Header.AggregateDigest, shareMsg.Header.PayloadDigest,
	)
	if err != nil || !bytes.Equal(wantSel, shareMsg.Header.SelectionDigest) {
		return
	}
	wantInstance, err := cvAggregateInstanceDigestScalar(
		shareMsg.Header.ContextDigest, shareMsg.Header.ProposerID, shareMsg.Header.PoolDigest, shareMsg.Header.SelectionDigest,
	)
	if err != nil || !bytes.Equal(wantInstance, shareMsg.Header.APDBInstance) {
		return
	}
	stmt, err := cvAPDBStoredStatementScalar(shareMsg.Header.APDBInstance, shareMsg.Header.APDBRoot)
	if err != nil || !s.oldService.apdbSigner.VerifyShare(from, cvAPDBStoredDomain, stmt, shareMsg.Share) {
		return
	}

	key := string(shareMsg.Header.APDBInstance) + "|" + string(shareMsg.Header.APDBRoot)
	s.mu.Lock()
	if s.aggDone != nil {
		s.mu.Unlock()
		return
	}
	echo, hasPool := s.certifiedPools[shareMsg.Header.ProposerID]
	if !hasPool {
		s.mu.Unlock()
		return
	}
	wantPoolDigest := cvDirAPoolDigestScalar(s.ctxDigest, echo.ProposerID, echo.Bitmap)
	if !bytes.Equal(wantPoolDigest, shareMsg.Header.PoolDigest) {
		s.mu.Unlock()
		return
	}
	sharesMap := s.aggSharesByKey[key]
	if sharesMap == nil {
		sharesMap = make(map[int][]byte, len(s.oldService.cfg.OldRoster))
		s.aggSharesByKey[key] = sharesMap
	}
	if _, exists := sharesMap[from]; !exists {
		sharesMap[from] = append([]byte(nil), shareMsg.Share...)
	}
	canRecover := len(sharesMap) >= s.oldService.apdbSigner.Threshold()
	var shareSnapshot map[int][]byte
	if canRecover {
		shareSnapshot = make(map[int][]byte, len(sharesMap))
		for k, v := range sharesMap {
			shareSnapshot[k] = append([]byte(nil), v...)
		}
	}
	s.mu.Unlock()

	if !canRecover {
		return
	}
	cert, err := s.oldService.apdbSigner.Recover(cvAPDBStoredDomain, stmt, shareSnapshot)
	if err != nil {
		return
	}
	aggCert := cvAPDBLockScalar{
		InstanceDigest: append([]byte(nil), shareMsg.Header.APDBInstance...),
		Root:           append([]byte(nil), shareMsg.Header.APDBRoot...),
		Certificate:    cert,
	}
	obj := &cvDirAAgreementObjectScalar{
		Header:                shareMsg.Header,
		SelectedDealersDigest: append([]byte(nil), shareMsg.SelectedDealersDigest...),
		PoolBitmap:            append([]byte(nil), echo.Bitmap...),
		PoolLock:              append([]byte(nil), echo.PoolLock...),
		PoolCert:              append([]byte(nil), echo.PoolCert...),
		AggCert:               aggCert,
	}
	if cvDirAVerifyAgreementObjectScalar(
		obj, s.ctxDigest, s.oldService.cfg.OldRoster, s.params, s.oldService.apdbSigner, s.oldService.controlSigner,
	) != nil {
		return
	}
	wire, err := cvDirAAgreementObjectCanonicalBytes(obj)
	if err != nil {
		return
	}
	s.setAggDone(obj, wire)
	for _, member := range s.oldService.cfg.OldRoster {
		if member != s.oldService.cfg.LocalNode {
			_ = s.oldService.sendPriorityAsync(member, cvTagDirAAggDoneScalar, wire, nil)
		}
	}
}

func (s *cvDirAServiceScalar) handleAggDone(msg Message) {
	if _, existing := s.getAggDoneWire(); existing != nil {
		return
	}
	obj, err := cvDirADecodeAgreementObject(msg.Body, s.oldService.cfg.OldRoster, s.params.poolSize)
	if err != nil {
		return
	}
	if cvDirAVerifyAgreementObjectScalar(
		obj, s.ctxDigest, s.oldService.cfg.OldRoster, s.params, s.oldService.apdbSigner, s.oldService.controlSigner,
	) != nil {
		return
	}
	s.setAggDone(obj, msg.Body)
}

func (s *cvDirAServiceScalar) RunPreAgreement(ctx context.Context) (*cvDirAAgreementObjectScalar, error) {
	localNode := s.oldService.cfg.LocalNode

	// Phase A.1: Two-step pool freezing (PoolLock -> PoolCert -> freeze).
	var lockReqAttempt, certReqAttempt int
	var nextLockReqAt, nextCertReqAt time.Time
	for {
		s.mu.Lock()
		frozen := s.frozen
		haveLocks := len(s.compLocks) >= s.params.poolSize
		var dealers []int
		if haveLocks && len(s.ownPoolDigest) == 0 {
			dealers = make([]int, 0, len(s.compLocks))
			for id := range s.compLocks {
				dealers = append(dealers, id)
			}
			sort.Ints(dealers)
			dealers = dealers[:s.params.poolSize]
		}
		fNotify := s.freezeNotify
		cNotify := s.compLockNotify
		s.mu.Unlock()

		if frozen {
			break
		}
		if !haveLocks {
			timer := time.NewTimer(cvControlRetryIntervalScalar)
			select {
			case <-ctx.Done():
				_ = timer.Stop()
				return nil, ctx.Err()
			case <-s.ctx.Done():
				_ = timer.Stop()
				return nil, s.ctx.Err()
			case <-fNotify:
				_ = timer.Stop()
			case <-cNotify:
				_ = timer.Stop()
			case <-timer.C:
			}
			continue
		}

		if len(dealers) > 0 {
			bmp, err := cvDirAEncodePoolBitmap(s.oldService.cfg.OldRoster, dealers)
			if err != nil {
				return nil, err
			}
			pd := cvDirAPoolDigestScalar(s.ctxDigest, localNode, bmp)
			s.mu.Lock()
			if len(s.ownPoolDigest) == 0 {
				s.ownPoolBitmap = bmp
				s.ownPoolDigest = pd
			}
			s.mu.Unlock()
		}

		s.mu.Lock()
		ownBmp := append([]byte(nil), s.ownPoolBitmap...)
		ownPD := append([]byte(nil), s.ownPoolDigest...)
		ownLock := append([]byte(nil), s.ownPoolLock...)
		lockShares := make(map[int][]byte, len(s.ownPoolLockShares))
		for k, v := range s.ownPoolLockShares {
			lockShares[k] = v
		}
		certShares := make(map[int][]byte, len(s.ownPoolCertShares))
		for k, v := range s.ownPoolCertShares {
			certShares[k] = v
		}
		s.mu.Unlock()

		if len(ownLock) == 0 {
			// Step 1: Collect n_o - f_o PoolLock shares.
			req := cvDirAPoolLockReqScalar{ContextDigest: s.ctxDigest, ProposerID: localNode, Bitmap: ownBmp}
			if _, haveLocal := lockShares[localNode]; !haveLocal {
				s.processPoolLockReq(localNode, &req)
				s.mu.Lock()
				if sig, ok := s.ownPoolLockShares[localNode]; ok {
					lockShares[localNode] = sig
				}
				s.mu.Unlock()
			}
			if len(lockShares) >= s.oldService.controlSigner.Threshold() {
				lockStmt := cvDirAPoolLockStatementScalar(s.ctxDigest, localNode, ownPD)
				recoveredLock, recErr := s.oldService.controlSigner.Recover(cvDirAPoolLockDomain, lockStmt, lockShares)
				if recErr == nil && s.oldService.controlSigner.VerifyRecovered(cvDirAPoolLockDomain, lockStmt, recoveredLock) {
					s.mu.Lock()
					if len(s.ownPoolLock) == 0 {
						s.ownPoolLock = recoveredLock
					}
					ownLock = append([]byte(nil), s.ownPoolLock...)
					s.mu.Unlock()
				}
			}
			if len(ownLock) == 0 {
				now := time.Now()
				if !now.Before(nextLockReqAt) {
					reqWire, err := cvDirAPoolLockReqCanonicalBytes(&req)
					if err != nil {
						return nil, err
					}
					for _, member := range s.oldService.cfg.OldRoster {
						if member != localNode {
							if _, have := lockShares[member]; !have {
								_ = s.oldService.sendPriorityAsync(member, cvTagDirAPoolLockReqScalar, reqWire, nil)
							}
						}
					}
					nextLockReqAt = now.Add(cvControlRetryDelayScalar(lockReqAttempt))
					lockReqAttempt++
				}
			}
		}

		if len(ownLock) != 0 {
			// Step 2: Collect n_o - f_o PoolCert shares before freeze.
			// Sign local PoolCert share iff still not frozen.
			s.mu.Lock()
			_, alreadyCertSigned := s.poolCertSigned[localNode]
			stillUnfrozen := !s.frozen
			if !alreadyCertSigned && stillUnfrozen {
				if _, res := s.poolCertReserved[localNode]; !res {
					s.poolCertReserved[localNode] = string(ownPD)
				}
			}
			s.mu.Unlock()
			if !alreadyCertSigned && stillUnfrozen {
				certStmt := cvDirAPoolCertStatementScalar(s.ctxDigest, localNode, ownPD, ownLock)
				if sig, signErr := s.oldService.controlSigner.SignShare(localNode, cvDirAPoolCertDomain, certStmt); signErr == nil {
					s.mu.Lock()
					s.poolCertSigned[localNode] = cvDirAPoolCertShareScalar{
						ProposerID: localNode, PoolDigest: ownPD, Signature: sig,
					}
					s.ownPoolCertShares[localNode] = sig
					certShares[localNode] = sig
					s.mu.Unlock()
				}
			}
			if len(certShares) >= s.oldService.controlSigner.Threshold() {
				certStmt := cvDirAPoolCertStatementScalar(s.ctxDigest, localNode, ownPD, ownLock)
				poolCert, recErr := s.oldService.controlSigner.Recover(cvDirAPoolCertDomain, certStmt, certShares)
				if recErr == nil && s.oldService.controlSigner.VerifyRecovered(cvDirAPoolCertDomain, certStmt, poolCert) {
					echo := cvDirAFreezeEchoScalar{
						ContextDigest: s.ctxDigest, ProposerID: localNode,
						Bitmap: ownBmp, PoolLock: ownLock, PoolCert: poolCert,
					}
					s.recordFreezeAndBroadcastEcho(echo)
					break
				}
			}
			now := time.Now()
			if !now.Before(nextCertReqAt) {
				certReq := cvDirAPoolCertReqScalar{
					ContextDigest: s.ctxDigest, ProposerID: localNode, PoolDigest: ownPD, PoolLock: ownLock,
				}
				certReqWire, err := cvDirAPoolCertReqCanonicalBytes(&certReq)
				if err != nil {
					return nil, err
				}
				for _, member := range s.oldService.cfg.OldRoster {
					if member != localNode {
						if _, have := certShares[member]; !have {
							_ = s.oldService.sendPriorityAsync(member, cvTagDirAPoolCertReqScalar, certReqWire, nil)
						}
					}
				}
				nextCertReqAt = now.Add(cvControlRetryDelayScalar(certReqAttempt))
				certReqAttempt++
			}
		}

		activeNext := nextLockReqAt
		if len(ownLock) != 0 {
			activeNext = nextCertReqAt
		}
		wait := time.Until(activeNext)
		if wait <= 0 {
			wait = cvControlRetryIntervalScalar
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			_ = timer.Stop()
			return nil, ctx.Err()
		case <-s.ctx.Done():
			_ = timer.Stop()
			return nil, s.ctx.Err()
		case <-fNotify:
			_ = timer.Stop()
		case <-timer.C:
		}
	}

	// Phase A.2: High-threshold permutation coin pi (n_o - f_o).
	s.mu.Lock()
	var firstEcho *cvDirAFreezeEchoScalar
	for _, echo := range s.certifiedPools {
		e := echo
		firstEcho = &e
		break
	}
	shouldSendFirstEcho := !s.firstFreezeSent && firstEcho != nil
	if shouldSendFirstEcho {
		s.firstFreezeSent = true
	}
	haveCoin := len(s.permCoinShare) != 0
	s.mu.Unlock()
	if shouldSendFirstEcho {
		if ew, err := cvDirAFreezeEchoCanonicalBytes(firstEcho); err == nil {
			for _, member := range s.oldService.cfg.OldRoster {
				if member != localNode {
					_ = s.oldService.sendPriorityAsync(member, cvTagDirAFreezeEchoScalar, ew, nil)
				}
			}
		}
	}
	var initialCoinShare []byte
	if !haveCoin {
		coinSig, err := cvDirASignPermCoinShareScalar(s.ctxDigest, localNode, s.oldService.controlSigner, s.params)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		if len(s.permCoinShare) == 0 {
			s.permCoinShare = coinSig
		}
		s.permCoinShares[localNode] = append([]byte(nil), s.permCoinShare...)
		initialCoinShare = append([]byte(nil), s.permCoinShare...)
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		initialCoinShare = append([]byte(nil), s.permCoinShare...)
		s.mu.Unlock()
	}

	s.mu.Lock()
	initialPermReady := len(s.permCoinSig) != 0
	var initialMissingCoin []int
	if !initialPermReady && len(initialCoinShare) != 0 {
		initialMissingCoin = make([]int, 0, len(s.oldService.cfg.OldRoster))
		for _, m := range s.oldService.cfg.OldRoster {
			if m != localNode {
				if _, ok := s.permCoinShares[m]; !ok {
					initialMissingCoin = append(initialMissingCoin, m)
				}
			}
		}
	}
	s.mu.Unlock()
	if len(initialMissingCoin) != 0 {
		if msgWire, mErr := cvDirAPermCoinShareMsgCanonicalBytes(&cvDirAPermCoinShareMsgScalar{
			ContextDigest: s.ctxDigest, Signature: initialCoinShare,
		}); mErr == nil {
			for _, m := range initialMissingCoin {
				_ = s.oldService.sendPriorityAsync(m, cvTagDirAPermCoinShareScalar, msgWire, nil)
			}
		}
	}

	coinAttempt := 1
	nextCoinAt := time.Now().Add(cvControlRetryDelayScalar(coinAttempt))
	for {
		s.mu.Lock()
		permReady := len(s.permCoinSig) != 0
		coinShare := append([]byte(nil), s.permCoinShare...)
		missingCoin := make([]int, 0, len(s.oldService.cfg.OldRoster))
		for _, m := range s.oldService.cfg.OldRoster {
			if m != localNode {
				if _, ok := s.permCoinShares[m]; !ok {
					missingCoin = append(missingCoin, m)
				}
			}
		}
		canRecoverCoin := !permReady && len(s.permCoinShares) >= s.oldService.controlSigner.Threshold()
		var snapshot map[int][]byte
		if canRecoverCoin {
			snapshot = make(map[int][]byte, len(s.permCoinShares))
			for k, v := range s.permCoinShares {
				snapshot[k] = append([]byte(nil), v...)
			}
		}
		s.mu.Unlock()

		if permReady {
			break
		}
		if canRecoverCoin {
			if sig, recErr := cvDirARecoverPermCoinScalar(s.ctxDigest, snapshot, s.oldService.controlSigner, s.params); recErr == nil {
				if order, rank, pErr := cvDirAPermutationFromCoinScalar(s.oldService.cfg.OldRoster, sig); pErr == nil {
					s.setPermutation(sig, order, rank)
					break
				}
			}
		}
		if _, done := s.getAggDoneWire(); done != nil {
			break
		}
		now := time.Now()
		if !now.Before(nextCoinAt) && len(missingCoin) != 0 && len(coinShare) != 0 {
			if msgWire, mErr := cvDirAPermCoinShareMsgCanonicalBytes(&cvDirAPermCoinShareMsgScalar{
				ContextDigest: s.ctxDigest, Signature: coinShare,
			}); mErr == nil {
				for _, m := range missingCoin {
					_ = s.oldService.sendPriorityAsync(m, cvTagDirAPermCoinShareScalar, msgWire, nil)
				}
			}
			coinAttempt++
			nextCoinAt = now.Add(cvControlRetryDelayScalar(coinAttempt))
		}
		wait := time.Until(nextCoinAt)
		if wait <= 0 {
			wait = cvControlRetryDelayScalar(coinAttempt)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			_ = timer.Stop()
			return nil, ctx.Err()
		case <-s.ctx.Done():
			_ = timer.Stop()
			return nil, s.ctx.Err()
		case <-s.permReady:
			_ = timer.Stop()
		case <-s.aggDoneReady:
			_ = timer.Stop()
		case <-timer.C:
		}
	}

	// Phase A.3: Shared prefix self-materialization on the lowest-pi-rank certified pool.
	lastAggProposer := -1
	aggReqAttempt := 0
	var nextAggReqAt time.Time
	for {
		if _, done := s.getAggDoneWire(); done != nil {
			return done, nil
		}
		s.mu.Lock()
		bestRank := int(^uint(0) >> 1)
		var bestEcho *cvDirAFreezeEchoScalar
		for pid, echo := range s.certifiedPools {
			r := s.permRank[pid]
			if r < bestRank {
				bestRank = r
				e := echo
				bestEcho = &e
			}
		}
		fNotify := s.freezeNotify
		s.mu.Unlock()

		if bestEcho != nil {
			now := time.Now()
			proposerChanged := bestEcho.ProposerID != lastAggProposer
			if proposerChanged || !now.Before(nextAggReqAt) {
				if proposerChanged {
					aggReqAttempt = 0
					lastAggProposer = bestEcho.ProposerID
				}
				req := cvDirAAggReqScalar{
					ContextDigest: s.ctxDigest, ProposerID: bestEcho.ProposerID,
					Bitmap: bestEcho.Bitmap, PoolLock: bestEcho.PoolLock, PoolCert: bestEcho.PoolCert,
				}
				s.enqueueAggRequest(localNode, req)
				if reqWire, err := cvDirAAggReqCanonicalBytes(&req); err == nil {
					for _, m := range s.oldService.cfg.OldRoster {
						if m != localNode {
							_ = s.oldService.sendPriorityAsync(m, cvTagDirAAggReqScalar, reqWire, nil)
						}
					}
				}
				nextAggReqAt = now.Add(cvControlRetryDelayScalar(aggReqAttempt))
				aggReqAttempt++
			}
		}

		wait := cvControlRetryIntervalScalar
		if !nextAggReqAt.IsZero() {
			if d := time.Until(nextAggReqAt); d > 0 {
				wait = d
			} else {
				wait = cvControlRetryDelayScalar(aggReqAttempt)
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			_ = timer.Stop()
			return nil, ctx.Err()
		case <-s.ctx.Done():
			_ = timer.Stop()
			return nil, s.ctx.Err()
		case <-s.aggDoneReady:
			_ = timer.Stop()
			_, done := s.getAggDoneWire()
			return done, nil
		case <-fNotify:
			_ = timer.Stop()
		case <-timer.C:
		}
	}
}

// RunCVEpochDirectionAScalar executes one epoch under Direction A + B1-a + pi_bl.
func RunCVEpochDirectionAScalar(ctx context.Context, cfg Config) (*EpochResult, error) {
	started := time.Now()
	c := NormalizeConfig(cfg)
	c.CVProtocolMode = CVProtocolModeDirectionA
	if ctx == nil {
		return nil, fmt.Errorf("nil Direction A epoch context")
	}
	if err := validateCVEpochConfig(c); err != nil {
		return nil, err
	}
	if c.runtime == nil {
		c.runtime = newRuntimeCommMetrics(c.CommMetrics)
	}
	transport := c.protocolTransport
	ownedTransport := false
	if transport == nil {
		nodes := sortedUnique(append(append([]int(nil), c.OldCommittee...), c.NewCommittee...))
		var transportErr error
		transport, transportErr = newAgreementTransport(c, nodes, len(nodes)*256)
		if transportErr != nil {
			return nil, transportErr
		}
		ownedTransport = true
	}
	if ownedTransport {
		defer transport.Close()
	}
	runtime := c.cvRuntimeScalar
	if runtime == nil {
		var err error
		runtime, err = cvLoadEpochRuntimeScalar(c)
		if err != nil {
			return nil, err
		}
	}
	localOld := c.LocalNodeIDs[0]
	localReceiver := c.CVLocalReceiverIDs[0]
	contextDigest, err := cvLeafContextDigestScalar(runtime.context)
	if err != nil {
		return nil, err
	}
	shardBytes, err := cvEpochShardBytesUpperBoundScalar(
		runtime.context, runtime.params, runtime.receivers, runtime.validators, runtime.params.recoveryThreshold,
	)
	if err != nil {
		return nil, err
	}

	router, err := newCVSAPVSSRouterWithReceivers(
		ctx, transport, c.SID, c.Epoch, c.OldCommittee, c.NewCommittee,
		[]int{localOld, localReceiver}, (len(c.OldCommittee)+len(c.NewCommittee))*256, runtime.authenticator,
	)
	if err != nil {
		return nil, err
	}
	defer router.Close()

	holderStore, err := newCVAPDBHolderStoreScalar(c.ArtifactCacheDir)
	if err != nil {
		return nil, err
	}
	decisionStore, err := newCVDecisionSignStoreScalar(c.ArtifactCacheDir)
	if err != nil {
		return nil, err
	}
	scalarStore, err := newCVScalarStoreScalar(c.ArtifactCacheDir)
	if err != nil {
		return nil, err
	}
	baseServiceCfg := cvAPDBNetworkServiceConfigScalar{
		SID: c.SID, Epoch: uint64(c.Epoch), OldRoster: c.OldCommittee, NewRoster: c.NewCommittee,
		ExpectedContext: contextDigest, TotalShards: len(c.OldCommittee),
		DataShards: runtime.params.recoveryThreshold, ShardBytes: shardBytes, MaximumPayload: cvMaxLeafWireBytes,
		Params: runtime.params, LeafContext: runtime.context, Receivers: runtime.receivers, Validators: runtime.validators,
	}
	oldCfg := baseServiceCfg
	oldCfg.LocalNode = localOld
	oldCfg.Receivers = cvPublicReceiverMaterialScalar(runtime.receivers)
	oldCfg.DecisionStore = decisionStore
	oldService, err := newCVAPDBNetworkServiceScalar(ctx, oldCfg, transport, router, runtime.authenticator,
		holderStore, runtime.apdbSigner, runtime.controlSigner, runtime.coinSigner)
	if err != nil {
		return nil, err
	}
	defer oldService.Close()

	receiverCfg := baseServiceCfg
	receiverCfg.LocalNode = localReceiver
	receiverCfg.Validators = cvPublicValidatorMaterialScalar(runtime.validators)
	receiverCfg.ScalarStore = scalarStore
	receiverService, err := newCVAPDBNetworkServiceScalar(ctx, receiverCfg, transport, router, runtime.authenticator,
		nil, runtime.apdbSigner, runtime.controlSigner, runtime.coinSigner)
	if err != nil {
		return nil, err
	}
	defer receiverService.Close()

	dirA := newCVDirAServiceScalar(ctx, oldService)
	oldService.setDirAHandlerScalar(dirA.handleMessage)
	defer dirA.Close()

	c.runtime.setCommPhase("component_disperse")
	leafStarted := time.Now()
	leafMaterial, err := oldService.BuildLeafMaterialScalar(ctx)
	if err != nil {
		return nil, fmt.Errorf("build Direction A B1-a leaf: %w", err)
	}
	leafLatency := time.Since(leafStarted)
	ackCount, fallbackCount, proofBytes, leafWireBytes, err := cvLeafExperimentMetricsFromWireScalar(
		leafMaterial.leaf, leafMaterial.wire, runtime.context,
	)
	if err != nil {
		return nil, err
	}

	componentStarted := time.Now()
	if err := dirA.DisperseOwnComponent(ctx, leafMaterial); err != nil {
		return nil, fmt.Errorf("disperse Direction A component: %w", err)
	}
	componentLatency := time.Since(componentStarted)

	c.runtime.setCommPhase("candidate_formation")
	preAgreeStarted := time.Now()
	candidate, err := dirA.RunPreAgreement(ctx)
	if err != nil {
		return nil, fmt.Errorf("Direction A pre-agreement: %w", err)
	}
	candidateWire, err := cvDirAAgreementObjectCanonicalBytes(candidate)
	if err != nil {
		return nil, err
	}
	preAgreeLatency := time.Since(preAgreeStarted)

	c.runtime.setCommPhase("aggregate_agreement")
	agreementStarted := time.Now()
	predicate := func(_ int, raw []byte) bool {
		obj, decErr := cvDirADecodeAgreementObject(raw, c.OldCommittee, runtime.params.poolSize)
		if decErr != nil {
			return false
		}
		return cvDirAVerifyAgreementObjectScalar(
			obj, contextDigest, c.OldCommittee, runtime.params, runtime.apdbSigner, runtime.controlSigner,
		) == nil
	}
	decidedWire, peerWait, err := runArladkrMVBADirectTCPInstance(
		ctx, c, cvDirAMVBAInstanceScalar, candidateWire, predicate,
		runtime.controlSigner, runtime.coinSigner,
	)
	if err != nil {
		return nil, fmt.Errorf("run Direction A MVBA: %w", err)
	}
	decided, err := cvDirADecodeAgreementObject(decidedWire, c.OldCommittee, runtime.params.poolSize)
	if err != nil || cvDirAVerifyAgreementObjectScalar(
		decided, contextDigest, c.OldCommittee, runtime.params, runtime.apdbSigner, runtime.controlSigner,
	) != nil {
		return nil, fmt.Errorf("Direction A MVBA returned invalid object")
	}
	agreementLatency := time.Since(agreementStarted)

	c.runtime.setCommPhase("receipt")
	handoffStarted := time.Now()
	handoff, err := oldService.FinalizeDecisionHeaderAndARC(ctx, &decided.Header, &decided.AggCert)
	if err != nil {
		return nil, fmt.Errorf("finalize Direction A decision: %w", err)
	}
	accepted, err := receiverService.AwaitHandoff(ctx)
	if err != nil {
		return nil, fmt.Errorf("await Direction A handoff: %w", err)
	}
	if !bytes.Equal(accepted.Header.AggregateDigest, handoff.Header.AggregateDigest) {
		return nil, fmt.Errorf("Direction A local receiver accepted a different handoff")
	}
	handoffLatency := time.Since(handoffStarted)

	c.runtime.setCommPhase("recover_shard")
	recoveryStarted := time.Now()
	aggregate, scalar, output, publicKey, err := receiverService.RecoverAndExchangeScalarShare(ctx, accepted)
	if err != nil {
		return nil, fmt.Errorf("recover Direction A aggregate share: %w", err)
	}
	aggregateWire, err := cvAggregateScalarCanonicalBytesAfterValidation(aggregate, runtime.context, runtime.params)
	if err != nil {
		return nil, err
	}
	shareWire, err := cvScalarShareOutputScalarCanonicalBytes(output)
	if err != nil {
		return nil, err
	}
	scalarBytes := scalar.Bytes()
	publicKeyBytes := publicKey.Bytes()

	serviceGraceStarted := time.Now()
	serviceGrace := cvRecoverServiceGraceScalar(c.RouteSendTimeout)
	if decisionGrace := cvDecisionResponderGraceScalar(); decisionGrace > serviceGrace {
		serviceGrace = decisionGrace
	}
	graceTimer := time.NewTimer(serviceGrace)
	select {
	case <-ctx.Done():
	case <-graceTimer.C:
	}
	if !graceTimer.Stop() {
		select {
		case <-graceTimer.C:
		default:
		}
	}
	serviceGraceLatency := time.Since(serviceGraceStarted)

	lockedDealers, _ := cvDirAValidatePoolBitmap(c.OldCommittee, decided.PoolBitmap, runtime.params.poolSize)
	selectedDealers := make([]int, len(aggregate.Components))
	for i := range aggregate.Components {
		selectedDealers[i] = aggregate.Components[i].DealerID
	}
	aggCertWire, _ := cvAPDBLockScalarCanonicalBytes(&decided.AggCert)
	handoffWire, _ := cvHandoffScalarCanonicalBytes(handoff)
	totalSent, totalRecv := c.runtime.commStats()
	phaseSent, phaseRecv := c.runtime.phaseCommStats()
	oldMetrics := oldService.experimentMetricsScalar()
	recvMetrics := receiverService.experimentMetricsScalar()
	cvAddCostBreakdownScalar(phaseSent, phaseRecv, oldMetrics, recvMetrics)
	agreementDigest := hashBytes([]byte("ARL-CV-sAPVSS/v3-dir-a/agreement-result"), decidedWire)

	return &EpochResult{
		AgreementMode: "single-mvba-dir-a", AblationMode: c.AblationMode, CVAPVSSMode: cvSAPVSSScalarProtocolVersion,
		LockedSet: lockedDealers, SampledSet: selectedDealers, AggRLODealers: selectedDealers,
		RecoveredAggregate: aggregateWire, AggRLODigest: agreementDigest, RecoverAggSuccess: true,
		NewShares:    map[int][]byte{localReceiver: append([]byte(nil), scalarBytes[:]...)},
		NewPublicKey: append([]byte(nil), publicKeyBytes[:]...), CVReceipts: map[int][]byte{localReceiver: shareWire},
		CVComponentCount: runtime.params.poolSize, CVARCHolderCount: runtime.params.apdbLockThreshold,
		CVRecoveredShardCount: runtime.params.recoveryThreshold, CVVerifiedReceiptCount: runtime.params.newShareThreshold,
		CVLeafBuildLatency: leafLatency, CVComponentDisperseLatency: componentLatency,
		CVComponentCollectionLatency: preAgreeLatency, CVAggregateAgreementLatency: agreementLatency,
		MVBAPeerWaitLatency: peerWait, CVRecoverShardLatency: time.Since(recoveryStarted),
		CVReceiptLatency: handoffLatency, RecoverServiceGraceLatency: serviceGraceLatency,
		CVAPVSSACKCount: ackCount, CVAPVSSFallbackCount: fallbackCount,
		CVAPVSSProofBytes: proofBytes, CVAPVSSLeafWireBytes: leafWireBytes,
		CVPoolWireBytes: len(decided.PoolBitmap), CVAgreementObjectWireBytes: len(decidedWire),
		CVAggregatePayloadBytes: len(aggregateWire), CVAggregateAPDBShardBytes: len(c.OldCommittee) * shardBytes,
		CVPoolCertificateBytes: len(decided.PoolCert), CVARCCertificateBytes: len(aggCertWire),
		CVDecisionCertificateBytes: len(handoff.DecCert), CVHandoffWireBytes: len(handoffWire),
		CVScalarBoundedDLogLatency:       recvMetrics.scalarBoundedDLogLatency,
		CVBlindingGroupDecryptionLatency: recvMetrics.blindingGroupDecryptionLatency,
		CVNewAggregateRecoveryLatency:    recvMetrics.newAggregateRecoveryLatency,
		TotalSentBytes:                   totalSent, TotalRecvBytes: totalRecv,
		PhaseSentBytes: phaseSent, PhaseRecvBytes: phaseRecv,
		PerNode: []NodeOutput{{NodeID: localOld, DecidedSet: selectedDealers, Latency: time.Since(started)}},
	}, nil
}
