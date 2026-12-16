package sidecar

import (
	"errors"
	"math/rand/v2"
	"time"
)

const maxReportRetries = 5

type reportRetry struct {
	Retries     int   `json:"retries,omitempty"`
	NextRetryAt int64 `json:"nextRetryAt,omitempty"`
}

func (r reportRetry) due(now time.Time) bool {
	return r.Retries < maxReportRetries && now.UnixMilli() >= r.NextRetryAt
}

func (r *reportRetry) schedule(now time.Time) {
	delay := 5 * time.Second << r.Retries
	// Spread retries over 80–120% of the exponential delay.
	r.NextRetryAt = now.Add(delay*4/5 + time.Duration(rand.Int64N(int64(delay*2/5)))).UnixMilli()
}

func (s *Synchronizer) retryNow() time.Time {
	if s.options.Now != nil {
		return s.options.Now()
	}
	return time.Now()
}

// Persist the attempt before sending. A crash can consume one retry, never reset its budget.
func (s *Synchronizer) updateRetryLocked(id string, resume bool) (bool, error) {
	next := s.observeQueue
	next.Entries = append([]queuedObserve(nil), next.Entries...)
	next.Outcomes = append([]queuedExecutionOutcome(nil), next.Outcomes...)
	var retry *reportRetry
	for i := range next.Entries {
		e := &next.Entries[i]
		if decisionRetryID(*e) == id && e.BlockedReason == "" {
			retry = &e.reportRetry
			break
		}
	}
	for i := range next.Outcomes {
		e := &next.Outcomes[i]
		if executionRetryID(*e) == id {
			retry = &e.reportRetry
			break
		}
	}
	if retry == nil {
		return false, nil
	}
	if resume {
		if retry.Retries != maxReportRetries || s.observeInFlight[id] {
			return false, nil
		}
		*retry = reportRetry{}
	} else {
		if !retry.due(s.retryNow()) || s.observeInFlight[id] {
			return false, nil
		}
		retry.Retries++
		retry.schedule(s.retryNow())
	}
	if err := s.saveObserveQueueLocked(next); err != nil {
		return false, err
	}
	s.observeQueue = next
	if !resume {
		s.claimReportLocked(id)
	}
	return true, nil
}

func decisionRetryID(e queuedObserve) string           { return e.Phase + ":" + e.ActionKey }
func executionRetryID(e queuedExecutionOutcome) string { return "execution:" + outcomeKey(e.Receipt) }

func (s *Synchronizer) claimReportLocked(id string) bool {
	if s.observeInFlight[id] {
		return false
	}
	if s.observeInFlight == nil {
		s.observeInFlight = make(map[string]bool)
	}
	s.observeInFlight[id] = true
	return true
}
func (s *Synchronizer) releaseReport(id string) {
	s.observeMu.Lock()
	defer s.observeMu.Unlock()
	delete(s.observeInFlight, id)
}
func (s *Synchronizer) decisionPendingLocked(action string, callOnly bool) bool {
	for _, e := range s.observeQueue.Entries {
		if e.ActionKey == action && (!callOnly || e.Phase == "tool_call") {
			return true
		}
	}
	return false
}

func (s *Synchronizer) exhaustedReports() ([]string, error) {
	s.observeMu.Lock()
	defer s.observeMu.Unlock()
	if err := s.ensureObserveQueueLocked(); err != nil {
		return nil, err
	}
	ids := []string{}
	for _, e := range s.observeQueue.Entries {
		id := decisionRetryID(e)
		if e.Retries == maxReportRetries && e.BlockedReason == "" && !s.observeInFlight[id] {
			ids = append(ids, id)
		}
	}
	for _, e := range s.observeQueue.Outcomes {
		id := executionRetryID(e)
		if e.Retries == maxReportRetries && !s.observeInFlight[id] {
			ids = append(ids, id)
		}
	}
	return ids, nil
}
func (s *Synchronizer) resumeReport(id string) error {
	s.observeMu.Lock()
	defer s.observeMu.Unlock()
	if err := s.ensureObserveQueueLocked(); err != nil {
		return err
	}
	ok, err := s.updateRetryLocked(id, true)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("report is not awaiting retry review")
	}
	return nil
}
