package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func executionGapFixture(t *testing.T) (*Synchronizer, queuedExecutionOutcome) {
	t.Helper()
	s := decisionSynchronizer(t, nil)
	seed := sha256.Sum256([]byte("execution-gap-test-key"))
	key := ed25519.NewKeyFromSeed(seed[:])
	public := key.Public().(ed25519.PublicKey)
	digest := sha256.Sum256(public)
	issued := time.Now().Unix() - 120
	receipt := observedExecutionReceipt{OperationVersionID: "00000000-0000-4000-8000-000000000003", ActionKey: "orphan_intent", AttemptID: "00000000-0000-4000-8000-000000000004", Event: "failed", InputSHA256: strings.Repeat("a", 64), ProviderIdempotencyKey: "orphan_effect", KeySHA256: hex.EncodeToString(digest[:]), Proof: IdentityProof{IssuedAt: issued, ExpiresAt: issued + 30}}
	receipt.Proof.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, s.observedReceiptStatement(receipt)))
	entry := queuedExecutionOutcome{Receipt: receipt}
	if err := s.enqueueExecutionOutcome(entry); err != nil {
		t.Fatal(err)
	}
	return s, entry
}

func checkExecutionGapArchivesExactSignedReceiptAndReplays(t *testing.T) {
	s, entry := executionGapFixture(t)
	review, err := OpenExecutionGapReview(s.options.StateFile, s.options.OrganisationID, s.options.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	pending, history, err := review.List()
	if err != nil || len(pending) != 1 || len(history) != 0 {
		t.Fatal("pending report was not reviewable")
	}
	listed, _ := json.Marshal(pending)
	if bytes.Contains(listed, []byte(entry.Receipt.Proof.Signature)) || bytes.Contains(listed, []byte("providerReference")) {
		t.Fatal("list exposed raw receipt")
	}
	reason := "Reviewed original SDK rejection; no matching call was recorded"
	queueBefore, err := os.ReadFile(s.observeQueuePath())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(s.observeQueuePath(), s.executionGapArchivePath()); err != nil {
		t.Fatal(err)
	}
	if _, err := review.Acknowledge(pending[0].Fingerprint, "operator", reason); err == nil {
		t.Fatal("unsafe archive accepted")
	}
	queueAfter, err := os.ReadFile(s.observeQueuePath())
	if err != nil || !bytes.Equal(queueBefore, queueAfter) || review.synchronizer.Snapshot().PendingReports != 1 {
		t.Fatal("archive failure removed queued evidence")
	}
	if err := os.Remove(s.executionGapArchivePath()); err != nil {
		t.Fatal(err)
	}
	ack, err := review.Acknowledge(pending[0].Fingerprint, "operator", reason)
	if err != nil {
		t.Fatal(err)
	}
	if ack.RecordingStatus != "acknowledged_gap" {
		t.Fatal("acknowledgement claimed central retention")
	}
	data, err := os.ReadFile(s.executionGapArchivePath())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(entry.Receipt.Proof.Signature)) || !bytes.Contains(data, []byte(reason)) {
		t.Fatal("signed receipt and review were not archived")
	}
	if review.synchronizer.Snapshot().PendingReports != 0 {
		t.Fatal("reviewed report remained active")
	}
	replay, err := review.Acknowledge(pending[0].Fingerprint, "operator", reason)
	if err != nil || replay != ack {
		t.Fatal("exact replay was not idempotent")
	}
	if _, err := review.Acknowledge(pending[0].Fingerprint, "different_operator", reason); err == nil {
		t.Fatal("changed reviewer overwrote acknowledgement")
	}
	info, _ := os.Stat(s.executionGapArchivePath())
	if info.Mode().Perm() != 0600 {
		t.Fatal("archive is not private")
	}
}

func checkExecutionGapArchiveBeforeQueueCrashRecoversOnLoad(t *testing.T) {
	s, entry := executionGapFixture(t)
	archive, err := s.loadExecutionGapArchiveLocked()
	if err != nil {
		t.Fatal(err)
	}
	archive.Acknowledgements = append(archive.Acknowledgements, archivedExecutionGap{ExecutionGapAcknowledgement: ExecutionGapAcknowledgement{ExecutionGap: s.executionGap(entry), Reviewer: "operator", ReviewReason: "Reviewed unavailable report with application records", AcknowledgedAt: time.Now().UTC(), RecordingStatus: "acknowledged_gap"}, Report: entry})
	if err := s.saveExecutionGapArchiveLocked(archive); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash before the queued report was removed; a fresh loader
	// must finish that exact durable acknowledgement without network delivery.
	review, err := OpenExecutionGapReview(s.options.StateFile, s.options.OrganisationID, s.options.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	pending, acknowledged, err := review.List()
	if err != nil || len(pending) != 0 || len(acknowledged) != 1 {
		t.Fatal("archive-before-queue recovery failed")
	}
	if review.synchronizer.Snapshot().PendingReports != 0 {
		t.Fatal("recovered acknowledgement still counted as pending")
	}
}

func checkExecutionGapChangedQueuedReceiptCannotUseOlderAcknowledgement(t *testing.T) {
	s, entry := executionGapFixture(t)
	archive, _ := s.loadExecutionGapArchiveLocked()
	archive.Acknowledgements = append(archive.Acknowledgements, archivedExecutionGap{ExecutionGapAcknowledgement: ExecutionGapAcknowledgement{ExecutionGap: s.executionGap(entry), Reviewer: "operator", ReviewReason: "Reviewed unavailable report with application records", AcknowledgedAt: time.Now().UTC(), RecordingStatus: "acknowledged_gap"}, Report: entry})
	queueBefore, err := os.ReadFile(s.observeQueuePath())
	if err != nil {
		t.Fatal(err)
	}
	archive.Acknowledgements[0].Report.Receipt.Proof.IssuedAt--
	if err := s.saveExecutionGapArchiveLocked(archive); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExecutionGapReview(s.options.StateFile, s.options.OrganisationID, s.options.DeploymentID); err == nil {
		t.Fatal("changed archived receipt accepted")
	}
	if queueAfter, err := os.ReadFile(s.observeQueuePath()); err != nil || !bytes.Equal(queueBefore, queueAfter) {
		t.Fatal("invalid archive removed queued evidence")
	}
	archive.Acknowledgements[0].Report = entry
	if err := s.saveExecutionGapArchiveLocked(archive); err != nil {
		t.Fatal(err)
	}
	changed := s.observeQueue
	changed.Outcomes = append([]queuedExecutionOutcome{}, changed.Outcomes...)
	changed.Outcomes[0].Receipt.Proof.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := s.saveObserveQueueLocked(changed); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(s.observeQueuePath())
	if _, err := OpenExecutionGapReview(s.options.StateFile, s.options.OrganisationID, s.options.DeploymentID); err == nil {
		t.Fatal("changed queued signature was discarded under an older acknowledgement")
	}
	after, _ := os.ReadFile(s.observeQueuePath())
	if !bytes.Equal(before, after) {
		t.Fatal("conflicting evidence was removed")
	}
}

func TestExecutionGapArchive(t *testing.T) {
	t.Run("ExecutionGapArchivesExactSignedReceiptAndReplays", checkExecutionGapArchivesExactSignedReceiptAndReplays)
	t.Run("ExecutionGapArchiveBeforeQueueCrashRecoversOnLoad", checkExecutionGapArchiveBeforeQueueCrashRecoversOnLoad)
}

func TestExecutionGapAcknowledgementAuthority(t *testing.T) {
	t.Run("ExecutionGapChangedQueuedReceiptCannotUseOlderAcknowledgement", checkExecutionGapChangedQueuedReceiptCannotUseOlderAcknowledgement)
}
