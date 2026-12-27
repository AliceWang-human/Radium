package rpc

import (
	"context"
	"errors"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/operation"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func TestUploadReceiptSurvivesLostCommitAndRestart(t *testing.T) {
	for _, lost := range []bool{false, true} {
		s := backupTestServer(t)
		var saved []byte
		puts := 0
		remote := remoteIO{
			get: func(_ context.Context, _ *model.AppSettings, tag *string) ([]byte, error) {
				if len(saved) == 0 {
					return nil, cloudsync.ErrRemoteNotFound
				}
				*tag = `"r1"`
				return saved, nil
			},
			put: func(_ context.Context, _ *model.AppSettings, body []byte, _ string) error {
				puts++
				saved = append([]byte{}, body...)
				_, e := s.store.UpdateSettings(func(st *model.AppSettings) { st.ThemeMode = "LIGHT" })
				if e != nil {
					t.Fatal(e)
				}
				if lost {
					return cloudsync.ErrUploadUnconfirmed
				}
				return nil
			},
		}
		_, e := s.pushTo(context.Background(), "", remote)
		if !lost && !errors.Is(e, errUploadReceipt) || lost && !errors.Is(e, operation.ErrUnknown) {
			t.Fatalf("wrong outcome %v", e)
		}
		reloaded, e := store.Open(s.dataDir)
		if e != nil {
			t.Fatal(e)
		}
		s.store = reloaded
		key := syncTarget(s.store.Settings())
		if s.store.PendingUpload(key) != remoteVersion(saved) {
			t.Fatal("intent missing on disk")
		}
		result, e := s.pushTo(context.Background(), "", remote)
		if e != nil {
			t.Fatal(e)
		}
		if puts != 1 || result.(map[string]any)["reconciled"] != true || s.store.Settings().ThemeMode != "LIGHT" || s.store.PendingUpload(key) != "" || s.store.RemoteBase(key) != remoteVersion(saved) {
			t.Fatal("replayed PUT, lost edit or incomplete receipt")
		}
	}
}
func TestReceiptFailureDoesNotExposeLocalFailure(t *testing.T) {
	s := backupTestServer(t)
	view, _ := s.store.PrepareSubscription()
	cause := errors.New("private disk detail")
	_, err := s.finishUpload(view, func() error { return cause }, &cloudsync.SyncPayload{}, "anonymous", false)
	if !errors.Is(err, cause) || macSyncError(err) != errUploadReceipt {
		t.Fatal("lost cause or exposed local data")
	}
}

func TestReviewChangedRemoteNeverReplaysUnconfirmedUpload(t *testing.T) {
	for _, missing := range []bool{true, false} {
		s := backupTestServer(t)
		var remote []byte
		writes := 0
		io := remoteIO{
			get: func(_ context.Context, _ *model.AppSettings, etag *string) ([]byte, error) {
				if remote == nil {
					return nil, cloudsync.ErrRemoteNotFound
				}
				*etag = `"latest"`
				return remote, nil
			},
			put: func(_ context.Context, st *model.AppSettings, body []byte, etag string) error {
				writes++
				if writes == 1 {
					if !missing {
						payload, err := cloudsync.DecodeEnvelope(body, st.SyncEncryptionPassword)
						if err != nil {
							t.Fatal(err)
						}
						payload.DeviceName = "remote-edits"
						remote, err = cloudsync.EncodeEnvelope(*payload, st.SyncEncryptionPassword)
						if err != nil {
							t.Fatal(err)
						}
					}
					return cloudsync.ErrUploadUnconfirmed
				}
				if (missing && etag != "") || (!missing && etag != `"latest"`) {
					t.Fatal("lost conditional write")
				}
				return nil
			},
		}
		push := func(token string) (any, error) { return s.pushTo(context.Background(), token, io) }
		if _, err := push(""); !errors.Is(err, operation.ErrUnknown) {
			t.Fatal("unconfirmed upload resolved too early")
		}
		preview := func() string {
			result, err := push("")
			if err != nil {
				t.Fatal(err)
			}
			status := result.(map[string]any)
			if status["conflict"] != true || (status["missing"] == true) != missing || writes != 1 {
				t.Fatal("replayed upload or incorrect preview")
			}
			return status["token"].(string)
		}
		token := preview()
		if _, err := s.store.UpdateSettings(func(st *model.AppSettings) { st.ThemeMode = "DARK" }); err != nil {
			t.Fatal(err)
		}
		if _, err := push(token); !errors.Is(err, cloudsync.ErrRemoteConflict) || writes != 1 {
			t.Fatal("accepted stale confirmation")
		}
		if _, err := push(preview()); err != nil || writes != 2 {
			t.Fatal("failed after confirmation", err)
		}
	}
}
