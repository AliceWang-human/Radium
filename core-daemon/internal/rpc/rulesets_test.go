package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

const sampleRuleDocument = `{"version":2,"rules":[{"domain_suffix":["example.test"]}]}`

func TestReviewSlowRuleDownloadDoesNotBlockCommittedCatalog(t *testing.T) {
	for _, change := range []string{"save", "theme", "source", "edit", "file", "cancel"} {
		t.Run(change, func(t *testing.T) {
			s := newTestRPCServer(t)
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				once.Do(func() { close(started) })
				select {
				case <-release:
					_, _ = w.Write([]byte(sampleRuleDocument))
				case <-r.Context().Done():
				}
			}))
			defer endpoint.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			e := model.RuleSetEntry{Tag: "network-test", Name: "Previous", Format: "source", SourceType: "REMOTE_URL", URL: endpoint.URL}
			if _, err := s.store.SaveCustomRuleSet(e); err != nil {
				t.Fatal(err)
			}
			e.Name = "Download"
			params, _ := json.Marshal(e)
			done := make(chan error, 1)
			go func() { _, err := s.dispatchWithContext(ctx, "ruleset/save", params); done <- err }()
			select {
			case <-started:
			case err := <-done:
				t.Fatal("not fetched", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			list := make(chan []model.RuleSetEntry, 1)
			go func() {
				result, _ := s.dispatch("ruleset/list", nil)
				list <- result.(map[string]any)["entries"].([]model.RuleSetEntry)
			}()
			select {
			case entries := <-list:
				i := indexOfRule(entries, e.Tag)
				if i < 0 || entries[i].Name != "Previous" {
					t.Fatal("catalog published before completion")
				}
			case <-time.After(1500 * time.Millisecond):
				t.Fatal("slow fetch blocked list")
			}
			if change == "theme" || change == "source" {
				if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
					if change == "theme" {
						st.ThemeMode = "DARK"
					} else {
						st.RuleSetSource = "GITHUB_FIRST"
					}
				}); err != nil {
					t.Fatal(err)
				}
			}
			switch change {
			case "edit":
				e.Name = "Edited"
				if _, err := s.store.SaveCustomRuleSet(e); err != nil {
					t.Fatal(err)
				}
			case "file":
				if err := s.rules.RestoreLocalFiles(engine.RuleSetFileBackup{Tag: e.Tag, HasJson: true, JsonData: []byte("external")}); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				cancel()
			}
			close(release)
			err := <-done
			now := s.store.CustomRuleSets()[0]
			b := s.rules.BackupLocalFiles(e.Tag)
			switch change {
			case "source":
				if !errors.Is(err, store.ErrStagedRevisionConflict) || b.HasJson {
					t.Fatal("source changed", err)
				}
			case "save", "theme":
				if change == "theme" && s.store.Settings().ThemeMode != "DARK" {
					t.Fatal("lost unrelated edit")
				}
				if err != nil || now.Name != "Download" || string(b.JsonData) != sampleRuleDocument {
					t.Fatal(err, now.Name)
				}
			case "edit":
				if !errors.Is(err, store.ErrStagedRevisionConflict) || now.Name != "Edited" || b.HasJson {
					t.Fatal(err, now.Name)
				}
			case "file":
				if !errors.Is(err, store.ErrStagedRevisionConflict) || string(b.JsonData) != "external" {
					t.Fatal(err)
				}
			case "cancel":
				if err == nil || now.Name != "Previous" || b.HasJson {
					t.Fatal(err)
				}
			}
			stages, _ := filepath.Glob(filepath.Join(s.dataDir, "rulesets", ".download-*"))
			if len(stages) > 0 {
				t.Fatal("orphaned download")
			}
		})
	}
}

func TestReviewBatchRulesSingleCommitOrCompleteRollback(t *testing.T) {
	for _, scenario := range []string{"success", "file", "store", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			s := newTestRPCServer(t)
			p, _, _ := s.beginRulePlan()
			stage, cleanup, err := s.rules.NewStage()
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			for _, tag := range []string{"one", "two"} {
				p.versions[tag] = fileVersion(s.rules.BackupLocalFiles(tag))
				p.changed = append(p.changed, tag)
				p.set(model.RuleSetEntry{Tag: tag, Format: "source", SourceType: "REMOTE_URL"})
				if scenario == "file" && tag == "two" {
					continue
				}
				if err := stage.RestoreLocalFiles(engine.RuleSetFileBackup{Tag: tag, HasJson: true, JsonData: []byte(sampleRuleDocument)}); err != nil {
					t.Fatal(err)
				}
			}
			writes := 0
			s.store.SetOnMutate(func() { writes++ })
			if scenario == "store" {
				// Only this test's disposable state directory is altered.
				path := filepath.Join(s.dataDir, "hacbox-state.json")
				if err := os.Rename(path, path+".previous"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if scenario == "cancel" {
				cancel()
			}
			err = s.publishRules(ctx, p, stage)
			if scenario == "success" {
				if err != nil || len(s.store.CustomRuleSets()) != 2 || writes != 1 {
					t.Fatal(err, writes)
				}
				return
			}
			if err == nil || len(s.store.CustomRuleSets()) != 0 {
				t.Fatal("expected rollback", err)
			}
			for _, tag := range p.changed {
				if s.rules.BackupLocalFiles(tag).HasJson {
					t.Fatal("lingering file", tag)
				}
			}
		})
	}
}
