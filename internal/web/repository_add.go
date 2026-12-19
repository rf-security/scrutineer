package web

import (
	"context"

	"scrutineer/internal/db"
)

// AddRepository adds the repository and queues the default triage pipeline
// the same way the add form does. It is used by `scrutineer audit`. isNew is
// false when the repository was already present, in which case no scan is
// queued.
func (s *Server) AddRepository(ctx context.Context, raw string) (db.Repository, bool, error) {
	input, err := ParseRepoInput(raw)
	if err != nil {
		return db.Repository{}, false, err
	}
	return s.createOrTriageRepo(ctx, input, "", true, db.RepositoryOriginUser)
}

// repoAddResult is what one add did: the row, whether it was created, and
// the scan it queued (ScanID 0 when nothing was queued).
type repoAddResult struct {
	Repo      db.Repository
	Created   bool
	ScanID    uint
	ScanGroup string
}

// addRepositoryInput is createOrTriageRepo for the JSON add endpoints: the
// same createRepoRow + default triage path (an operator add, so a scanless
// dependency is promoted and triaged), additionally reporting the queued
// scan. A bare re-add of an existing repo queues nothing, while a re-add
// naming a branch or sub-path still does.
func (s *Server) addRepositoryInput(ctx context.Context, input RepoInput, model string, triage bool) (repoAddResult, error) {
	repo, isNew, promoted, err := s.createRepoRow(ctx, &input, db.RepositoryOriginUser)
	res := repoAddResult{Repo: repo, Created: isNew}
	if err != nil {
		res.Created = false
		return res, err
	}
	if !triage {
		return res, nil
	}
	if !isNew && input.Branch == "" && input.SubPath == "" && !s.promotedWithoutScans(repo, promoted) {
		res.Created = false
		return res, nil
	}
	scanID, err := s.enqueueDefaultTriageScan(ctx, repo, input, model, false)
	if err != nil || scanID == 0 {
		return res, err
	}
	res.ScanID = scanID
	var sc db.Scan
	if s.DB.Select("id", "scan_group").First(&sc, scanID).Error == nil {
		res.ScanGroup = sc.ScanGroup
	}
	return res, nil
}
