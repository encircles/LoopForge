package rbac

import (
	"context"

	"agentflow/internal/domain"
)

// Source fetches one complete organization snapshot. DingTalk is the first
// implementation; another directory (WeCom, Feishu) plugs in by implementing
// the same interface, leaving the sync and the permission math untouched.
type Source interface {
	Kind() string
	Fetch(ctx context.Context) (domain.RBACOrgSnapshot, error)
}
