package resolver

import (
	"context"

	"fluxdns/internal/model"
)

type Resolver interface {
	Name() string
	Resolve(ctx context.Context, req *model.Request) (*model.Response, error)
}

type ChainedResolver interface {
	Resolver
	Next(n Resolver)
	GetNext() Resolver
}

type NextResolver struct {
	next Resolver
}

func (r *NextResolver) Next(n Resolver)  { r.next = n }
func (r *NextResolver) GetNext() Resolver { return r.next }

func Chain(resolvers ...Resolver) ChainedResolver {
	for i := 0; i < len(resolvers)-1; i++ {
		if cr, ok := resolvers[i].(ChainedResolver); ok {
			cr.Next(resolvers[i+1])
		}
	}
	return resolvers[0].(ChainedResolver)
}
