package redisstore

import (
	"context"
	"errors"
	"fmt"

	"github.com/redis/go-redis/v9"
)

// command is a command the client does not send again once a server may have run it.
// A client repeats a command by default when the connection drops, also after the
// server ran it: a hit then counts twice, and a revoke that ended a session reports
// that it ended nothing. A cluster client still sends it again after an answer that
// proves the server did not run it: MOVED, ASK, READONLY, and LOADING when it is told
// to read from replicas.
type command struct{ *redis.Cmd }

// NoRetry tells the client.
func (command) NoRetry() bool { return true }

// processor is a client, or one node of it.
type processor interface {
	Process(ctx context.Context, cmd redis.Cmder) error
}

// send runs one command and returns its reply, nil for a null one.
func send(ctx context.Context, c processor, args ...any) (any, error) {
	cmd := redis.NewCmd(ctx, args...)
	if err := c.Process(ctx, command{cmd}); err != nil && !errors.Is(err, redis.Nil) {
		return nil, err
	}
	return cmd.Val(), nil
}

// script is one server-side step. Its flags say what a server short of memory
// does with it: one that removes access runs, one that grants or counts is refused
// before it starts.
type script struct{ name, flags, body, src, sha string }

const (
	noFlags  = ""
	allowOOM = "allow-oom"
	noWrites = "no-writes"
)

func newScript(name, flags, body string) *script {
	src := "#!lua"
	if flags != noFlags {
		src += " flags=" + flags
	}
	src += "\n" + body
	return &script{name: name, flags: flags, body: body, src: src, sha: redis.NewScript(src).Hash()}
}

// run runs the script. A server that has forgotten it answers NOSCRIPT and has run
// nothing, and gets the text. No reply is asked of a replica: EVALSHA_RO would let
// one answer.
func (s *script) run(ctx context.Context, c processor, keys []string, args ...any) (any, error) {
	call := func(name, what string) (any, error) {
		all := make([]any, 0, 3+len(keys)+len(args))
		all = append(all, name, what, len(keys))
		for _, k := range keys {
			all = append(all, k)
		}
		return send(ctx, c, append(all, args...)...)
	}
	v, err := call("evalsha", s.sha)
	switch {
	case err == nil:
		return v, nil
	case redis.HasErrorPrefix(err, "NOSCRIPT"):
		return call("eval", s.src)
	}
	return nil, err
}

// annotate names the method in its error, if there is one.
func annotate(method string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("redisstore: %s: %w", method, err)
}
