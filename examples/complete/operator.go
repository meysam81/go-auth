package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

const operatorUsage = `usage: complete operator <command> <address>
       complete operator stand-in <provider> on|off

  set-password         sets a password, read from standard input
  invalidate-password  ends the password; the owner resets it
  remove-password      removes the password
  recover              removes second factors when neither they nor a recovery code can prove anything,
                       and with them every linked identity; the owner resets the password
  convert              moves the authenticator of another system into this one
  stand-in             lets a sign-in through a provider stand in for a second factor, or ends that`

const commandStandIn = "stand-in"

// operate runs one command of an operator, who has no session and proves nothing here:
// whoever can run it can write the database. Each is one change like any other: it raises
// the epoch and ends every session, link and open challenge. The setting of a provider is no
// change of an account: setStandIn has its order.
func (a *app) operate(ctx context.Context, args []string, in io.Reader) error {
	switch {
	case len(args) == 3 && args[0] == commandStandIn:
		return a.setStandIn(ctx, args[1], args[2]) //nolint:gosec // G602: three were counted
	case len(args) != 2:
		return errors.New(operatorUsage)
	default:
	}
	address, ok := normalize(args[1])
	if !ok {
		return fmt.Errorf("find the account: %q is no address an account can have", args[1])
	}
	u, err := userByAddress(ctx, a.db, address)
	if err != nil {
		return fmt.Errorf("find the account: %w", err)
	}
	switch args[0] {
	case "set-password":
		// Never an argument: those are in the shell's history and in the list of processes.
		line, readErr := bufio.NewReader(in).ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		return a.operatorSet(ctx, &u, strings.TrimRight(line, "\r\n"))
	case "invalidate-password":
		return a.operatorWrite(ctx, &u, noticeInvalidated, func(ctx context.Context, un *unit) error {
			if err := un.invalidateLinks(ctx); err != nil {
				return err
			}
			if err := one(invalidatePassword(ctx, un.tx, u.ID, u.Version)); err != nil {
				return err
			}
			return un.discardChallenges(ctx)
		})
	case "remove-password":
		return a.operatorWrite(ctx, &u, noticeRemoved, func(ctx context.Context, un *unit) error {
			return un.write(ctx, u.Version, "")
		})
	case "recover":
		return a.recoverAccount(ctx, u.ID)
	case "convert":
		return a.convert(ctx, u.ID)
	default:
		return errors.New(operatorUsage)
	}
}

func (a *app) operatorSet(ctx context.Context, u *user, typed string) error {
	h, err := a.holdingsOf(ctx, u.ID)
	if err != nil {
		return err
	}
	encoded, err := a.hashNew(ctx, &h, typed)
	if err != nil {
		return err
	}
	return a.operatorWrite(ctx, u, noticeChanged, func(ctx context.Context, un *unit) error {
		return un.write(ctx, u.Version, encoded)
	})
}

func (a *app) operatorWrite(ctx context.Context, u *user, n notice, fn func(ctx context.Context, un *unit) error) error {
	return a.change(ctx, u.ID, u.Epoch, "", func(ctx context.Context, un *unit) error {
		if err := fn(ctx, un); err != nil {
			return err
		}
		return un.notify(ctx, n)
	})
}
