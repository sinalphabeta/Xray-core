package anytls

import (
	"context"

	"github.com/xtls/xray-core/common/protocol"
	"google.golang.org/protobuf/proto"
)

// MemoryAccount holds resolved account for ANYTLS
// Only a password string is needed; sha256 is computed per connection for auth

type MemoryAccount struct {
	Password string

	// Ctx is cancelled when the user is removed (or replaced) on the server;
	// sessions authenticated as this user are closed then.
	Ctx    context.Context
	Cancel context.CancelFunc
}

// arm gives the account a fresh cancellation context.
func (m *MemoryAccount) arm() {
	m.Ctx, m.Cancel = context.WithCancel(context.Background())
}

// cancel cancels the account context if it has one.
func (m *MemoryAccount) cancel() {
	if m.Cancel != nil {
		m.Cancel()
	}
}

// cancelUser cancels the account context of an AnyTLS user, if it is one.
func cancelUser(u *protocol.MemoryUser) {
	if u == nil {
		return
	}
	if acc, ok := u.Account.(*MemoryAccount); ok {
		acc.cancel()
	}
}

func (a *Account) AsAccount() (protocol.Account, error) {
	return &MemoryAccount{Password: a.Password}, nil
}

func (m *MemoryAccount) Equals(another protocol.Account) bool {
	if o, ok := another.(*MemoryAccount); ok {
		return m.Password == o.Password
	}
	return false
}

func (m *MemoryAccount) ToProto() proto.Message {
	return &Account{Password: m.Password}
}
