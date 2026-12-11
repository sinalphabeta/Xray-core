package tuic

import (
	"context"

	"google.golang.org/protobuf/proto"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
)

func (a *Account) AsAccount() (protocol.Account, error) {
	id, err := uuid.ParseString(a.Uuid)
	if err != nil {
		return nil, err
	}
	return &MemoryAccount{
		UUID:     id,
		Password: a.Password,
	}, nil
}

type MemoryAccount struct {
	UUID     uuid.UUID
	Password string

	// Ctx is cancelled when the user is removed from the inbound; the transport
	// closes the user's QUIC connections then (see Context).
	Ctx    context.Context
	Cancel context.CancelFunc
}

// Context returns the context cancelled when the user is removed, or nil.
func (m *MemoryAccount) Context() context.Context {
	return m.Ctx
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

func (m *MemoryAccount) Equals(another protocol.Account) bool {
	tuicAccount, ok := another.(*MemoryAccount)
	if !ok {
		return false
	}
	return m.UUID.Equals(&tuicAccount.UUID) && m.Password == tuicAccount.Password
}

func (m *MemoryAccount) ToProto() proto.Message {
	return &Account{
		Uuid:     m.UUID.String(),
		Password: m.Password,
	}
}
