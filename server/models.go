package main

import (
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

type User struct {
	bun.BaseModel `bun:"table:users"`

	ID       uuid.UUID `bun:"id,pk,type:uuid"`
	Username string    `bun:"username,notnull,unique"`
	Email    string    `bun:"email,notnull,unique"`
	// EmailDiscoverable lets others find the account by its exact email (opt-in).
	EmailDiscoverable        bool           `bun:"email_discoverable,notnull"`
	TOTPSecretEncrypted      *string        `bun:"totp_secret_encrypted,nullzero"`
	PublicKey                string         `bun:"public_key,notnull"`
	SigningPublicKey         string         `bun:"signing_public_key,notnull"`
	OpaqueRecord             string         `bun:"opaque_record,notnull"`
	WrappedX25519PrivateKey  string         `bun:"wrapped_x25519_private_key,notnull"`
	WrappedEd25519PrivateKey string         `bun:"wrapped_ed25519_private_key,notnull"`
	KeyWrapNonce             string         `bun:"key_wrap_nonce,notnull"`
	KeyWrapSalt              string         `bun:"key_wrap_salt,notnull"`
	KeyWrapParams            map[string]any `bun:"key_wrap_params,notnull,type:jsonb"`
	CreatedAt                time.Time      `bun:"created_at,notnull"`
	DeletedAt                *time.Time     `bun:"deleted_at,nullzero"`
}

type Friendship struct {
	bun.BaseModel `bun:"table:friendships"`

	ID          int64      `bun:"id,pk,autoincrement"`
	UserAID     uuid.UUID  `bun:"user_a_id,notnull,type:uuid"`
	UserBID     uuid.UUID  `bun:"user_b_id,notnull,type:uuid"`
	Status      string     `bun:"status,notnull,default:'pending'"`
	InitiatedBy uuid.UUID  `bun:"initiated_by,notnull,type:uuid"`
	CreatedAt   time.Time  `bun:"created_at,notnull"`
	RespondedAt *time.Time `bun:"responded_at,nullzero"`

	UserA     *User `bun:"rel:belongs-to,join:user_a_id=id"`
	UserB     *User `bun:"rel:belongs-to,join:user_b_id=id"`
	Initiator *User `bun:"rel:belongs-to,join:initiated_by=id"`
}

type Block struct {
	bun.BaseModel `bun:"table:blocks"`

	ID        int64     `bun:"id,pk,autoincrement"`
	BlockerID uuid.UUID `bun:"blocker_id,notnull,type:uuid"`
	BlockedID uuid.UUID `bun:"blocked_id,notnull,type:uuid"`
	CreatedAt time.Time `bun:"created_at,notnull"`

	Blocker *User `bun:"rel:belongs-to,join:blocker_id=id"`
	Blocked *User `bun:"rel:belongs-to,join:blocked_id=id"`
}

type Chat struct {
	bun.BaseModel `bun:"table:chats"`

	ID            uuid.UUID  `bun:"id,pk,type:uuid"`
	Type          string     `bun:"type,notnull"`
	CreatedBy     *uuid.UUID `bun:"created_by,type:uuid"`
	CurrentEpoch  int        `bun:"current_epoch,notnull,default:1"`
	DMPairKey     string     `bun:"dm_pair_key,unique,nullzero"`
	EncryptedName *string    `bun:"encrypted_name,nullzero"`
	CreatedAt     time.Time  `bun:"created_at,notnull"`

	// Group info (name and description) encrypted by a member under the chat
	// key of InfoEpoch and signed with that member's Ed25519 key.
	EncryptedInfo *string    `bun:"encrypted_info,nullzero"`
	InfoNonce     *string    `bun:"info_nonce,nullzero"`
	InfoSignature *string    `bun:"info_signature,nullzero"`
	InfoEpoch     *int       `bun:"info_epoch,nullzero"`
	InfoUpdatedBy *uuid.UUID `bun:"info_updated_by,type:uuid,nullzero"`
	// RotationRequired is set when a member leaves a group. Messages are
	// refused until a remaining member rotates the chat key.
	RotationRequired bool `bun:"rotation_required,notnull,default:false"`

	Creator *User `bun:"rel:belongs-to,join:created_by=id"`
}

type ChatMember struct {
	bun.BaseModel `bun:"table:chat_members"`

	ID       int64      `bun:"id,pk,autoincrement"`
	ChatID   uuid.UUID  `bun:"chat_id,notnull,type:uuid"`
	UserID   uuid.UUID  `bun:"user_id,notnull,type:uuid"`
	Role     string     `bun:"role,notnull,default:'member'"`
	JoinedAt time.Time  `bun:"joined_at,notnull"`
	LeftAt   *time.Time `bun:"left_at,nullzero"`
	// JoinedEpoch is the first epoch a member can read. Group members cannot
	// read history sent before they joined.
	JoinedEpoch int `bun:"joined_epoch,notnull,default:1"`

	Chat *Chat `bun:"rel:belongs-to,join:chat_id=id"`
	User *User `bun:"rel:belongs-to,join:user_id=id"`
}

type ChatEpochKey struct {
	bun.BaseModel `bun:"table:chat_epoch_keys"`

	ID         int64     `bun:"id,pk,autoincrement"`
	ChatID     uuid.UUID `bun:"chat_id,notnull,type:uuid"`
	Epoch      int       `bun:"epoch,notnull"`
	UserID     uuid.UUID `bun:"user_id,notnull,type:uuid"`
	WrappedKey string    `bun:"wrapped_key,notnull"`
	WrapNonce  string    `bun:"wrap_nonce,notnull"`
	CreatedAt  time.Time `bun:"created_at,notnull"`

	Chat *Chat `bun:"rel:belongs-to,join:chat_id=id"`
	User *User `bun:"rel:belongs-to,join:user_id=id"`
}

type Message struct {
	bun.BaseModel `bun:"table:messages"`

	ID              uuid.UUID `bun:"id,pk,type:uuid"`
	ChatID          uuid.UUID `bun:"chat_id,notnull,type:uuid"`
	Epoch           int       `bun:"epoch,notnull"`
	SenderID        uuid.UUID `bun:"sender_id,notnull,type:uuid"`
	Type            string    `bun:"type,notnull"`
	Ciphertext      string    `bun:"ciphertext,notnull"`
	Nonce           string    `bun:"nonce,notnull"`
	Signature       string    `bun:"signature,notnull"`
	ClientTimestamp time.Time `bun:"client_timestamp,notnull"`
	ServerSeq       int64     `bun:"server_seq,notnull"`
	CreatedAt       time.Time `bun:"created_at,notnull"`

	Chat   *Chat `bun:"rel:belongs-to,join:chat_id=id"`
	Sender *User `bun:"rel:belongs-to,join:sender_id=id"`
}

type AdminAuditLog struct {
	bun.BaseModel `bun:"table:admin_audit_log"`

	ID         int64      `bun:"id,pk,autoincrement"`
	AdminID    *uuid.UUID `bun:"admin_id,type:uuid"`
	Action     string     `bun:"action,notnull"`
	TargetType *string    `bun:"target_type,nullzero"`
	TargetID   *string    `bun:"target_id,nullzero"`
	CreatedAt  time.Time  `bun:"created_at,notnull"`

	Admin *User `bun:"rel:belongs-to,join:admin_id=id"`
}
