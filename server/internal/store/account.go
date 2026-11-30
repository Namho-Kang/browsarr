package store

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// The one account of the web page. Its password is kept as PBKDF2-HMAC-SHA256 with a random salt: the Go
// standard library's slow hash (OWASP's 2023 figure of 600,000 iterations for this hash). Nothing else about the
// password is kept, and it is never written anywhere in clear.
const (
	PasswordIterations = 600_000
	MinPasswordRunes   = 10
	MaxPasswordBytes   = 256
	MaxUserRunes       = 32
	saltBytes          = 16
	hashBytes          = 32
)

type Account struct {
	User    string    `json:"user"`
	Salt    []byte    `json:"salt"`
	Hash    []byte    `json:"pbkdf2_sha256"`
	Iter    int       `json:"iterations"`
	Created time.Time `json:"created"`
	// Generation changes with every password change: sessions made before it end.
	Generation int `json:"generation"`
}

// Accounts holds the account file (admin.json, mode 600). There is at most one account.
type Accounts struct {
	mu   sync.Mutex
	path string
	acc  *Account
	// a made-up account to compare against when there is none, so that a check takes as long either way
	dummy Account
}

func OpenAccounts(dir string) (*Accounts, error) {
	a := &Accounts{path: filepath.Join(dir, "admin.json")}
	a.dummy = Account{Salt: make([]byte, saltBytes), Iter: PasswordIterations}
	_, _ = rand.Read(a.dummy.Salt)
	a.dummy.Hash = make([]byte, hashBytes)
	_, _ = rand.Read(a.dummy.Hash)
	raw, err := os.ReadFile(a.path)
	if errors.Is(err, os.ErrNotExist) {
		return a, nil
	}
	if err != nil {
		return nil, err
	}
	var acc Account
	if err := json.Unmarshal(raw, &acc); err != nil || acc.User == "" || len(acc.Hash) != hashBytes || len(acc.Salt) < saltBytes || acc.Iter < 100_000 {
		// a damaged file must not quietly turn into "no account yet", which would let anyone make a new one
		return nil, fmt.Errorf("%s cannot be read; remove it with `browsarr admin reset` to start over", a.path)
	}
	a.acc = &acc
	return a, nil
}

// Exists reports whether the account has been made.
func (a *Accounts) Exists() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.acc != nil
}

// Generation is the account's current generation, or -1 when there is no account.
func (a *Accounts) Generation() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.acc == nil {
		return -1
	}
	return a.acc.Generation
}

// User is the account's name ("" when there is none).
func (a *Accounts) User() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.acc == nil {
		return ""
	}
	return a.acc.User
}

// CheckUser says whether a user name is acceptable: 1 to 32 visible characters, no spaces at either end.
func CheckUser(user string) error {
	n := utf8.RuneCountInString(user)
	if n == 0 || n > MaxUserRunes || !utf8.ValidString(user) {
		return errors.New("user name: 1 to 32 characters")
	}
	for _, c := range user {
		if !unicode.IsPrint(c) || c == unicode.ReplacementChar {
			return errors.New("user name: visible characters only")
		}
	}
	if user[0] == ' ' || user[len(user)-1] == ' ' {
		return errors.New("user name: no space at the start or the end")
	}
	return nil
}

// CheckPassword says whether a password is acceptable: at least 10 characters. No other rule: length is what
// makes a password strong, and composition rules make people write passwords down.
func CheckPassword(password string) error {
	if !utf8.ValidString(password) || utf8.RuneCountInString(password) < MinPasswordRunes {
		return errors.New("password: at least 10 characters")
	}
	if len(password) > MaxPasswordBytes {
		return errors.New("password: at most 256 bytes")
	}
	return nil
}

func derive(password string, salt []byte, iter int) []byte {
	key, err := pbkdf2.Key(sha256.New, password, salt, iter, hashBytes)
	if err != nil {
		panic(err) // only for impossible parameters
	}
	return key
}

// Create makes the account when there is none. It fails when one exists: the first one made stays.
func (a *Accounts) Create(user, password string, now time.Time) error {
	if err := CheckUser(user); err != nil {
		return err
	}
	if err := CheckPassword(password); err != nil {
		return err
	}
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	acc := Account{User: user, Salt: salt, Hash: derive(password, salt, PasswordIterations), Iter: PasswordIterations, Created: now.UTC()}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.acc != nil {
		return ErrAccountExists
	}
	if err := a.write(&acc); err != nil {
		return err
	}
	a.acc = &acc
	return nil
}

var ErrAccountExists = errors.New("the account exists already")

// Check says whether user and password are the account's. It takes the same time whether there is an account or
// not and whatever is wrong, and compares in constant time.
func (a *Accounts) Check(user, password string) bool {
	a.mu.Lock()
	acc := a.dummy
	exists := a.acc != nil
	if exists {
		acc = *a.acc
	}
	a.mu.Unlock()
	if len(password) > MaxPasswordBytes {
		password = password[:MaxPasswordBytes]
	}
	got := derive(password, acc.Salt, acc.Iter)
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(acc.User))
	hashOK := subtle.ConstantTimeCompare(got, acc.Hash)
	return exists && userOK&hashOK == 1
}

// SetPassword replaces the password and starts a new generation (every session ends).
func (a *Accounts) SetPassword(password string) error {
	if err := CheckPassword(password); err != nil {
		return err
	}
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	hash := derive(password, salt, PasswordIterations)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.acc == nil {
		return errors.New("there is no account")
	}
	next := *a.acc
	next.Salt, next.Hash, next.Iter = salt, hash, PasswordIterations
	next.Generation++
	if err := a.write(&next); err != nil {
		return err
	}
	a.acc = &next
	return nil
}

// Reset removes the account. The page then offers to make a new one.
func (a *Accounts) Reset() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := os.Remove(a.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	a.acc = nil
	return nil
}

func (a *Accounts) write(acc *Account) error {
	raw, err := json.MarshalIndent(acc, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(a.path, raw)
}
