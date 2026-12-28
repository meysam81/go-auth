package oidcrptest

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	keyBits        = 2048
	sharedKeys     = 128 // the most that a key set of oidcrp may have
	tokenLife      = 5 * time.Minute
	wrong          = time.Hour // how far an attack on an instant is off
	consumerTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
	foreignTenant  = "00000000-0000-4000-8000-000000000001"
	rs256          = "RS256"
)

// key is a published key under an id of its own.
type key struct {
	id      string
	private func() *rsa.PrivateKey
}

// keyPool holds the private keys of every listener of the process: the nth key of
// one is the nth key of another. Making an RSA key takes longer than most tests,
// so few are made, each when it is first used.
var keyPool struct {
	mu   sync.Mutex
	made []func() *rsa.PrivateKey
}

// newKey returns a key that no other issuer of the listener has. The caller holds
// no lock of the listener.
func (l *listener) newKey() key {
	l.mu.Lock()
	n := l.keys
	l.keys++
	l.mu.Unlock()
	keyPool.mu.Lock()
	defer keyPool.mu.Unlock()
	for len(keyPool.made) <= n {
		keyPool.made = append(keyPool.made, sync.OnceValue(func() *rsa.PrivateKey {
			private, err := rsa.GenerateKey(rand.Reader, keyBits)
			must(err)
			return private
		}))
	}
	return key{id: "key-" + rand.Text(), private: keyPool.made[n]}
}

// keySet is the published key set. The caller holds the lock.
func (i *IdP) keySet() []byte {
	type entry struct {
		key
		use string
	}
	published := []entry{{i.signing, "sig"}, {i.second, "sig"}, {i.sealing, "enc"}}
	switch i.under(KeysFetch) {
	case WithdrawnKey:
		published = published[1:]
	case SharedKeyID:
		// One other key many times over: making as many takes minutes.
		other := entry{key{id: i.signing.id, private: i.second.private}, "sig"}
		published = append(slices.Repeat([]entry{other}, sharedKeys-1), published[0])
	default:
	}
	keys := make([]json.RawMessage, 0, len(published))
	for _, k := range published {
		// No alg, as many providers publish: only the allow-list of the relying
		// party then refuses DisallowedAlgorithm.
		public := jose.JSONWebKey{Key: k.private().Public(), Use: k.use}
		if !i.omitKeyID {
			public.KeyID = k.id
		}
		raw, err := public.MarshalJSON()
		must(err)
		var o object
		if i.profile == MicrosoftProfile {
			o.add("issuer", i.issuer)
			if i.under(KeysFetch) == ForeignKeyIssuer {
				o.set("issuer", strings.ReplaceAll(i.issuer, tenantID, foreignTenant))
			}
		}
		keys = append(keys, o.render(raw))
	}
	return encode(struct {
		Keys []json.RawMessage `json:"keys"`
	}{keys})
}

// idToken forges or signs the ID token of g. The caller holds the lock.
func (i *IdP) idToken(g *grant) string {
	payload := i.payload(g)
	k, alg := i.signing, rs256
	if i.omitKeyID {
		k = i.second
	}
	kid := k.id
	switch i.attack {
	case AlgorithmNone:
		return protected("none", kid) + "." + encoded(payload) + "."
	case HMACWithPublicKey:
		public, err := x509.MarshalPKIXPublicKey(k.private().Public())
		must(err)
		input := protected("HS256", kid) + "." + encoded(payload)
		mac := hmac.New(sha256.New, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}))
		mac.Write([]byte(input))
		return input + "." + encoded(mac.Sum(nil))
	case MultipleSignatures:
		return i.twoSignatures(payload)
	case UnknownKeyID:
		kid = "key-" + rand.Text()
	case SwappedKeyID:
		kid = i.second.id
	case DisallowedAlgorithm:
		alg = "RS512"
	case EncryptionKey:
		k, kid = i.sealing, i.sealing.id
	default:
	}
	if i.omitKeyID {
		kid = ""
	}
	input := protected(alg, kid) + "." + encoded(payload)
	return input + "." + sign(k, alg, input)
}

func (i *IdP) twoSignatures(payload []byte) string {
	type signature struct {
		Protected string `json:"protected"`
		Signature string `json:"signature"`
	}
	both := make([]signature, 0, 2)
	for _, k := range []key{i.signing, i.second} {
		head := protected(rs256, k.id)
		both = append(both, signature{Protected: head, Signature: sign(k, rs256, head+"."+encoded(payload))})
	}
	return string(encode(struct {
		Payload    string      `json:"payload"`
		Signatures []signature `json:"signatures"`
	}{encoded(payload), both}))
}

func protected(alg, kid string) string {
	var head object
	head.add("alg", alg)
	head.addText("kid", kid)
	head.add("typ", "JWT")
	return encoded(head.render(nil))
}

func encoded(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func sign(k key, alg, input string) string {
	short, long := sha256.Sum256([]byte(input)), sha512.Sum512([]byte(input))
	hash, sum := crypto.SHA256, short[:]
	if alg == "RS512" {
		hash, sum = crypto.SHA512, long[:]
	}
	signature, err := rsa.SignPKCS1v15(rand.Reader, k.private(), hash, sum)
	must(err)
	return encoded(signature)
}

// payload is what the ID token of g says. The caller holds the lock.
func (i *IdP) payload(g *grant) []byte {
	now, who := i.now(), g.account
	issuer := strings.ReplaceAll(i.issuer, tenantID, who.Tenant)
	var o object
	o.add("iss", issuer)
	o.addText("sub", who.Subject)
	o.add("aud", i.clientID)
	o.add("iat", now.Unix())
	o.add("exp", now.Add(tokenLife).Unix())
	o.add("nonce", g.nonce)
	o.addText("tid", who.Tenant)
	if g.emailAllowed() {
		o.addText("email", who.Email)
		o.addClaim("email_verified", who.EmailVerified)
		o.addClaim("xms_edov", who.DomainOwnerVerified)
	}
	switch who.Membership {
	case Member:
		o.add("acct", 0)
	case Guest:
		o.add("acct", 1)
	default:
	}
	for name, value := range map[string]string{
		"preferred_username": who.PreferredUsername, "hd": who.HostedDomain, "idp": who.IdentityProvider,
		"name": who.Name, "given_name": who.GivenName, "family_name": who.FamilyName, "acr": who.ACR,
	} {
		o.addText(name, value)
	}
	if who.AMR != nil {
		o.add("amr", who.AMR)
	}
	if !who.AuthTime.IsZero() {
		o.add("auth_time", who.AuthTime.Unix())
	}
	i.forge(&o, now)
	return o.render(who.Extra)
}

// forge applies an attack on the claims. The caller holds the lock.
func (i *IdP) forge(o *object, now time.Time) {
	two := []string{i.clientID, "another-client"}
	switch i.attack {
	case ForeignTenant:
		o.set("iss", strings.ReplaceAll(i.issuer, tenantID, foreignTenant))
		if i.profile != MicrosoftProfile {
			o.set("iss", i.issuer+"/"+foreignTenant)
		}
	case ConsumerTenant:
		o.set("tid", consumerTenant)
		o.set("iss", strings.ReplaceAll(i.issuer, tenantID, consumerTenant))
	case WrongIssuer:
		o.set("iss", i.base+"/another-issuer")
	case WrongAudience:
		o.set("aud", "another-client")
	case WrongAuthorizedParty:
		o.add("azp", "another-client")
	case MissingAuthorizedParty:
		o.set("aud", two)
	case NullAuthorizedParty:
		o.set("aud", two)
		o.add("azp", nil)
	case NonStringAuthorizedParty:
		o.set("aud", two)
		o.add("azp", []string{i.clientID})
	case ExpiredIDToken:
		o.set("exp", now.Add(-wrong).Unix())
	case MissingIssuedAt:
		o.remove("iat")
	case StaleIssuedAt:
		o.set("iat", now.Add(-wrong).Unix())
	case FutureIssuedAt:
		o.set("iat", now.Add(wrong).Unix())
		o.set("exp", now.Add(2*wrong).Unix())
	case FutureNotBefore:
		o.add("nbf", now.Add(wrong).Unix())
	case MissingNonce:
		o.remove("nonce")
	case WrongNonce:
		o.set("nonce", rand.Text())
	case MissingSubject:
		o.remove("sub")
	default:
	}
}
