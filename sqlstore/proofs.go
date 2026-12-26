package sqlstore

import (
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/meysam81/go-auth/v2/amr"
)

// storedProof is a proof as a column holds it.
type storedProof struct {
	Kind uint8  `json:"k"`
	ID   string `json:"id"`
}

// proofsText encodes list as a JSON array, nil and none alike as []. It judges no kind.
func proofsText(list []amr.Proof) (string, error) {
	stored := make([]storedProof, len(list))
	for i, p := range list {
		stored[i] = storedProof{Kind: uint8(p.Kind), ID: base64.RawURLEncoding.EncodeToString(p.ID)}
	}
	text, err := json.Marshal(stored)
	return string(text), err
}

var errProofs = errors.New("a stored list of proofs that this package did not write")

// readProofs decodes what [proofsText] encoded, an empty list and an empty id as nil. A
// list has one spelling: a text that proofsText would write otherwise is refused, so
// nothing that encoding/json or base64 is lenient about passes for a proof. The error
// does not say what the text holds.
func readProofs(text string) ([]amr.Proof, error) {
	var stored []storedProof
	if json.Unmarshal([]byte(text), &stored) != nil {
		return nil, errProofs
	}
	var list []amr.Proof
	for _, p := range stored {
		id, err := base64.RawURLEncoding.DecodeString(p.ID)
		if err != nil {
			return nil, errProofs
		}
		if len(id) == 0 {
			id = nil
		}
		list = append(list, amr.Proof{Kind: amr.InputKind(p.Kind), ID: id})
	}
	if again, err := proofsText(list); err != nil || again != text {
		return nil, errProofs
	}
	return list, nil
}
