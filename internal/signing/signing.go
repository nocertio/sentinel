// Package signing is the sentinel's RFC 9421 facade over the shared
// nocert-common/pkg/httpsig primitive: sign every backend request, and verify
// the signed response, binding it to the request's key and nonce.
package signing

import (
	"crypto/ed25519"
	"fmt"
	"net/http"

	"nocert.io/common/pkg/httpsig"
)

// SignatureLabel is the sf-dictionary label on Signature-Input / Signature.
const SignatureLabel = httpsig.Label

// SignRequest sets Content-Digest, Signature-Input and Signature on req, signing
// the request with priv under keyID. body is the exact bytes req will send.
func SignRequest(req *http.Request, body []byte, priv ed25519.PrivateKey, keyID string) error {
	return httpsig.SignRequest(req, body, priv, keyID)
}

// VerifyResponse verifies resp against pub and requires the given tag.
func VerifyResponse(resp *http.Response, tag string, pub ed25519.PublicKey, keyID string) error {
	return httpsig.VerifyResponse(resp, tag, pub, keyID)
}

// ResponseTagForRequest binds the key id and nonce of req: one backend key
// answers every sentinel, so the nonce alone could be replayed across keys.
func ResponseTagForRequest(req *http.Request) (string, error) {
	d, err := httpsig.RequestDetails(req)
	if err != nil {
		return "", err
	}
	if d.Nonce == "" || d.KeyID == "" {
		return "", fmt.Errorf("missing nonce or keyid in signature-input")
	}
	return httpsig.BoundResponseTag(d.KeyID, d.Nonce), nil
}
