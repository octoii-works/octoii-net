package relay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"slices"
	"time"
)

var (
	oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtKeyUsage      = asn1.ObjectIdentifier{2, 5, 29, 37}
)

var (
	errMissingTLS             = errors.New("relay: TLS 1.3 connection required")
	errInvalidPeerCertCount   = errors.New("relay: exactly one client leaf certificate required")
	errCertValidityInterval   = errors.New("relay: certificate outside validity interval")
	errCertIsCA               = errors.New("relay: CA certificate forbidden")
	errCertKeyUsage           = errors.New("relay: digitalSignature key usage required")
	errCertExtKeyUsage        = errors.New("relay: clientAuth extended key usage required")
	errCertUnsupportedCritExt = errors.New("relay: unsupported critical certificate extension")
	errCertNotEd25519         = errors.New("relay: Ed25519 subject public key required")
	errCertNotSelfSigned      = errors.New("relay: self-signed Ed25519 leaf certificate required")
)

// NewServerTLSConfig builds a strict TLS 1.3 server configuration requiring a
// client certificate so the HTTP handler can authenticate and pin the peer's
// Ed25519 leaf key per RFC 0001 §3.1 and RFC 0002 §4.
func NewServerTLSConfig(serverCert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{serverCert},
	}
}

// ValidateClientCert validates a peer certificate against RFC 0001 §3.1 and
// RFC 0002 §4 and returns its raw 32-byte Ed25519 verification key.
func ValidateClientCert(state *tls.ConnectionState, now time.Time) ([32]byte, error) {
	var zero [32]byte
	if state == nil || state.Version != tls.VersionTLS13 {
		return zero, errMissingTLS
	}
	if len(state.PeerCertificates) != 1 {
		return zero, errInvalidPeerCertCount
	}
	return validateEd25519LeafCert(state.PeerCertificates[0], now)
}

func validateEd25519LeafCert(cert *x509.Certificate, now time.Time) ([32]byte, error) {
	var key [32]byte
	if cert == nil {
		return key, errInvalidPeerCertCount
	}
	if !now.After(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return key, errCertValidityInterval
	}
	if cert.IsCA {
		return key, errCertIsCA
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return key, errCertKeyUsage
	}
	if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return key, errCertExtKeyUsage
	}
	if len(cert.UnhandledCriticalExtensions) > 0 {
		return key, errCertUnsupportedCritExt
	}
	for _, ext := range cert.Extensions {
		if !ext.Critical {
			continue
		}
		if !ext.Id.Equal(oidBasicConstraints) &&
			!ext.Id.Equal(oidKeyUsage) &&
			!ext.Id.Equal(oidExtKeyUsage) {
			return key, errCertUnsupportedCritExt
		}
	}

	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return key, errCertNotEd25519
	}
	if cert.SignatureAlgorithm != x509.PureEd25519 {
		return key, errCertNotSelfSigned
	}
	if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return key, errCertNotSelfSigned
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return key, errCertNotSelfSigned
	}

	copy(key[:], pub)
	return key, nil
}
