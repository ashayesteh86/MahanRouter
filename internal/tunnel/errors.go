package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"time"
)

// Error is a failure with a code the panel can explain. Codes come from the
// contract, plus the local ones below.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// Codes of the contract.
const (
	CodeInvalidToken     = "invalid_token"
	CodeTokenExpired     = "token_expired"
	CodeTokenUsed        = "token_already_used"
	CodeDeviceRevoked    = "device_revoked"
	CodeSubExpired       = "subscription_expired"
	CodeSuspended        = "account_suspended"
	CodeRegion           = "region_not_allowed"
	CodeRateLimited      = "rate_limited"
	CodeSessionExpired   = "session_expired"
	CodeDDNSNotPublic    = "ddns_not_public"
	CodeInvalidRequest   = "invalid_request"
	CodeHostnameTaken    = "hostname_taken"
	CodeHostnameVerified = "hostname_not_verified"
	CodePlanLimit        = "plan_limit"
	CodeNotFound         = "not_found"
)

// Local codes.
const (
	CodeDNS          = "dns_failed"
	CodeUnreachable  = "server_unreachable"
	CodeClock        = "clock_wrong"
	CodeCert         = "certificate_invalid"
	CodeBadResponse  = "bad_response"
	CodeTunnel       = "tunnel_failed"
	CodeNotEnrolled  = "not_enrolled"
	CodeNoDomain     = "domain_not_set"
	CodeNeedsConfirm = "confirm_management"
	CodeOutside      = "confirm_outside"
	CodeChanged      = "service_changed"
	CodeInternal     = "internal_error"
)

var contractCodes = map[string]bool{}

func init() {
	for _, c := range []string{CodeInvalidToken, CodeTokenExpired, CodeTokenUsed, CodeDeviceRevoked, CodeSubExpired,
		CodeSuspended, CodeRegion, CodeRateLimited, CodeSessionExpired, CodeDDNSNotPublic, CodeInvalidRequest,
		CodeHostnameTaken, CodeHostnameVerified, CodePlanLimit, CodeNotFound} {
		contractCodes[c] = true
	}
}

func errf(code, msg string) *Error { return &Error{Code: code, Message: msg} }

// asError gives any error a code.
func asError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	var (
		inv  x509.CertificateInvalidError
		dns  *net.DNSError
		cert *tls.CertificateVerificationError
	)
	switch {
	case errors.As(err, &inv) && inv.Reason == x509.Expired:
		// A router whose clock is wrong sees every certificate as expired.
		if time.Now().Year() < 2026 || inv.Cert != nil && time.Now().Before(inv.Cert.NotBefore) {
			return errf(CodeClock, "the router's clock is wrong")
		}
		return errf(CodeCert, "the server's certificate has expired")
	case errors.As(err, &cert):
		return errf(CodeCert, "the server's certificate could not be verified")
	case errors.As(err, &dns):
		return errf(CodeDNS, "the server's name could not be resolved")
	case errors.Is(err, context.DeadlineExceeded):
		return errf(CodeUnreachable, "the server did not answer in time")
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return errf(CodeUnreachable, "the server could not be reached")
	}
	return errf(CodeInternal, err.Error())
}

// blocked reports codes that close a running tunnel: the server will not
// accept this device until something changes there.
func blocked(code string) bool {
	switch code {
	case CodeDeviceRevoked, CodeSubExpired, CodeSuspended, CodeRegion:
		return true
	}
	return false
}

// codeInText finds a contract code in a line of frpc output.
func codeInText(s string) string {
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return !(r == '_' || r >= 'a' && r <= 'z') }) {
		if contractCodes[w] {
			return w
		}
	}
	return ""
}
