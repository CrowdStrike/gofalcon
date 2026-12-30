package falcon

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/oauth2"
	httptransport "github.com/go-openapi/runtime/client"
	"github.com/go-openapi/runtime/logger"
	"github.com/go-openapi/strfmt"
)

// CloudType represents type of CrowdStrike Falcon cloud region.
type CloudType int

const (
	CloudAutoDiscover = iota
	CloudUs1
	CloudUs2
	CloudUs3
	CloudEu1
	CloudSa1
	CloudUsGov1
	CloudGov1
	CloudUsGov2
	CloudGov2
)

// Cloud parses cloud string (example: us-1, us-2, eu-1, us-gov-1, etc). If a string is not recognized CloudUs1 is returned.
func Cloud(cloudString string) CloudType {
	c, _ := CloudValidate(cloudString)
	return c
}

// CloudValidate parses cloud string (example: us-1, us-2, eu-1, us-gov-1, etc.). Error is returned when string cannot be recognized.
func CloudValidate(cloudString string) (CloudType, error) {
	trimmed := strings.TrimSpace(cloudString)
	stripped := strings.ReplaceAll(trimmed, "-", "")
	lower := strings.ToLower(stripped)

	switch lower {
	case "":
		fallthrough
	case "autodiscover":
		return CloudAutoDiscover, nil
	case "us1":
		return CloudUs1, nil
	case "us2":
		return CloudUs2, nil
	case "us3":
		return CloudUs3, nil
	case "eu1":
		return CloudEu1, nil
	case "sa1":
		return CloudSa1, nil
	case "usgov1":
		return CloudUsGov1, nil
	case "gov1":
		return CloudGov1, nil
	case "usgov2":
		return CloudUsGov2, nil
	case "gov2":
		return CloudGov2, nil
	}
	return CloudUs1, fmt.Errorf("unrecognized CrowdStrike Falcon Cloud: %s", lower)
}

// Host returns default hostname for given cloud.
func (c CloudType) Host() string {
	switch c {
	default:
		fallthrough
	case CloudUs1:
		return "api.crowdstrike.com"
	case CloudUs2:
		return "api.us-2.crowdstrike.com"
	case CloudUs3:
		return "api.us-3.crowdstrike.com"
	case CloudEu1:
		return "api.eu-1.crowdstrike.com"
	case CloudSa1:
		return "api.sa-1.crowdstrike.com"
	case CloudUsGov1:
		return "api.laggar.gcw.crowdstrike.com"
	case CloudGov1:
		return "api.laggar.gcw.crowdstrike.com"
	case CloudUsGov2:
		return "api.us-gov-2.crowdstrike.mil"
	case CloudGov2:
		return "api.us-gov-2.crowdstrike.mil"
	}
}

func (c CloudType) String() string {
	switch c {
	case CloudAutoDiscover:
		return "autodiscover"
	case CloudUs1:
		return "us-1"
	case CloudUs2:
		return "us-2"
	case CloudUs3:
		return "us-3"
	case CloudEu1:
		return "eu-1"
	case CloudSa1:
		return "sa-1"
	case CloudUsGov1:
		return "us-gov-1"
	case CloudGov1:
		return "gov1"
	case CloudUsGov2:
		return "us-gov-2"
	case CloudGov2:
		return "gov2"
	default:
		return "UNKNOWN FALCON CLOUD REGION"
	}
}

// autodiscoverInput holds the credentials to autodiscover the cloud with and
// the retry policy for its token and revoke requests, nil for none.
type autodiscoverInput struct {
	clientID     string
	clientSecret string
	retry        *RetryConfig
}

// Autodiscover replaces CloudAutoDiscover with the cloud region the client
// credentials belong to. Its requests are not retried; NewClient retries them
// as configured by ApiConfig.RetryConfig.
func (c *CloudType) Autodiscover(ctx context.Context, clientId, clientSecret string) error {
	return c.autodiscover(ctx, autodiscoverInput{clientID: clientId, clientSecret: clientSecret})
}

func (c *CloudType) autodiscover(ctx context.Context, in autodiscoverInput) error {
	if *c != CloudAutoDiscover {
		return nil
	}

	// (1) Request our cloud-region information from us-1 cloud-region
	cli := newAutodiscoverClient(client.DefaultTransportConfig(), in.retry)
	token, err := cli.Oauth2.Oauth2AccessToken(&oauth2.Oauth2AccessTokenParams{
		Context:      ctx,
		ClientID:     in.clientID,
		ClientSecret: in.clientSecret,
	})
	if err != nil {
		switch e := err.(type) {
		case *oauth2.Oauth2AccessTokenForbidden:
			if e.Payload != nil && len(e.Payload.Errors) == 1 && e.Payload.Errors[0] != nil && e.Payload.Errors[0].Message != nil && *e.Payload.Errors[0].Message == "access denied, authorization failed" {
				return fmt.Errorf("please check the settings of IP-based allowlisting in CrowdStrike Falcon Console. %s", e)
			}
			return fmt.Errorf("Client authentication failed, ensure your client id and client secret are valid and are part of the same key pair. Error was: %s", err)
		}
		return fmt.Errorf("could not autodiscover Falcon cloud region: %v", err)
	}
	// (2) Parse & save the cloud-region information
	cld, err := CloudValidate(token.XCSRegion)
	if err != nil {
		return fmt.Errorf(
			"could not validate Falcon cloud region '%s' during autodiscover: %v",
			token.XCSRegion,
			err,
		)
	}
	(*c) = cld

	// (3) Revoke the API token we have got from us-1 region
	if (*c) != CloudUs1 {
		// (4) Revocation needs to be done in our *local* region
		transportConfig := client.DefaultTransportConfig().WithHost(c.Host())
		cli = newAutodiscoverClient(transportConfig, in.retry)
	}

	revocation, err := cli.Oauth2.Oauth2RevokeToken(&oauth2.Oauth2RevokeTokenParams{
		Context: ctx,
		Token:   token.Payload.AccessToken,
	},
		oauth2.AuthenticateRevocation(in.clientID, in.clientSecret),
	)
	if err != nil {
		return nil //nolint:nilerr
	}
	if err = AssertNoError(revocation.Payload.Errors); err != nil {
		return err
	}
	return nil
}

// newAutodiscoverClient builds the unauthenticated client used during cloud
// autodiscovery. A non-nil retry makes it retry network errors, 429 and 5xx
// responses. Its debug output (enabled by the DEBUG or SWAGGER_DEBUG
// environment variables) has the client secret redacted. The redacting logger
// is installed only when debug is on, because SetLogger also replaces
// go-openapi's package-wide middleware logger.
func newAutodiscoverClient(cfg *client.TransportConfig, retry *RetryConfig) *client.CrowdStrikeAPISpecification {
	rt := httptransport.New(cfg.Host, cfg.BasePath, cfg.Schemes)
	if retry != nil {
		rt.Transport = &retryTransport{T: rt.Transport, config: retry}
	}
	if rt.Debug {
		rt.SetLogger(redactingLogger{logger.StandardLogger{}})
	}
	return client.New(rt, strfmt.Default)
}

// debugSecretPatterns match the client secret in go-openapi debug dumps of the
// autodiscovery token request (form field) and revoke request (Basic auth).
var debugSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(client_secret=)[^&\s]+`),
	regexp.MustCompile(`(?i)(Authorization:\s*basic\s+)\S+`),
}

// redactingLogger masks credentials in debug output before passing it on.
type redactingLogger struct {
	logger.Logger
}

func (l redactingLogger) Debugf(format string, args ...interface{}) {
	s := fmt.Sprintf(format, args...)
	for _, p := range debugSecretPatterns {
		s = p.ReplaceAllString(s, "${1}[REDACTED]")
	}
	l.Logger.Debugf("%s\n", strings.TrimSuffix(s, "\n"))
}
