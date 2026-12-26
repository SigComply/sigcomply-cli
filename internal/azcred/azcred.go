// Package azcred builds the one Azure credential chain the CLI uses: the
// azure.* sources, the azure_blob vault and the azure_blob manual reader.
package azcred

import (
	"errors"
	"net/http"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// metadataHost is the link-local address of the instance metadata service
// on Azure, and also on AWS.
const metadataHost = "169.254.169.254"

// New returns a DefaultAzureCredential that also works on AWS machines, as
// GitHub's hosted runners can be.
//
// Before managed identity, the chain probes metadataHost and takes any
// HTTP answer for Azure's. AWS then refuses the token request with 401,
// which ends the chain before it reaches the `azure/login` session.
func New() (*azidentity.DefaultAzureCredential, error) {
	return newWithTransport(nil)
}

// newWithTransport is New over a fake network in tests; nil is the SDK's
// default transport.
func newWithTransport(t policy.Transporter) (*azidentity.DefaultAzureCredential, error) {
	opts := &azidentity.DefaultAzureCredentialOptions{}
	opts.Transport = t
	opts.PerCallPolicies = []policy.Policy{azureProbeOnly{}}
	return azidentity.NewDefaultAzureCredential(opts)
}

// azureProbeOnly fails the probe when the answer is AWS's, so the chain
// counts managed identity as unavailable and moves on. The probe is the
// one request without a Metadata header.
//
// Azure documents no 401. It can answer 404 for a moment, and 403 from
// the Guest Proxy Agent when an allow list names the token request's query
// parameters, which the probe lacks; managed identity works in both cases,
// so those two count only with AWS's Server header.
type azureProbeOnly struct{}

func (azureProbeOnly) Do(req *policy.Request) (*http.Response, error) {
	resp, err := req.Next()
	if err != nil || req.Raw().URL.Host != metadataHost || req.Raw().Header.Get("Metadata") != "" {
		return resp, err
	}
	notAzure := false
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		notAzure = true
	case http.StatusForbidden, http.StatusNotFound:
		notAzure = resp.Header.Get("Server") == "EC2ws"
	}
	if notAzure {
		return nil, errors.Join(errors.New("the instance metadata service is not Azure's"), resp.Body.Close())
	}
	return resp, nil
}
