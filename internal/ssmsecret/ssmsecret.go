// Package ssmsecret reads the Google client secret from AWS Systems Manager
// Parameter Store, once, at startup.
//
// The secret is the one setting that is not compiled in: the operator created
// it and chooses its value. A wrong value only makes Google's code exchange
// fail; the token endpoint and the client ID are compiled in, so it cannot
// redirect the exchange. The parameter name is a compile-time constant,
// resolved in the instance's own account and region.
package ssmsecret

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

// Parameter is the SecureString parameter that holds the secret.
const Parameter = "/guestack/google-client-secret"

// ErrSSM is the only error of this package. It carries no detail.
var ErrSSM = errors.New("ssmsecret: parameter unavailable")

const callTimeout = 10 * time.Second

// API is the subset of the SSM client used here.
type API interface {
	GetParameter(ctx context.Context, in *ssm.GetParameterInput, opts ...func(*ssm.Options)) (*ssm.GetParameterOutput, error)
}

// Read returns the decrypted value of Parameter.
func Read(ctx context.Context, api API) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	out, err := api.GetParameter(ctx, &ssm.GetParameterInput{Name: aws.String(Parameter), WithDecryption: aws.Bool(true)})
	if err != nil || out.Parameter == nil || out.Parameter.Value == nil || *out.Parameter.Value == "" {
		return "", ErrSSM
	}
	return *out.Parameter.Value, nil
}
