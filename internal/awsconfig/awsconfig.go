// Package awsconfig builds the AWS SDK configuration of the production
// backend: the instance's region and its instance-role credentials, both
// from the instance metadata service (IMDSv2).
//
// The backend has no runtime configuration. The configuration is built
// explicitly rather than with config.LoadDefaultConfig, which would read
// environment variables and ~/.aws files and link every credential source the
// SDK supports; only ec2rolecreds is linked.
//
// The AWS SDK is used, rather than hand-written SigV4 signing and IMDSv2
// requests, because that would be more code to audit, not less.
package awsconfig

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
)

// imdsEndpoint is set explicitly; left empty, the IMDS client would read it
// from AWS_EC2_METADATA_SERVICE_ENDPOINT.
const imdsEndpoint = "http://169.254.169.254"

// ErrIMDS is the only error of this package. It carries no detail.
var ErrIMDS = errors.New("awsconfig: instance metadata unavailable")

const callTimeout = 10 * time.Second

// Load returns the configuration for the instance's region with its
// instance-role credentials.
func Load(ctx context.Context) (aws.Config, error) {
	md := imds.New(imds.Options{Endpoint: imdsEndpoint, ClientEnableState: imds.ClientEnabled})
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	out, err := md.GetRegion(ctx, &imds.GetRegionInput{})
	if err != nil || out.Region == "" {
		return aws.Config{}, ErrIMDS
	}
	creds := ec2rolecreds.New(func(o *ec2rolecreds.Options) { o.Client = md })
	return aws.Config{
		Region:      out.Region,
		Credentials: aws.NewCredentialsCache(creds),
	}, nil
}
