package ssmsecret

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
)

type fakeSSM struct {
	in  *ssm.GetParameterInput
	out *ssm.GetParameterOutput
	err error
}

func (f *fakeSSM) GetParameter(_ context.Context, in *ssm.GetParameterInput, _ ...func(*ssm.Options)) (*ssm.GetParameterOutput, error) {
	f.in = in
	return f.out, f.err
}

func TestRead(t *testing.T) {
	f := &fakeSSM{out: &ssm.GetParameterOutput{Parameter: &types.Parameter{Value: aws.String("s3cret")}}}
	v, err := Read(context.Background(), f)
	if err != nil || v != "s3cret" {
		t.Fatalf("%q %v", v, err)
	}
	if aws.ToString(f.in.Name) != Parameter || !aws.ToBool(f.in.WithDecryption) {
		t.Errorf("request %+v", f.in)
	}
	for name, f := range map[string]*fakeSSM{
		"error":        {err: errors.New("AccessDenied")},
		"no parameter": {out: &ssm.GetParameterOutput{}},
		"no value":     {out: &ssm.GetParameterOutput{Parameter: &types.Parameter{}}},
		"empty":        {out: &ssm.GetParameterOutput{Parameter: &types.Parameter{Value: aws.String("")}}},
	} {
		if _, err := Read(context.Background(), f); err != ErrSSM {
			t.Errorf("%s: %v", name, err)
		}
	}
}
