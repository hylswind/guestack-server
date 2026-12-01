//go:build !dev

package main

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/ssm"

	"github.com/hylswind/guestack-server/internal/attest/nitrotpm"
	"github.com/hylswind/guestack-server/internal/awsconfig"
	"github.com/hylswind/guestack-server/internal/google"
	"github.com/hylswind/guestack-server/internal/issuer/kmssigner"
	"github.com/hylswind/guestack-server/internal/safelog"
	"github.com/hylswind/guestack-server/internal/secret"
	"github.com/hylswind/guestack-server/internal/ssmsecret"
	"github.com/hylswind/guestack-server/internal/telegram"
)

// listenAddr is compiled in (there is no runtime configuration). Only the
// internal proxy can reach it.
const listenAddr = ":8080"

// buildDeps wires the production components. On failure it returns the
// event to log.
func buildDeps(ctx context.Context) (*deps, safelog.Event, bool) {
	if telegram.ClientID == 0 {
		return nil, safelog.TelegramClientIDUnset, false
	}
	cfg, err := awsconfig.Load(ctx)
	if err != nil {
		return nil, safelog.SignerUnavailable, false
	}
	signer, pub, err := kmssigner.New(ctx, kms.NewFromConfig(cfg), kmssigner.KeyAlias)
	if err != nil {
		return nil, safelog.SignerUnavailable, false
	}
	// Without the client secret the backend still starts: Telegram login
	// works, and Google login answers internal.
	googleSecret, err := ssmsecret.Read(ctx, ssm.NewFromConfig(cfg))
	if err != nil {
		safelog.Log(safelog.GoogleSecretUnavailable)
	}
	return &deps{
		listenAddr: listenAddr,
		attest:     nitrotpm.New(),
		signer:     signer,
		issuerPub:  pub,
		keys:       telegram.NewFetcher(),
		clientID:   telegram.ClientID,
		google:     google.New(google.NewHTTPClient(nil), google.NewFetcher(), google.ClientID, googleSecret),
		secret:     secret.New(),
	}, safelog.Event{}, true
}
