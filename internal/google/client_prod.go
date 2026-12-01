//go:build !dev

package google

// ClientID is the production OAuth client ID, the required "aud". It is
// compiled in so that it is part of the measured image.
const ClientID = "540201170379-k9fg7oiq9k2t8b47v26lgah7hpkih8t3.apps.googleusercontent.com"
