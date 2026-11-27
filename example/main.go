// Command example activates a licence (key, sign-in or trial) and checks
// it, the way an app would on start-up.
//
//	go run ./example -tenant your-shop -pubkey <hex> -key XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
//	go run ./example -tenant your-shop -pubkey <hex> -product <id> -signin
//	go run ./example -tenant your-shop -pubkey <hex> -product <id> -trial
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	license "github.com/dirora/license-go"
)

func main() {
	tenant := flag.String("tenant", "", "shop subdomain or id")
	key := flag.String("key", "", "licence key to activate (empty: use the cached licence)")
	pubkey := flag.String("pubkey", "", "shop public key (hex)")
	product := flag.String("product", "", "product id (sign-in and trials)")
	signin := flag.Bool("signin", false, "sign in with a customer account instead of a key")
	trial := flag.Bool("trial", false, "start the free trial")
	base := flag.String("api", license.DefaultBaseURL, "licence API base URL")
	flag.Parse()

	dir, _ := os.UserConfigDir()
	c, err := license.New(license.Config{
		BaseURL: *base, Tenant: *tenant, PublicKeyHex: *pubkey, ProductID: *product,
		AppVersion: "1.0.0", BuildDate: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		CachePath: filepath.Join(dir, "example-app", "licence.json"),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	ctx := context.Background()
	switch {
	case *key != "":
		if _, err := c.Activate(ctx, *key, license.ActivateOptions{}); err != nil {
			fmt.Fprintln(os.Stderr, "activation failed:", err)
			os.Exit(1)
		}
	case *trial:
		if _, err := c.StartTrial(ctx, ""); err != nil {
			fmt.Fprintln(os.Stderr, "trial failed:", err)
			os.Exit(1)
		}
	case *signin:
		s, err := c.StartSignIn(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "sign-in failed:", err)
			os.Exit(1)
		}
		fmt.Printf("Open %s and approve code %s\n", s.VerificationURL, s.UserCode)
		if _, err := c.WaitForSignIn(ctx, s); err != nil {
			fmt.Fprintln(os.Stderr, "sign-in failed:", err)
			os.Exit(1)
		}
	}
	st := c.Check(ctx)
	if !st.CanRun {
		fmt.Println("licence not valid for this build:", st.Err)
		os.Exit(1)
	}
	t := st.Token
	fmt.Printf("licensed (%s, %s, updates until %s, online=%v)\n", t.Status, t.LicenseModel, t.UpdatesUntil, st.Online)
	if t.IsTrial() {
		fmt.Printf("trial: %d days left\n", t.TrialDaysLeft(time.Now()))
	}
	if up, err := c.CheckForUpdate(ctx, "stable"); err == nil && up.UpdateAvailable && up.Latest != nil {
		fmt.Println("update available:", up.Latest.Version)
	}
	if t.LicenseModel == "floating" {
		defer c.Release(ctx) // free the seat on exit
	}
}
