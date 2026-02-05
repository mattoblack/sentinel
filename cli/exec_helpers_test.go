package cli

import (
	"os"
	"runtime"
	"testing"
)

func TestCreateEnv(t *testing.T) {
	// Save and clear AWS env vars
	savedVars := make(map[string]string)
	varsToSave := []string{
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
		"AWS_SECURITY_TOKEN", "AWS_CREDENTIAL_FILE", "AWS_DEFAULT_PROFILE",
		"AWS_PROFILE", "AWS_SDK_LOAD_CONFIG",
	}
	for _, v := range varsToSave {
		savedVars[v] = os.Getenv(v)
		os.Setenv(v, "test-value-"+v)
	}
	defer func() {
		for k, v := range savedVars {
			if v == "" {
				os.Unsetenv(k)
			} else {
				os.Setenv(k, v)
			}
		}
	}()

	env := createEnv("myprofile", "us-west-2", "")

	// Check AWS_VAULT is set
	awsVaultFound := false
	for _, e := range env {
		if e == "AWS_VAULT=myprofile" {
			awsVaultFound = true
		}
		// Check that AWS credential vars are unset
		for _, v := range varsToSave {
			if e == v+"=test-value-"+v {
				t.Errorf("expected %s to be unset, but found in env", v)
			}
		}
	}

	if !awsVaultFound {
		t.Error("expected AWS_VAULT=myprofile in env")
	}

	// Check region vars
	regionFound := false
	defaultRegionFound := false
	for _, e := range env {
		if e == "AWS_REGION=us-west-2" {
			regionFound = true
		}
		if e == "AWS_DEFAULT_REGION=us-west-2" {
			defaultRegionFound = true
		}
	}
	if !regionFound {
		t.Error("expected AWS_REGION=us-west-2 in env")
	}
	if !defaultRegionFound {
		t.Error("expected AWS_DEFAULT_REGION=us-west-2 in env")
	}
}

func TestCreateEnv_WithEndpointURL(t *testing.T) {
	env := createEnv("myprofile", "", "http://localhost:4566")

	endpointFound := false
	for _, e := range env {
		if e == "AWS_ENDPOINT_URL=http://localhost:4566" {
			endpointFound = true
		}
	}
	if !endpointFound {
		t.Error("expected AWS_ENDPOINT_URL in env")
	}
}

func TestCreateEnv_NoRegion(t *testing.T) {
	env := createEnv("myprofile", "", "")

	// Should not have region vars when region is empty
	for _, e := range env {
		if e == "AWS_REGION=" || e == "AWS_DEFAULT_REGION=" {
			t.Error("expected no empty region vars in env")
		}
	}
}

func TestEnviron_Set(t *testing.T) {
	env := environ{"FOO=bar", "BAZ=qux"}
	env.Set("NEW", "value")

	found := false
	for _, e := range env {
		if e == "NEW=value" {
			found = true
		}
	}
	if !found {
		t.Error("expected NEW=value in env")
	}
}

func TestEnviron_Set_Override(t *testing.T) {
	env := environ{"FOO=bar", "BAZ=qux"}
	env.Set("FOO", "newvalue")

	fooCount := 0
	hasNewValue := false
	for _, e := range env {
		if e == "FOO=bar" || e == "FOO=newvalue" {
			fooCount++
		}
		if e == "FOO=newvalue" {
			hasNewValue = true
		}
	}

	if fooCount != 1 {
		t.Errorf("expected exactly 1 FOO entry, got %d", fooCount)
	}
	if !hasNewValue {
		t.Error("expected FOO=newvalue in env")
	}
}

func TestEnviron_Unset(t *testing.T) {
	env := environ{"FOO=bar", "BAZ=qux", "OTHER=val"}
	env.Unset("BAZ")

	for _, e := range env {
		if e == "BAZ=qux" {
			t.Error("expected BAZ to be unset")
		}
	}
}

func TestEnviron_Unset_NotFound(t *testing.T) {
	env := environ{"FOO=bar", "BAZ=qux"}
	originalLen := len(env)
	env.Unset("NOTFOUND")

	if len(env) != originalLen {
		t.Error("expected env length to remain unchanged when unsetting non-existent key")
	}
}

func TestGetDefaultShell(t *testing.T) {
	// Save and restore SHELL env
	savedShell := os.Getenv("SHELL")
	defer func() {
		if savedShell == "" {
			os.Unsetenv("SHELL")
		} else {
			os.Setenv("SHELL", savedShell)
		}
	}()

	// Test with SHELL set
	os.Setenv("SHELL", "/bin/zsh")
	shell := getDefaultShell()
	if shell != "/bin/zsh" {
		t.Errorf("expected /bin/zsh, got %s", shell)
	}

	// Test without SHELL
	os.Unsetenv("SHELL")
	shell = getDefaultShell()
	if runtime.GOOS == "windows" {
		if shell != "cmd.exe" {
			t.Errorf("expected cmd.exe on windows, got %s", shell)
		}
	} else {
		if shell != "/bin/sh" {
			t.Errorf("expected /bin/sh on unix, got %s", shell)
		}
	}
}
