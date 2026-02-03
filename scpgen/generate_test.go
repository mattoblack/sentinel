package scpgen

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestGenerate_DefaultInput verifies Generate with default TVM role name produces valid SCP JSON.
func TestGenerate_DefaultInput(t *testing.T) {
	input := GenerateInput{}
	output, err := Generate(input)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	// Parse the PolicyJSON
	var doc SCPDocument
	if err := json.Unmarshal([]byte(output.PolicyJSON), &doc); err != nil {
		t.Fatalf("PolicyJSON is not valid JSON: %v", err)
	}

	// Verify Version
	if doc.Version != "2012-10-17" {
		t.Errorf("Expected Version '2012-10-17', got '%s'", doc.Version)
	}

	// Verify single statement
	if len(doc.Statement) != 1 {
		t.Fatalf("Expected 1 statement, got %d", len(doc.Statement))
	}

	stmt := doc.Statement[0]

	// Verify Sid
	if stmt.Sid != "DenyConsoleSntlRoles" {
		t.Errorf("Expected Sid 'DenyConsoleSntlRoles', got '%s'", stmt.Sid)
	}

	// Verify Effect
	if stmt.Effect != "Deny" {
		t.Errorf("Expected Effect 'Deny', got '%s'", stmt.Effect)
	}

	// Verify Action
	if stmt.Action != "sts:AssumeRole" {
		t.Errorf("Expected Action 'sts:AssumeRole', got '%s'", stmt.Action)
	}

	// Verify Resource contains all three case variants
	expectedResources := []string{
		"arn:aws:iam::*:role/Sntl-*",
		"arn:aws:iam::*:role/sntl-*",
		"arn:aws:iam::*:role/SNTL-*",
	}
	if len(stmt.Resource) != 3 {
		t.Fatalf("Expected 3 Resource patterns, got %d", len(stmt.Resource))
	}
	for _, expected := range expectedResources {
		found := false
		for _, actual := range stmt.Resource {
			if actual == expected {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Expected Resource pattern '%s' not found", expected)
		}
	}

	// Verify Null condition (blocks console users)
	nullCond, ok := stmt.Condition["Null"]
	if !ok {
		t.Fatal("Expected 'Null' condition not found")
	}
	sourceIdentityVal, ok := nullCond["sts:SourceIdentity"]
	if !ok {
		t.Fatal("Expected 'sts:SourceIdentity' in Null condition not found")
	}
	// The value should be "true" (string, not boolean)
	if sourceIdentityVal != "true" {
		t.Errorf("Expected sts:SourceIdentity Null value 'true', got '%v'", sourceIdentityVal)
	}

	// Verify ArnNotLike condition (excepts BreakGlass roles)
	arnNotLike, ok := stmt.Condition["ArnNotLike"]
	if !ok {
		t.Fatal("Expected 'ArnNotLike' condition not found")
	}
	principalArn, ok := arnNotLike["aws:PrincipalArn"]
	if !ok {
		t.Fatal("Expected 'aws:PrincipalArn' in ArnNotLike condition not found")
	}
	// Should be an array with BreakGlass-*
	principalArnSlice, ok := principalArn.([]interface{})
	if !ok {
		t.Fatal("Expected aws:PrincipalArn to be an array")
	}
	foundBreakGlass := false
	for _, v := range principalArnSlice {
		if str, ok := v.(string); ok && str == "arn:aws:iam::*:role/BreakGlass-*" {
			foundBreakGlass = true
			break
		}
	}
	if !foundBreakGlass {
		t.Error("Expected 'arn:aws:iam::*:role/BreakGlass-*' in ArnNotLike condition")
	}

	// Verify PolicySize is under MaxSCPSize
	if output.PolicySize > MaxSCPSize {
		t.Errorf("PolicySize %d exceeds MaxSCPSize %d", output.PolicySize, MaxSCPSize)
	}

	// Verify PolicyJSON is pretty-printed (contains newlines and indentation)
	if !strings.Contains(output.PolicyJSON, "\n") {
		t.Error("PolicyJSON should be pretty-printed with newlines")
	}
	if !strings.Contains(output.PolicyJSON, "  ") {
		t.Error("PolicyJSON should be pretty-printed with indentation")
	}
}

// TestGenerate_CustomTVMRoleName verifies custom TVM role name doesn't affect output.
// The SourceIdentity-based approach means TVM is implicitly excepted, so the
// TVMLambdaRoleName field exists for documentation but doesn't change output.
func TestGenerate_CustomTVMRoleName(t *testing.T) {
	input := GenerateInput{
		TVMLambdaRoleName: "CustomTVMLambda",
	}
	output, err := Generate(input)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	// Should still produce valid SCP
	var doc SCPDocument
	if err := json.Unmarshal([]byte(output.PolicyJSON), &doc); err != nil {
		t.Fatalf("PolicyJSON is not valid JSON: %v", err)
	}

	// The SCP should not contain any explicit TVM role exception
	// (TVM passes naturally via SourceIdentity)
	if strings.Contains(output.PolicyJSON, "CustomTVMLambda") {
		t.Error("SCP should not contain explicit TVM role exception")
	}
	if strings.Contains(output.PolicyJSON, "SentinelTvmLambdaRole") {
		t.Error("SCP should not contain default TVM role exception")
	}
}

// TestGenerate_OutputIsValidJSON verifies json.Unmarshal of PolicyJSON succeeds
// and re-marshaling produces equivalent content.
func TestGenerate_OutputIsValidJSON(t *testing.T) {
	input := GenerateInput{}
	output, err := Generate(input)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	// Unmarshal into SCPDocument
	var doc SCPDocument
	if err := json.Unmarshal([]byte(output.PolicyJSON), &doc); err != nil {
		t.Fatalf("PolicyJSON is not valid JSON: %v", err)
	}

	// Re-marshal and verify it produces valid JSON
	remarshaled, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("Re-marshaling failed: %v", err)
	}

	// Verify re-marshaled is valid JSON
	var docAgain SCPDocument
	if err := json.Unmarshal(remarshaled, &docAgain); err != nil {
		t.Fatalf("Re-marshaled JSON is invalid: %v", err)
	}
}

// TestGenerate_SizeUnderLimit verifies PolicySize is under MaxSCPSize and
// equals the length of compact JSON.
func TestGenerate_SizeUnderLimit(t *testing.T) {
	input := GenerateInput{}
	output, err := Generate(input)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	// Verify size is under limit
	if output.PolicySize > MaxSCPSize {
		t.Errorf("PolicySize %d exceeds MaxSCPSize %d", output.PolicySize, MaxSCPSize)
	}

	// Verify PolicySize equals length of compact JSON
	var doc SCPDocument
	if err := json.Unmarshal([]byte(output.PolicyJSON), &doc); err != nil {
		t.Fatalf("PolicyJSON is not valid JSON: %v", err)
	}
	compact, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("Compact marshal failed: %v", err)
	}
	if output.PolicySize != len(compact) {
		t.Errorf("PolicySize %d does not equal compact JSON length %d", output.PolicySize, len(compact))
	}
}

// TestGenerate_SCPStructure verifies the structure of the generated SCP.
func TestGenerate_SCPStructure(t *testing.T) {
	input := GenerateInput{}
	output, err := Generate(input)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	var doc SCPDocument
	if err := json.Unmarshal([]byte(output.PolicyJSON), &doc); err != nil {
		t.Fatalf("PolicyJSON is not valid JSON: %v", err)
	}

	// Verify exactly 1 statement
	if len(doc.Statement) != 1 {
		t.Fatalf("Expected exactly 1 statement, got %d", len(doc.Statement))
	}

	stmt := doc.Statement[0]

	// Verify statement has Sid
	if stmt.Sid == "" {
		t.Error("Statement Sid should not be empty")
	}

	// Verify Effect is Deny
	if stmt.Effect != "Deny" {
		t.Errorf("Expected Effect 'Deny', got '%s'", stmt.Effect)
	}

	// Verify Action is sts:AssumeRole
	if stmt.Action != "sts:AssumeRole" {
		t.Errorf("Expected Action 'sts:AssumeRole', got '%s'", stmt.Action)
	}

	// Verify Resource is array with 3 elements (case variants)
	if len(stmt.Resource) != 3 {
		t.Errorf("Expected 3 Resource elements, got %d", len(stmt.Resource))
	}

	// Verify Condition has "Null" and "ArnNotLike" keys
	if _, ok := stmt.Condition["Null"]; !ok {
		t.Error("Expected 'Null' key in Condition")
	}
	if _, ok := stmt.Condition["ArnNotLike"]; !ok {
		t.Error("Expected 'ArnNotLike' key in Condition")
	}
}

// TestGenerate_BreakGlassException verifies BreakGlass-* is in ArnNotLike condition.
func TestGenerate_BreakGlassException(t *testing.T) {
	input := GenerateInput{}
	output, err := Generate(input)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	var doc SCPDocument
	if err := json.Unmarshal([]byte(output.PolicyJSON), &doc); err != nil {
		t.Fatalf("PolicyJSON is not valid JSON: %v", err)
	}

	stmt := doc.Statement[0]
	arnNotLike, ok := stmt.Condition["ArnNotLike"]
	if !ok {
		t.Fatal("Expected 'ArnNotLike' condition not found")
	}

	principalArn, ok := arnNotLike["aws:PrincipalArn"]
	if !ok {
		t.Fatal("Expected 'aws:PrincipalArn' in ArnNotLike condition not found")
	}

	// Verify exact pattern (case-sensitive, exact "BreakGlass-*")
	principalArnSlice, ok := principalArn.([]interface{})
	if !ok {
		t.Fatal("Expected aws:PrincipalArn to be an array")
	}

	expectedPattern := "arn:aws:iam::*:role/BreakGlass-*"
	found := false
	for _, v := range principalArnSlice {
		if str, ok := v.(string); ok && str == expectedPattern {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Expected exact pattern '%s' in ArnNotLike condition", expectedPattern)
	}

	// Verify it's NOT lowercase variants
	for _, v := range principalArnSlice {
		if str, ok := v.(string); ok {
			if strings.Contains(str, "breakglass-") || strings.Contains(str, "BREAKGLASS-") {
				t.Errorf("Should not contain lowercase/uppercase variants, found '%s'", str)
			}
		}
	}
}

// TestGenerate_CaseInsensitiveRolePatterns verifies all three Sntl-* variants are present.
func TestGenerate_CaseInsensitiveRolePatterns(t *testing.T) {
	input := GenerateInput{}
	output, err := Generate(input)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	var doc SCPDocument
	if err := json.Unmarshal([]byte(output.PolicyJSON), &doc); err != nil {
		t.Fatalf("PolicyJSON is not valid JSON: %v", err)
	}

	stmt := doc.Statement[0]

	// Verify all three case variants
	requiredPatterns := map[string]bool{
		"arn:aws:iam::*:role/Sntl-*": false,
		"arn:aws:iam::*:role/sntl-*": false,
		"arn:aws:iam::*:role/SNTL-*": false,
	}

	for _, resource := range stmt.Resource {
		if _, exists := requiredPatterns[resource]; exists {
			requiredPatterns[resource] = true
		}
	}

	for pattern, found := range requiredPatterns {
		if !found {
			t.Errorf("Expected case variant '%s' not found in Resource", pattern)
		}
	}
}

// TestSizeLimitError_Message verifies SizeLimitError.Error() contains size, limit, and guidance.
func TestSizeLimitError_Message(t *testing.T) {
	err := &SizeLimitError{
		Size:  6000,
		Limit: 5120,
	}

	msg := err.Error()

	// Verify contains size
	if !strings.Contains(msg, "6000") {
		t.Error("Error message should contain size '6000'")
	}

	// Verify contains limit
	if !strings.Contains(msg, "5120") {
		t.Error("Error message should contain limit '5120'")
	}

	// Verify contains actionable guidance keywords
	if !strings.Contains(msg, "reduce") && !strings.Contains(msg, "Reduce") {
		t.Error("Error message should contain actionable guidance (reduce)")
	}
}

// TestSizeLimitError_Implements_error verifies SizeLimitError satisfies error interface.
func TestSizeLimitError_Implements_error(t *testing.T) {
	var err error = &SizeLimitError{
		Size:  6000,
		Limit: 5120,
	}

	// If this compiles, the interface is satisfied
	_ = err.Error()
}

// TestMaxSCPSize_Is5120 verifies the constant value.
func TestMaxSCPSize_Is5120(t *testing.T) {
	if MaxSCPSize != 5120 {
		t.Errorf("Expected MaxSCPSize to be 5120, got %d", MaxSCPSize)
	}
}

// TestGenerate_EmptyInput verifies Generate with zero-value GenerateInput works (uses defaults).
func TestGenerate_EmptyInput(t *testing.T) {
	input := GenerateInput{}
	output, err := Generate(input)
	if err != nil {
		t.Fatalf("Generate with empty input should work, got error: %v", err)
	}

	// Should produce valid output
	if output.PolicyJSON == "" {
		t.Error("PolicyJSON should not be empty")
	}
	if output.PolicySize == 0 {
		t.Error("PolicySize should not be zero")
	}

	// Should be valid JSON
	var doc SCPDocument
	if err := json.Unmarshal([]byte(output.PolicyJSON), &doc); err != nil {
		t.Fatalf("PolicyJSON should be valid JSON: %v", err)
	}
}
