package streaming_models

import (
	"encoding/json"
	"testing"
)

type StringTest struct {
	Value *String `json:"value,omitempty"`
}

func TestString(t *testing.T) {
	testCases := []struct {
		name           string
		jsonData       string
		expectedOutput string
	}{
		{
			name:           "Integer value",
			jsonData:       `{"value": 42}`,
			expectedOutput: `{"value":"42"}`,
		},
		{
			name:           "String integer value",
			jsonData:       `{"value": "99"}`,
			expectedOutput: `{"value":"99"}`,
		},
		{
			name:           "Empty string",
			jsonData:       `{"value": ""}`,
			expectedOutput: `{"value":""}`,
		},
		{
			name:           "Arbitrary string",
			jsonData:       `{"value": "malware-detection"}`,
			expectedOutput: `{"value":"malware-detection"}`,
		},
		{
			name:           "Float value",
			jsonData:       `{"value": 123.45}`,
			expectedOutput: `{"value":"123"}`,
		},
		{
			name:           "Null value",
			jsonData:       `{"value": null}`,
			expectedOutput: `{}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Test unmarshaling
			var test StringTest
			err := json.Unmarshal([]byte(tc.jsonData), &test)
			if err != nil {
				t.Fatalf("Failed to unmarshal: %v", err)
			}

			// Test marshaling
			marshaled, err := json.Marshal(test)
			if err != nil {
				t.Fatalf("Failed to marshal: %v", err)
			}

			if string(marshaled) != tc.expectedOutput {
				t.Errorf("Expected marshaled output to be %q, got %q", tc.expectedOutput, string(marshaled))
			}
		})
	}
}

func TestIntOrString(t *testing.T) {
	testCases := []struct {
		name     string
		jsonData string
		want     IntOrString
		wantErr  bool
	}{
		{name: "zero", jsonData: `0`, want: 0},
		{name: "integer", jsonData: `43009301133`, want: 43009301133},
		{name: "largest integer a float64 counts to", jsonData: `9007199254740992`, want: 9007199254740992},
		{name: "first integer a float64 rounds", jsonData: `9007199254740993`, want: 9007199254740993},
		{name: "19-digit process ID", jsonData: `1719309930613520072`, want: 1719309930613520072},
		{name: "19-digit process ID in a string", jsonData: `"1719309930613520072"`, want: 1719309930613520072},
		{name: "largest uint64", jsonData: `18446744073709551615`, want: 18446744073709551615},
		{name: "fraction is cut off", jsonData: `42.9`, want: 42},
		{name: "exponent", jsonData: `1e3`, want: 1000},
		{name: "empty string", jsonData: `""`, want: 0},
		{name: "string above uint64", jsonData: `"18446744073709551616"`, wantErr: true},
		{name: "arbitrary string", jsonData: `"malware-detection"`, wantErr: true},
		{name: "bool", jsonData: `true`, wantErr: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var got IntOrString
			err := json.Unmarshal([]byte(tc.jsonData), &got)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error = %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("got %d, want %d", got, tc.want)
			}
		})
	}
}
