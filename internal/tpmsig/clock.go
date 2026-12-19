package tpmsig

import (
	"fmt"

	"github.com/google/go-tpm/tpm2"
)

// ClockInfo is the TPM clock state carried in every TPMS_ATTEST. The witness uses
// it to reject tree heads whose TPM clock runs backwards or whose reset count
// changes, which is what restoring an old emulator state looks like.
type ClockInfo struct {
	Clock        uint64 `json:"clock_ms"`
	ResetCount   uint32 `json:"reset_count"`
	RestartCount uint32 `json:"restart_count"`
	Safe         bool   `json:"safe"`
}

// AttestClock reads the clock fields from quoted TPMS_ATTEST bytes. Callers must
// only trust the result after VerifyQuote has accepted the same bytes.
func AttestClock(quoted []byte) (ClockInfo, error) {
	att, err := tpm2.Unmarshal[tpm2.TPMSAttest](quoted)
	if err != nil {
		return ClockInfo{}, fmt.Errorf("attest unmarshal: %w", err)
	}
	return ClockInfo{
		Clock:        att.ClockInfo.Clock,
		ResetCount:   att.ClockInfo.ResetCount,
		RestartCount: att.ClockInfo.RestartCount,
		Safe:         bool(att.ClockInfo.Safe),
	}, nil
}
