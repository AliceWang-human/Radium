package srs

import (
	"bufio"
	"errors"
	"io"
	"time"

	"github.com/sagernet/sing/common/varbin"
)

// The decoder and the live rule watcher both use this reader, including
// recursive logical rules. Compressed HTTP size is a separate limit.
type ruleSetReader struct {
	*bufio.Reader
	bytes        *io.LimitedReader
	deadline     time.Time
	rules, items uint64
}

var errRuleSetBudget = errors.New("rule set exceeds decoder budget")

func newRuleSetReader(src io.Reader) *ruleSetReader {
	b := &io.LimitedReader{R: src, N: (64 << 20) + 1}
	return &ruleSetReader{Reader: bufio.NewReader(b), bytes: b, deadline: time.Now().Add(15 * time.Second), rules: 32768, items: 524288}
}
func chargeRules(reader varbin.Reader, count uint64) error {
	r, ok := reader.(*ruleSetReader)
	if !ok {
		return nil
	}
	if count > r.rules || time.Now().After(r.deadline) {
		return errRuleSetBudget
	}
	r.rules -= count
	return nil
}
func chargeItems(reader varbin.Reader, count uint64) error {
	r, ok := reader.(*ruleSetReader)
	if !ok {
		return nil
	}
	if count > r.items || time.Now().After(r.deadline) {
		return errRuleSetBudget
	}
	r.items -= count
	return nil
}
func (r *ruleSetReader) finish() error {
	// Consume EOF so a missing zlib trailer or checksum cannot pass validation.
	_, err := r.ReadByte()
	if r.bytes.N <= 0 || time.Now().After(r.deadline) {
		return errRuleSetBudget
	}
	if err == nil {
		return errors.New("trailing data after rule set")
	}
	if err == io.EOF {
		return nil
	}
	return err
}
