package pipeline

import (
	"testing"

	"github.com/barbacana-waf/barbacana/internal/config"
	"github.com/barbacana-waf/barbacana/internal/metrics"
)

func TestRegisterConfigsRejectsDuplicateIDs(t *testing.T) {
	metrics.Init()
	good := []config.Resolved{{ID: "a", Mode: "blocking"}}
	if err := RegisterConfigs(good); err != nil {
		t.Fatal(err)
	}
	err := RegisterConfigs([]config.Resolved{{ID: "b"}, {ID: "b"}})
	if err == nil {
		t.Fatal("expected an error for duplicate route ids")
	}
	if GetConfig("a") == nil || GetConfig("b") != nil {
		t.Error("a rejected registration must leave the registry unchanged")
	}
}
