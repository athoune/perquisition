// Package all is the only place where the engine parsers of the
// `observability` collector are listed.
//
// Each parser registers itself from its own package's init(); this file
// blank-imports them so internal/collect/observability links them in. Adding an
// engine costs one line here, once — and that is the point: after the model, an
// agent working on one engine never edits a shared file (AGENTS.md's *one
// collector with several grammars*).
package all

import (
	_ "github.com/athoune/perquisition/internal/observability/datadog"
	_ "github.com/athoune/perquisition/internal/observability/filebeat"
	_ "github.com/athoune/perquisition/internal/observability/fluentbit"
	_ "github.com/athoune/perquisition/internal/observability/otelcol"
	_ "github.com/athoune/perquisition/internal/observability/splunkuf"
	_ "github.com/athoune/perquisition/internal/observability/telegraf"
	_ "github.com/athoune/perquisition/internal/observability/vector"
)
