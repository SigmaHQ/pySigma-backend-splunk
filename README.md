![Tests](https://github.com/SigmaHQ/pySigma-backend-splunk/actions/workflows/test.yml/badge.svg)
![Coverage Badge](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/thomaspatzke/47c292239759399a6e3c73b0e9656b33/raw/SigmaHQ-pySigma-backend-splunk.json)
![Status](https://img.shields.io/badge/Status-pre--release-orange)

# pySigma Splunk Backend

This is the Splunk backend for pySigma. It provides the package `sigma.backends.splunk` with the `SplunkBackend` class.
Further, it contains the following processing pipelines in `sigma.pipelines.splunk`:

* splunk_windows_pipeline: Splunk Windows log support
* splunk_windows_sysmon_acceleration_keywords: Adds fiels name keyword search terms to generated query to accelerate search.

It supports the following output formats:

* default: plain Splunk queries
* savedsearches: Splunk savedsearches.conf format.

## Data model (tstats) query settings

The `data_model` output format generates accelerated `tstats` queries against a Splunk data
model. The following settings let you tune the generated query without changing the Sigma
rules themselves. They are read from the pipeline processing state (set with a
`SetStateTransformation` / the `set_state` pipeline item), so detection logic stays separate
from environment-specific query configuration. Defaults keep the generated query unchanged.

* `summariesonly` (also available as the `summariesonly` backend option, e.g.
  `-O summariesonly=true` with sigma-cli): controls the `tstats summariesonly=...` flag.
  Accepts a boolean or a string (`true`/`false`). When both are set, the pipeline
  processing state takes precedence over the backend option. Default: `false`.

The following are Splunk-specific extensions of the data model output and have no direct
representation in the Sigma standard:

* `tstats_span`: adds `_time` to the `by` clause and a `span=<value>` bucket, e.g.
  `tstats_span: 1h`. The value is a number followed by an optional Splunk time unit
  (`s`, `sec`, `secs`, `second`, `seconds`, `m`, `min`, `mins`, `minute`, `minutes`,
  `h`, `hr`, `hrs`, `hour`, `hours`, `d`, `day`, `days`, `mon`, `mont`, `months`); a bare
  number (e.g. `30`) is treated as seconds.
* `tstats_aggregations`: a list of additional aggregation functions appended after the
  default `count`. Each entry is a mapping with `func` (one of the supported Splunk stats
  functions, e.g. `values`, `sum`, `dc`), `field`, and an optional `as`/`alias`, e.g.
  `[{func: values, field: Processes.process_name, as: process_names}]`. `count` is always
  present and cannot be redefined here.
* `tstats_aggregation`: a raw aggregation string appended verbatim after `count` (advanced
  use). When set, it takes precedence over `tstats_aggregations`.

## Correlation methods

Correlation rules (`event_count`, `value_count`, `temporal`) can be converted with two
methods, selected with the `correlation_method` argument of `convert()` (sigma-cli:
`--correlation-method`):

* `stats` (default): `| bin _time span=<timespan> | stats ... by _time ...`. The timespan is a
  fixed bucket, so events that belong together but fall into two adjacent buckets (e.g. at
  10:04:59 and 10:05:01 with `timespan: 5m`) are not correlated.
* `streamstats`: `| sort 0 _time | streamstats time_window=<timespan> ...`. This is the sliding
  window of the Sigma correlation specification: every event is annotated with the aggregate of
  the events of its group in the preceding timespan, and every event whose window matches the
  condition is returned. It needs a time-ordered result set (hence the `sort`) and is subject to
  the `max_stream_window` limit in `limits.conf`. Lower-bound conditions (`gt`, `gte`) and
  positive rule references are evaluated exactly; upper-bound conditions and negated rule
  references in extended temporal conditions are evaluated on the window that ends at each
  event.

## Integration tests

`tests/test_backend_splunk_connect.py` converts Sigma rules and runs the resulting queries
against a real Splunk instance to verify that they are accepted by Splunk and match the
expected events. These tests are skipped if no Splunk instance is reachable. A local instance
can be started with Docker (amd64 only):

```
docker compose up -d --wait
poetry run pytest tests/test_backend_splunk_connect.py
```

The tests can be pointed to another instance with the environment variables `SPLUNK_URL`
(default: `https://localhost:8089`), `SPLUNK_USERNAME` (default: `admin`) and
`SPLUNK_PASSWORD` (default: `sigmahq-test`). They create the index `sigma_test`, the
sourcetype `sigma_json` and the user and role `sigma_test_runner`, which can only search this
index. Events of previous test runs in this index are deleted. The tests should only be run
against test instances. Set `SPLUNK_INTEGRATION_REQUIRED=1` to let the tests fail instead of being skipped
if Splunk is not reachable.

## JSON null fields

With `KV_MODE=json` or `INDEXED_EXTRACTIONS=json`, Splunk stores an explicit JSON `null`
as the string `null`. `Field=*` matches that value, so a Sigma `Field: null` check cannot
use `NOT Field=*` alone. The backend emits `(NOT Field=* OR Field="null")`, which matches
both a missing field and an indexed JSON null. A field whose real value is the four
characters `null` also matches.

This backend is currently maintained by:

* [Thomas Patzke](https://github.com/thomaspatzke/)