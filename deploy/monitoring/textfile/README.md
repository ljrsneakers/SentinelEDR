# SentinelEDR operational textfile directory

This directory is mounted read-only into the optional `node-exporter` service.
The exporter starts only with the `monitoring` Compose profile and enables only
the textfile collector.

Generate a runtime snapshot explicitly with
`Export-SentinelEDROperationalPrometheus.ps1 -OutputFile` and an absolute
`.prom` path in this directory. Generated `.prom` files are runtime artifacts;
do not commit them.

The base Prometheus configuration does not load alert rule files. Rules must
pass the M4.349a-M4.352a offline artifact gates and then be merged, validated,
approved, applied, and verified as a separate operator-controlled change.
