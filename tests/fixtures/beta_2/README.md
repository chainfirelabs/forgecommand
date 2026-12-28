# Beta 2.0 deterministic fixtures

The schema-valid TaskBrief and PlanSpec examples in `examples/beta-2.0/` are
small reusable inputs for bridge and qualification tests. The matching files
are named with the same scenario suffix. They are safe test data: they contain
no credentials, remote references, or production paths.

`acp-scenarios.json` contains the small ACP callback and outcome cases used by
the deterministic conformance tests. It describes expected controller behavior;
it does not run OMP or a model server.
