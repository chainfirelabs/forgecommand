# Runtime Neutrality

ForgeCommand is a model-, provider-, and runtime-independent control plane.

The Opus/Sonnet/Haiku policy used to develop ForgeCommand must not leak into runtime architecture.

## Runtime capabilities

ForgeCommand should be able to coordinate, without architectural preference:

- frontier API models;
- coding assistants/CLIs;
- local models;
- offline models;
- self-hosted inference;
- custom workers;
- future providers/runtimes;
- heterogeneous models across machines;
- disconnected/air-gapped runtimes where the configured runtime supports them.

## Separation of concerns

A route should resolve conceptually as:

```text
Task
→ Policy
→ Capability Requirements
→ Capacity
→ Machine
→ Runtime Adapter
→ Provider/Model
→ Runtime/Assistant Adapter Execution
```

Generic controller behavior must not branch on specific development models/providers.

Provider/model-specific behavior belongs behind adapters/configuration.

## Adapter model

Keep interfaces small and capability-driven. A runtime adapter may expose:

```text
probe()
capabilities()
prepare()
launch()
prompt()
status()
wait()
cancel()
resume()
collect_result()
cleanup()
```

Unsupported capabilities fail explicitly.

Changing an agent/provider/runtime should not require editing core orchestration logic.

Typical onboarding:

```text
install/configure adapter
→ probe
→ register
→ validate
→ benchmark
→ enable through policy
```

## Independent review

ForgeCommand runtime must generically support:

- same-model independent review;
- cross-model review;
- deterministic verification without model review;
- no-model-review policies for sufficiently trivial work.

Same-model review means a separate execution context using the same configured model identity, not self-review of the original worker conversation.
