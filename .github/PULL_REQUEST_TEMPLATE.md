## PR purpose

<!-- What is this PR for? One or two sentences. -->

## Scope

<!-- Files changed (list). Does this touch detectors / bench / CI / the frozen
     baseline (eval/pitax_bench/cases.jsonl)? -->

- Files changed:
- Touches detection rules: yes / no
- Touches benchmark / frozen baseline: yes / no
- Touches CI / workflows: yes / no

## Tests

<!-- Commands you ran and their results, e.g. `bash verify.sh`, full pytest,
     `python eval/pitax_bench/run.py --strict`, probes… -->

```
# paste commands + results
```

## Risk checklist

- [ ] I did **not** modify the frozen baseline (`eval/pitax_bench/cases.jsonl`) or regenerate it with `build_cases.py`
- [ ] I did not change detection rules without covering positive/negative tests
- [ ] I did not add new dependencies
- [ ] My diff contains no secrets, credentials, or private/local absolute paths
- [ ] PR body and code contain no marketing language or absolute claims of completeness or perfection
