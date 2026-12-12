"""Self-healing repair loop with a built-in local code model (no external APIs).

Pipeline: run tests -> parse failures -> localize the faulty function ->
rule-based fixes -> local LLM patch -> re-run the full suite in isolation ->
accept only patches that fix the failure without breaking passing tests.
"""
